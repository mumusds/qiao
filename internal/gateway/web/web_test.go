package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/mail"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
	webassets "github.com/mumusds/qiao/web"
)

type box struct {
	mu   sync.Mutex
	msgs map[string][]string
	down bool // 模拟投递故障：Status 报告最近一次失败
}

func (b *box) Enqueue(_ *sql.Tx, to, _, body string, _ time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.msgs[to] = append(b.msgs[to], body)
	return nil
}
func (b *box) Status(context.Context) (mail.Status, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.down {
		return mail.Status{Configured: true, LastClass: string(mail.ClassConnect)}, nil
	}
	return mail.Status{Configured: true}, nil
}
func (b *box) count() (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, m := range b.msgs {
		n += len(m)
	}
	return
}

var codeRE = regexp.MustCompile(`验证码：(\d+)`)

func (b *box) code(t *testing.T, to string) string {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.msgs[to]
	for i := len(m) - 1; i >= 0; i-- { // 跳过不含码的账号安全通知
		if c := codeRE.FindStringSubmatch(m[i]); c != nil {
			return c[1]
		}
	}
	t.Fatalf("没有发给 %s 的验证码邮件", to)
	return ""
}

type site struct {
	t    *testing.T
	ts   *httptest.Server
	auth *auth.Service
	box  *box
	net  *fakeNet
	enr  *fakeEnroll
	srv  *Server
	logs *bytes.Buffer
	now  time.Time
	mu   sync.Mutex
}

func (s *site) clock() time.Time { s.mu.Lock(); defer s.mu.Unlock(); return s.now }
func (s *site) advance(d time.Duration) {
	s.mu.Lock()
	s.now = s.now.Add(d)
	s.mu.Unlock()
}

func newSite(t *testing.T) *site {
	t.Helper()
	ms := []store.Migration{{Version: 1, SQL: `create table _p1(x integer) strict`}, {Version: 2, SQL: `create table _p2(x integer) strict`}, {Version: 3, SQL: `create table _p3(x integer) strict`}, auth.Migration}
	for v := 5; v <= 8; v++ {
		ms = append(ms, store.Migration{Version: v, SQL: fmt.Sprintf("create table _p%d(x integer) strict", v)})
	}
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "gw.db"), append(ms, auth.MigrationRecover))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	keys, _ := keystore.NewMaster(bytes.Repeat([]byte{3}, 32))
	s := &site{t: t, box: &box{msgs: map[string][]string{}}, logs: &bytes.Buffer{}, now: time.Unix(1_800_000_000, 0)}
	if s.auth, err = auth.New(db, keys, s.box, s.clock, auth.DefaultOptions()); err != nil {
		t.Fatal(err)
	}
	s.ts = httptest.NewUnstartedServer(nil)
	s.ts.StartTLS()
	t.Cleanup(s.ts.Close)
	s.net, s.enr = &fakeNet{now: s.clock}, &fakeEnroll{}
	srv, err := New(Config{Auth: s.auth, Mail: s.box, Net: s.net, Enroll: s.enr, StaleAfter: 45 * time.Second, DirectoryVisible: true, Origin: s.ts.URL, Site: "测试站", Log: slog.New(slog.NewTextHandler(s.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	s.ts.Config.Handler, s.srv = srv, srv
	return s
}

// ua 是一个带 cookie 的浏览器。
type ua struct {
	s *site
	c *http.Client
}

func (s *site) browser() *ua {
	jar, _ := cookiejar.New(nil)
	c := s.ts.Client()
	return &ua{s, &http.Client{Transport: c.Transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (u *ua) do(method, path string, form url.Values, origin string) (int, string, string) {
	u.s.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, u.s.ts.URL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := u.c.Do(req)
	if err != nil {
		u.s.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header.Get("Location")
}

func (u *ua) get(path string) (int, string, string) { return u.do("GET", path, nil, "") }

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// post 先从 from 页面取防伪令牌，再提交表单。
func (u *ua) post(from, path string, form url.Values) (int, string, string) {
	u.s.t.Helper()
	_, page, _ := u.get(from)
	m := csrfRE.FindStringSubmatch(page)
	if m == nil {
		u.s.t.Fatalf("%s 页面上没有防伪令牌", from)
	}
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", m[1])
	return u.do("POST", path, form, u.s.ts.URL)
}

func (u *ua) login(email string) {
	u.s.t.Helper()
	if code, _, loc := u.post("/login", "/v1/auth/email/start", url.Values{"email": {email}}); code != 303 || loc != "/login/code" {
		u.s.t.Fatalf("发起: %d %s", code, loc)
	}
	if code, _, loc := u.post("/login/code", "/v1/auth/email/verify", url.Values{"code": {u.s.box.code(u.s.t, email)}}); code != 303 || (loc != "/overview" && loc != "/login/totp") {
		u.s.t.Fatalf("验证: %d %s", code, loc)
	}
}

func totp(secret string, at time.Time) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(at.Unix()/30))
	m := hmac.New(sha1.New, key)
	m.Write(c[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0xf
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:o+4])&0x7fffffff)%1_000_000)
}

func (s *site) add(email string, role auth.Role) {
	s.t.Helper()
	if _, err := s.auth.AddAccount(context.Background(), email, role); err != nil {
		s.t.Fatal(err)
	}
}

func TestLoginFlowAndCookies(t *testing.T) {
	s := newSite(t)
	s.add("a@x.test", auth.RoleAdmin)
	u := s.browser()
	if code, _, loc := u.get("/overview"); code != 303 || loc != "/login" {
		t.Fatalf("未登录访问: %d %s", code, loc)
	}
	u.login("a@x.test")
	code, page, _ := u.get("/overview")
	if code != 200 || !strings.Contains(page, "a@x.test") || !strings.Contains(page, "管理员") {
		t.Fatalf("登录后: %d", code)
	}
	base, _ := url.Parse(s.ts.URL)
	var sess *http.Cookie
	for _, c := range u.c.Jar.Cookies(base) {
		if c.Name == cookieSession {
			sess = c
		}
		if c.Name == cookiePre || c.Name == cookieMail {
			t.Errorf("登录后还留着登录前的 cookie %s", c.Name)
		}
	}
	if sess == nil {
		t.Fatal("没有会话 cookie")
	}
	// 登录记录带上角色（与其他操作记录一致）。
	ops, _ := s.auth.Ops(context.Background(), 50)
	found := false
	for _, o := range ops {
		if o.Action == "login" && o.Actor == "a@x.test" {
			found = o.Role == string(auth.RoleAdmin)
		}
	}
	if !found {
		t.Errorf("登录记录没有角色: %+v", ops)
	}
	// 注销后同一个令牌立即失效。
	old := sess.Value
	if code, _, loc := u.post("/overview", "/v1/auth/logout", nil); code != 303 || loc != "/login" {
		t.Fatalf("注销: %d %s", code, loc)
	}
	u.c.Jar.SetCookies(base, []*http.Cookie{{Name: cookieSession, Value: old, Path: "/", Secure: true}})
	if code, _, loc := u.get("/overview"); code != 303 || loc != "/login" {
		t.Errorf("注销后旧令牌仍可用: %d %s", code, loc)
	}
}

// 会话 cookie 的属性：__Host- 前缀、Secure、HttpOnly、SameSite=Strict、不带 Domain。
func TestCookieAttributes(t *testing.T) {
	s := newSite(t)
	s.add("a@x.test", auth.RoleAdmin)
	u := s.browser()
	u.post("/login", "/v1/auth/email/start", url.Values{"email": {"a@x.test"}})
	_, page, _ := u.get("/login/code")
	form := url.Values{"csrf": {csrfRE.FindStringSubmatch(page)[1]}, "code": {s.box.code(t, "a@x.test")}}
	req, _ := http.NewRequest("POST", s.ts.URL+"/v1/auth/email/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", s.ts.URL)
	resp, err := u.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	found := false
	for _, c := range resp.Cookies() {
		if c.Name != cookieSession {
			continue
		}
		found = true
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" || c.Path != "/" || !strings.HasPrefix(c.Name, "__Host-") {
			t.Errorf("会话 cookie 属性不对: %+v", c)
		}
	}
	if !found {
		t.Fatal("应答里没有会话 cookie")
	}
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Strict-Transport-Security", "Referrer-Policy"} {
		if resp.Header.Get(h) == "" {
			t.Errorf("缺少响应头 %s", h)
		}
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("动态页面可被缓存")
	}
}

// T16：白名单、未知、停用邮箱的应答逐字节一致；未知与停用不发信。
func TestUniformResponses(t *testing.T) {
	s := newSite(t)
	s.add("a@x.test", auth.RoleAdmin)
	s.add("b@x.test", auth.RoleAdmin)
	s.add("off@x.test", auth.RoleAuditor)
	accts, _ := s.auth.Accounts(context.Background())
	for _, a := range accts {
		if a.Email == "off@x.test" {
			s.auth.SetAccount(context.Background(), a.ID, auth.RoleAuditor, true)
		}
	}
	type out struct {
		code      int
		loc, page string
		vcode     int
		vloc      string
	}
	run := func(email string) (o out) {
		u := s.browser()
		o.code, _, o.loc = u.post("/login", "/v1/auth/email/start", url.Values{"email": {email}})
		_, o.page, _ = u.get("/login/code")
		o.page = csrfRE.ReplaceAllString(o.page, "")
		o.page = strings.ReplaceAll(o.page, auth.MaskEmail(email), "MASK")
		o.vcode, _, o.vloc = u.post("/login/code", "/v1/auth/email/verify", url.Values{"code": {"00000000"}})
		return
	}
	want := run("a@x.test")
	n := s.box.count()
	for _, em := range []string{"nobody@x.test", "off@x.test", "not-an-email"} {
		if got := run(em); got != want {
			t.Errorf("%s 的应答与白名单邮箱不同:\n%+v\n%+v", em, got, want)
		}
	}
	if s.box.count() != n {
		t.Error("给未知或停用邮箱发了信")
	}
	if want.vloc != "/login/code?e=1" {
		t.Errorf("错误码的去向 %s", want.vloc)
	}
}

// 非 GET 请求：Origin 不是本站、没有 Origin、令牌不对，一律 403 并留痕。
func TestCSRF(t *testing.T) {
	s := newSite(t)
	s.add("a@x.test", auth.RoleAdmin)
	u := s.browser()
	u.login("a@x.test")
	_, page, _ := u.get("/account")
	tok := csrfRE.FindStringSubmatch(page)[1]
	for name, c := range map[string]struct{ origin, csrf string }{
		"外站 Origin": {"https://evil.test", tok}, "没有 Origin": {"", tok}, "令牌不对": {s.ts.URL, "x" + tok}, "没有令牌": {s.ts.URL, ""},
	} {
		code, _, _ := u.do("POST", "/v1/auth/logout", url.Values{"csrf": {c.csrf}}, c.origin)
		if code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _, _ := u.get("/overview"); code != 200 {
		t.Error("伪造的注销请求生效了")
	}
	ops, _ := s.auth.Ops(context.Background(), 50)
	denied := 0
	for _, o := range ops {
		if o.Action == "request.forged" && o.Result == "denied" {
			denied++
		}
	}
	if denied != 4 {
		t.Errorf("留痕 %d 条，应为 4", denied)
	}
	// GET 不能触发状态变更。
	if code, _, _ := u.get("/v1/auth/logout"); code != 405 {
		t.Errorf("GET 注销: %d", code)
	}
}

// WEB-03：开启动态码、之后登录必须两步；只过邮件一步拿不到任何管理页面。
func TestTOTPEnrollAndTwoStepLogin(t *testing.T) {
	s := newSite(t)
	s.add("a@x.test", auth.RoleAdmin)
	u := s.browser()
	u.login("a@x.test")
	other := s.browser()
	other.login("a@x.test")

	if code, _, _ := u.post("/account", "/account/totp/start", nil); code != 303 {
		t.Fatal(code)
	}
	code, page, _ := u.post("/account", "/account/totp/begin", url.Values{"code": {s.box.code(t, "a@x.test")}})
	if code != 200 || !strings.Contains(page, "data:image/png;base64,") {
		t.Fatalf("配对页: %d", code)
	}
	secret := regexp.MustCompile(`密钥：<code>([A-Z2-7]+)</code>`).FindStringSubmatch(page)
	if secret == nil {
		t.Fatal("页面上没有密钥")
	}
	form := url.Values{"csrf": {csrfRE.FindStringSubmatch(page)[1]}, "code": {"000000"}}
	if code, page, _ := u.do("POST", "/account/totp/confirm", form, s.ts.URL); code != 200 || strings.Contains(page, secret[1]) || !strings.Contains(page, "不正确") {
		t.Fatalf("错误动态码: %d，密钥重现=%v", code, strings.Contains(page, secret[1]))
	}
	form.Set("code", totp(secret[1], s.clock()))
	code, page, _ = u.do("POST", "/account/totp/confirm", form, s.ts.URL)
	if code != 200 || len(regexp.MustCompile(`<span>[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}</span>`).FindAllString(page, -1)) != 10 {
		t.Fatalf("恢复码页: %d\n%s", code, page)
	}
	if code, _, loc := other.get("/overview"); code != 303 || loc != "/login" {
		t.Errorf("绑定后其他浏览器的会话仍在: %d", code)
	}

	// 新浏览器登录：邮件码之后只到动态码页，管理页面进不去。
	s.advance(20 * time.Minute)
	n := s.browser()
	n.login("a@x.test")
	for _, p := range []string{"/overview", "/account"} {
		if code, _, loc := n.get(p); code != 303 || loc != "/login/totp" {
			t.Errorf("只过邮件一步访问 %s: %d %s", p, code, loc)
		}
	}
	if code, _, _ := n.post("/login/totp", "/account/totp/start", nil); code != 303 {
		t.Errorf("受限凭据提交管理操作: %d", code)
	}
	if code, _, loc := n.post("/login/totp", "/v1/auth/totp/verify", url.Values{"code": {"000000"}}); code != 303 || loc != "/login/totp?e=1" {
		t.Errorf("错误动态码: %d %s", code, loc)
	}
	good := totp(secret[1], s.clock())
	if code, _, loc := n.post("/login/totp", "/v1/auth/totp/verify", url.Values{"code": {good}}); code != 303 || loc != "/overview" {
		t.Fatalf("第二步: %d %s", code, loc)
	}
	if code, page, _ := n.get("/account"); code != 200 || !strings.Contains(page, "已开启") {
		t.Errorf("两步之后: %d", code)
	}
	// 两步登录的每一步都带角色（未知账号的失败记录没有可带的角色）。
	ops, _ := s.auth.Ops(context.Background(), 200)
	for _, o := range ops {
		if strings.HasPrefix(o.Action, "login") && o.Actor == "a@x.test" && o.Role == "" {
			t.Errorf("登录记录没有角色: %+v", o)
		}
	}
	// 记录与日志里没有验证码、动态码、密钥。
	dump := fmt.Sprintf("%+v", ops) + s.logs.String()
	for _, sec := range []string{secret[1], good, s.box.code(t, "a@x.test")} {
		if strings.Contains(dump, sec) {
			t.Errorf("记录或日志里出现了秘密 %q", sec)
		}
	}
}

// 模板与静态资源里没有任何站外地址，也没有脚本（规格 5.3、PRIV-01）。
func TestNoExternalResources(t *testing.T) {
	ext := regexp.MustCompile(`(?i)(https?:)?//[a-z0-9]|<script|@import|url\(`)
	err := fs.WalkDir(webassets.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := fs.ReadFile(webassets.FS, p)
		if m := ext.Find(b); m != nil {
			t.Errorf("%s 含有站外引用或脚本: %q", p, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// 用户可控的文字（这里是邮箱）在页面上被编码。
func TestEscaping(t *testing.T) {
	s := newSite(t)
	u := s.browser()
	evil := `"><img src=x onerror=alert(1)>@x.test`
	u.post("/login", "/v1/auth/email/start", url.Values{"email": {evil}})
	_, page, _ := u.get("/login/code")
	if strings.Contains(page, "<img src=x") {
		t.Error("邮箱未经编码进了页面")
	}
}

// T18：邮件投递有故障时，登录页与验证码页都提示可能收不到、可以重发或联系管理员；恢复后提示消失。
func TestMailFaultBanner(t *testing.T) {
	s := newSite(t)
	s.add("a@x.test", auth.RoleAdmin)
	u := s.browser()
	const banner = "邮件服务当前有故障"
	if _, page, _ := u.get("/login"); strings.Contains(page, banner) {
		t.Fatal("正常时登录页出现故障提示")
	}
	u.post("/login", "/v1/auth/email/start", url.Values{"email": {"a@x.test"}})
	if _, page, _ := u.get("/login/code"); strings.Contains(page, banner) {
		t.Fatal("正常时验证码页出现故障提示")
	}
	s.box.mu.Lock()
	s.box.down = true
	s.box.mu.Unlock()
	if _, page, _ := u.get("/login/code"); !strings.Contains(page, banner) || !strings.Contains(page, "联系管理员") || !strings.Contains(page, "重新发送") {
		t.Fatal("投递故障时验证码页没有提示重发或联系管理员")
	}
	if _, page, _ := u.get("/login?new=1"); !strings.Contains(page, banner) {
		t.Fatal("投递故障时登录页没有提示")
	}
}

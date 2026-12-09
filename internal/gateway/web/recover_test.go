package web

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/gateway/auth"
)

var (
	secretRE = regexp.MustCompile(`密钥：<code>([A-Z2-7]+)</code>`)
	rcodeRE  = regexp.MustCompile(`<span>([a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})</span>`)
)

// enable 在网站上开启动态码，返回种子与恢复码。
func (u *ua) enable(email string) (string, []string) {
	t := u.s.t
	t.Helper()
	u.post("/account", "/account/totp/start", nil)
	_, page, _ := u.post("/account", "/account/totp/begin", url.Values{"code": {u.s.box.code(t, email)}})
	secret := secretRE.FindStringSubmatch(page)[1]
	form := url.Values{"csrf": {csrfRE.FindStringSubmatch(page)[1]}, "code": {totp(secret, u.s.clock())}}
	_, page, _ = u.do("POST", "/account/totp/confirm", form, u.s.ts.URL)
	var codes []string
	for _, m := range rcodeRE.FindAllStringSubmatch(page, -1) {
		codes = append(codes, m[1])
	}
	if len(codes) != 10 {
		t.Fatalf("开启动态码:\n%s", page)
	}
	return secret, codes
}

// confirmSetup 在配对页上用新种子的首码完成绑定，返回结果页。
func (u *ua) confirmSetup(page string) (int, string) {
	u.s.t.Helper()
	m := secretRE.FindStringSubmatch(page)
	if m == nil {
		u.s.t.Fatalf("不是配对页:\n%s", page)
	}
	form := url.Values{"csrf": {csrfRE.FindStringSubmatch(page)[1]}, "code": {totp(m[1], u.s.clock())}}
	code, out, _ := u.do("POST", "/account/totp/confirm", form, u.s.ts.URL)
	return code, out
}

// WEB-03、T17：账号安全页上的换绑、关闭与更换邮箱，以及丢了认证器时的恢复码登录。
func TestAccountRecoveryPages(t *testing.T) {
	s := newSite(t)
	s.add("a@x.test", auth.RoleAdmin)
	u := s.browser()
	u.login("a@x.test")
	secret, codes := u.enable("a@x.test")
	if _, page, _ := u.get("/account"); !strings.Contains(page, "/account/op/rebind") || !strings.Contains(page, "还有 10 个") || strings.Contains(page, "后续版本") {
		t.Fatalf("账号安全页:\n%s", page)
	}

	// 换绑：邮件码加当前动态码，之后扫新码。
	s.advance(31 * time.Second)
	if code, page, _ := u.post("/account/op/rebind", "/account/op/rebind/start", nil); code != 200 || !strings.Contains(page, "认证器上当前的动态码") {
		t.Fatalf("发起换绑: %d", code)
	}
	mail := s.box.code(t, "a@x.test")
	if _, page, _ := u.post("/account/op/rebind", "/account/op/rebind/confirm", url.Values{"code": {mail}, "totp": {"000000"}}); !strings.Contains(page, "不正确") || secretRE.MatchString(page) {
		t.Fatal("错误动态码却给了配对页")
	}
	_, page, _ := u.post("/account/op/rebind", "/account/op/rebind/confirm", url.Values{"code": {mail}, "totp": {totp(secret, s.clock())}})
	newSecret := secretRE.FindStringSubmatch(page)[1]
	if code, out := u.confirmSetup(page); code != 200 || !strings.Contains(out, "认证器已更换") || len(rcodeRE.FindAllString(out, -1)) != 10 {
		t.Fatalf("换绑确认: %d", code)
	}
	if code, _, _ := u.get("/account"); code != 200 {
		t.Fatalf("换绑后当前浏览器: %d", code)
	}

	// 丢了认证器：新浏览器邮件码之后用恢复码。旧恢复码已在换绑时作废。
	s.advance(20 * time.Minute)
	n := s.browser()
	n.login("a@x.test")
	if _, page, _ := n.get("/login/totp"); !strings.Contains(page, `href="/login/recover"`) {
		t.Fatal("动态码页没有恢复码入口")
	}
	if code, _, loc := n.post("/login/recover", "/v1/auth/recover", url.Values{"code": {codes[0]}}); code != 303 || loc != "/login/recover?e=1" {
		t.Fatalf("换绑前的旧恢复码: %d %s", code, loc)
	}
	_, page, _ = u.post("/account/op/codes", "/account/op/codes/start", nil)
	s.advance(31 * time.Second)
	_, page, _ = u.post("/account/op/codes", "/account/op/codes/confirm", url.Values{"code": {s.box.code(t, "a@x.test")}, "totp": {totp(newSecret, s.clock())}})
	fresh := rcodeRE.FindAllStringSubmatch(page, -1)
	if len(fresh) != 10 || !strings.Contains(page, "恢复码已重新生成") {
		t.Fatalf("重新生成恢复码:\n%s", page)
	}
	code, page, _ := n.post("/login/recover", "/v1/auth/recover", url.Values{"code": {fresh[0][1]}})
	if code != 200 || !secretRE.MatchString(page) {
		t.Fatalf("恢复码登录: %d", code)
	}
	// 受限恢复会话进不了任何管理页面，也不能做账号安全页上的操作。
	for _, p := range []string{"/overview", "/account", "/account/op/disable"} {
		if code, _, loc := n.get(p); code != 303 || loc != "/login/recover" {
			t.Errorf("恢复会话访问 %s: %d %s", p, code, loc)
		}
	}
	if code, out := n.confirmSetup(page); code != 200 || !strings.Contains(out, "认证器已更换") {
		t.Fatalf("恢复中确认: %d", code)
	}
	if code, _, _ := n.get("/overview"); code != 200 {
		t.Errorf("恢复后: %d", code)
	}
	if code, _, loc := u.get("/overview"); code != 303 || loc != "/login" {
		t.Errorf("恢复后旧浏览器的会话仍在: %d %s", code, loc)
	}
	recovered := secretRE.FindStringSubmatch(page)[1]

	// 关闭：只有邮件码不行。
	s.advance(31 * time.Second)
	n.post("/account/op/disable", "/account/op/disable/start", nil)
	mail = s.box.code(t, "a@x.test")
	if _, page, _ := n.post("/account/op/disable", "/account/op/disable/confirm", url.Values{"code": {mail}}); !strings.Contains(page, "不正确") {
		t.Fatal("只凭邮件码关掉了动态码")
	}
	if _, page, _ := n.post("/account/op/disable", "/account/op/disable/confirm", url.Values{"code": {mail}, "totp": {totp(recovered, s.clock())}}); !strings.Contains(page, "动态码已关闭") {
		t.Fatalf("关闭:\n%s", page)
	}

	// 更换邮箱：新旧两个地址各一码。
	if _, page, _ := n.post("/account/op/email", "/account/op/email/start", url.Values{"email": {"b@x.test"}}); !strings.Contains(page, "新地址收到的验证码") {
		t.Fatal("没有到填码这一步")
	}
	if _, page, _ := n.post("/account/op/email", "/account/op/email/confirm", url.Values{"email": {"b@x.test"}, "code": {s.box.code(t, "a@x.test")}, "code_new": {s.box.code(t, "b@x.test")}}); !strings.Contains(page, "登录邮箱已改为 b@x.test") {
		t.Fatalf("更换邮箱:\n%s", page)
	}
	if _, page, _ := n.get("/account"); !strings.Contains(page, "<b>b@x.test</b>") {
		t.Error("账号安全页上的邮箱没变")
	}
	ops, _ := s.auth.Ops(t.Context(), 200)
	seen := map[string]bool{}
	for _, o := range ops {
		if o.Result == "ok" {
			seen[o.Action] = true
		}
	}
	for _, a := range []string{"totp.rebind", "totp.codes", "login.recover", "totp.recover", "totp.disable", "account.email"} {
		if !seen[a] {
			t.Errorf("操作记录里没有 %s", a)
		}
		if actionText[a] == "" {
			t.Errorf("%s 没有中文名", a)
		}
	}
}

package web

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/gateway/auth"
)

// 没有登录身份的表单提交按来源限速（WEB-02）：超限回 429，并且不再往操作记录里写“伪造请求”。
func TestPreLoginRateLimit(t *testing.T) {
	s := newSite(t)
	s.srv.cfg.PreLoginN = 5
	u := s.browser()
	u.get("/login") // 领登录前的浏览器标识
	for i := 0; i < 5; i++ {
		if code, _, _ := u.do("POST", "/v1/auth/email/start", url.Values{"email": {"x@x.test"}, "csrf": {"0"}}, "https://evil.test"); code != 403 {
			t.Fatalf("第 %d 次：%d", i+1, code)
		}
	}
	if n := s.ops("request.forged", "denied"); n != 5 {
		t.Fatalf("限额以内的伪造请求应各留一条记录，实际 %d", n)
	}
	for _, path := range []string{"/v1/auth/email/start", "/v1/auth/email/verify"} {
		code, page, _ := u.do("POST", path, url.Values{"email": {"x@x.test"}, "code": {"1"}, "csrf": {"0"}}, "https://evil.test")
		if code != 429 {
			t.Fatalf("%s 超限后应为 429，实际 %d", path, code)
		}
		want(t, page, "请求太频繁")
	}
	if n := s.ops("request.forged", "denied"); n != 5 {
		t.Fatalf("超限的请求不应再写记录，实际 %d 条", n)
	}
	if s.box.count() != 0 {
		t.Fatal("超限的请求不应发信")
	}
	// 已登录的操作不受这项限速影响（它们另有会话与防伪令牌把关）。
	s.srv.cfg.PreLoginN = 60
}

// 默认限额高于同一来源的发信与验证配额之和：正常登录碰不到。
func TestPreLoginDefaultAboveQuotas(t *testing.T) {
	s := newSite(t)
	o := s.auth.Options()
	if s.srv.cfg.PreLoginN < o.SourceSends.N+o.SourceVerifies.N || s.srv.cfg.PreLoginWindow != o.SourceSends.Window {
		t.Fatalf("默认 %d 次/%s，来源发信 %d、验证 %d", s.srv.cfg.PreLoginN, s.srv.cfg.PreLoginWindow, o.SourceSends.N, o.SourceVerifies.N)
	}
}

// 重发间隔之内再点“重新发送”：照实说这次没发，名单内外的邮箱一样。
func TestHeldResendIsSaid(t *testing.T) {
	s := newSite(t)
	s.add("in@x.test", auth.RoleAdmin)
	var pages []string
	for _, email := range []string{"in@x.test", "nobody@x.test"} {
		u := s.browser()
		if code, _, loc := u.post("/login", "/v1/auth/email/start", url.Values{"email": {email}}); code != 303 || loc != "/login/code" {
			t.Fatalf("%s 发起: %d %s", email, code, loc)
		}
		code, _, loc := u.post("/login/code", "/v1/auth/email/start", url.Values{"again": {"1"}})
		if code != 303 || loc != "/login/code?held=1" {
			t.Fatalf("%s 重发: %d %s", email, code, loc)
		}
		_, page, _ := u.get(loc)
		want(t, page, "这一次没有发出新的验证码", "距上次发送不到 1 分钟", "重新发送须间隔 1 分钟")
		pages = append(pages, strings.ReplaceAll(csrfRE.ReplaceAllString(page, ""), auth.MaskEmail(email), ""))
	}
	if pages[0] != pages[1] {
		t.Fatal("名单内外的邮箱看到的页面不一样")
	}
	if s.box.count() != 1 {
		t.Fatalf("应只发出 1 封，实际 %d", s.box.count())
	}
	// 间隔过后可以再发，不再有这句提示。
	s.advance(61 * time.Second)
	u := s.browser()
	u.post("/login", "/v1/auth/email/start", url.Values{"email": {"in@x.test"}})
	if _, page, _ := u.get("/login/code"); strings.Contains(page, "这一次没有发出") {
		t.Fatal("正常发出时不该有“没有发出”的提示")
	}
}

// 页面上的有效期与重发间隔取自配置，不是写死的数字。
func TestDurationsFollowOptions(t *testing.T) {
	s := newSite(t)
	_, page, _ := s.browser().get("/login")
	want(t, page, "5 分钟内有效")
	u := s.user("root@x.test", auth.RoleAdmin)
	if code, page, _ := u.post("/account/op/email", "/account/op/email/start", url.Values{"email": {"new@x.test"}}); code != 200 || !strings.Contains(page, "验证码 5 分钟内有效") {
		t.Fatalf("%d", code)
	}
	// 马上再点一次“重新发送确认邮件”：说明没有发。
	_, page, _ = u.post("/account/op/email", "/account/op/email/start", url.Values{"email": {"new@x.test"}})
	want(t, page, "这一次没有发出新的确认邮件")
}

// 64 KiB 以内的草稿经表单编码后会超过 64 KiB：表单上限不能把合法的草稿挡在外面。
func TestLargeDraftFits(t *testing.T) {
	s := newSite(t)
	seed(s)
	u := s.user("a@x.test", auth.RoleAdmin)
	var b strings.Builder
	b.WriteString(`{"rules":[`)
	for i := 0; b.Len() < 60<<10; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"src":"开发笔记本","dst":"推理机","proto":"tcp","port":%d,"max":"1h"}`, 1000+i)
	}
	b.WriteString(`]}`)
	form := url.Values{"head": {"3:0"}, "body": {b.String()}}
	if n := len(form.Encode()); n <= formLimit || n >= draftFormLimit {
		t.Fatalf("测试数据应落在两个上限之间，实际 %d", n)
	}
	if code, _, loc := u.post("/policy", "/policy/drafts", form); code != 303 || !strings.HasPrefix(loc, "/policy?submitted=") {
		t.Fatalf("大草稿应能提交：%d %s", code, loc)
	}
	// 真的太大：给说明页，不是一行裸文本。
	form.Set("body", strings.Repeat("开", draftFormLimit))
	code, page, _ := u.post("/policy", "/policy/drafts", form)
	if code != 413 {
		t.Fatalf("超限应为 413，实际 %d", code)
	}
	want(t, page, "内容太长", "<html")
	// 其他表单仍是 64 KiB。
	if code, _, _ := u.post("/accounts", "/accounts", url.Values{"email": {strings.Repeat("a", formLimit+1)}, "role": {"auditor"}}); code != 413 {
		t.Fatalf("普通表单超限应为 413，实际 %d", code)
	}
}

// 添加账号失败时分开说原因并把填过的内容留在表单里；管理员改了自己的账号后说明为什么要重新登录。
func TestAccountMessages(t *testing.T) {
	s := newSite(t)
	adm := s.user("root@x.test", auth.RoleAdmin)
	s.add("two@x.test", auth.RoleAdmin)
	code, page, _ := adm.post("/accounts", "/accounts", url.Values{"email": {"two@x.test"}, "role": {"operator"}})
	if code != 409 {
		t.Fatalf("已存在: %d", code)
	}
	want(t, page, "这个邮箱已经在名单里", `value="two@x.test"`, `<option value="operator" selected>`)
	if strings.Contains(page, "格式不正确") {
		t.Fatal("已存在时不该说格式不正确")
	}
	code, page, _ = adm.post("/accounts", "/accounts", url.Values{"email": {"not-an-email"}, "role": {"auditor"}})
	if code != 400 {
		t.Fatalf("坏邮箱: %d", code)
	}
	want(t, page, "邮箱格式不正确", `value="not-an-email"`)
	if s.ops("account.add", "failed") != 2 {
		t.Fatal("两次失败都应留痕")
	}

	list, _ := s.auth.Accounts(context.Background())
	var self int64
	for _, a := range list {
		if a.Email == "root@x.test" {
			self = a.ID
		}
	}
	code, page, _ = adm.post("/accounts", fmt.Sprintf("/accounts/%d", self), url.Values{"role": {"auditor"}, "disabled": {"0"}})
	if code != 200 {
		t.Fatalf("改自己: %d", code)
	}
	want(t, page, "已修改你自己的账号", "请重新登录", `href="/login"`)
	if code, _, loc := adm.get("/overview"); code != 303 || loc != "/login" {
		t.Fatalf("改自己后旧会话应失效: %d %s", code, loc)
	}
}

// 审计页的筛选只接受三种结果，在库里筛；总览的“被拒绝”在库里数，不受最近若干条的窗口影响。
func TestAuditFilterAndDeniedCount(t *testing.T) {
	s := newSite(t)
	seed(s)
	u := s.user("root@x.test", auth.RoleAdmin)
	ctx := context.Background()
	if err := s.auth.Log(ctx, auth.Op{Actor: "early@x.test", Action: "access.denied", Result: "denied", Detail: "最早的一条"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 320; i++ {
		if err := s.auth.Log(ctx, auth.Op{Actor: "root@x.test", Action: "logout", Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	_, page, _ := u.get("/audit?result=denied")
	want(t, page, "最早的一条")
	if _, page, _ = u.get("/audit"); strings.Contains(page, "最早的一条") {
		t.Fatal("测试前提：不筛选时这条应已在 300 条之外")
	}
	if code, page, _ := u.get("/audit?result=%27%20or%201=1"); code != 200 || strings.Contains(page, "没有符合这个筛选条件") {
		t.Fatalf("不认识的筛选值应按“全部”处理：%d", code)
	}
	// 那条被拒绝的记录排在 200 条之外，旧做法（在最近 200 条里数）会显示 0。
	_, page, _ = u.get("/overview")
	want(t, page, "<span>近 24 小时被拒绝的操作</span><b>1</b>")
}

// 设备搜索词按字符截断：100 个汉字以上不会切出半个字。
func TestLongQueryKeepsWholeRunes(t *testing.T) {
	s := newSite(t)
	seed(s)
	u := s.user("root@x.test", auth.RoleAdmin)
	code, page, _ := u.get("/devices?q=" + url.QueryEscape(strings.Repeat("开", 101)))
	if code != 200 || strings.Contains(page, "�") {
		t.Fatalf("%d，页面里有被切坏的字符", code)
	}
}

// 填草稿期间会话失效：内容原样还给提交者去复制，不保存；不是从本站发出的提交不回显。
func TestDraftLostOnExpiredSession(t *testing.T) {
	s := newSite(t)
	seed(s)
	u := s.user("a@x.test", auth.RoleAdmin)
	_, page, _ := u.get("/policy")
	m := csrfRE.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("策略页上没有防伪令牌")
	}
	body := `{"rules":[{"src":"开发笔记本","dst":"推理机","proto":"tcp","port":18473,"max":"1h"}]}`
	form := url.Values{"csrf": {m[1]}, "head": {"3:0"}, "body": {body}, "note": {"<b>说明</b>"}}
	if code, _, _ := u.post("/overview", "/v1/auth/logout", nil); code != 303 {
		t.Fatalf("注销：%d", code)
	}
	code, out, _ := u.do("POST", "/policy/drafts", form, s.ts.URL)
	if code != 401 {
		t.Fatalf("会话失效应为 401，实际 %d", code)
	}
	want(t, out, "草稿没有保存", "&#34;port&#34;:18473", "&lt;b&gt;说明&lt;/b&gt;", `href="/login"`)
	if strings.Contains(out, "<b>说明</b>") {
		t.Error("回显的内容没有转义")
	}
	if code, out, _ := u.do("POST", "/policy/drafts", form, "https://evil.test"); code != 401 || strings.Contains(out, "18473") {
		t.Errorf("别的来源的提交不应回显：%d", code)
	}
	u.login("a@x.test")
	_, page, _ = u.get("/policy")
	if strings.Contains(page, "18473") {
		t.Error("失效会话提交的草稿不应被保存")
	}
}

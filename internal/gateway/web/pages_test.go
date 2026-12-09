package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
)

// fakeNet 是页面测试用的组网状态。草稿的“先到先得”规则照 gwsync 的写；
// 真实实现的并发与差异由 internal/gateway/sync 的测试和实验网脚本覆盖。
type fakeNet struct {
	mu      sync.Mutex
	devs    []gwsync.Device
	policy  gwsync.PolicyView
	drafts  []gwsync.Draft
	now     func() time.Time
	signed  int // 被调用“签署”的次数：网站永远不该触发
	resolve []string
}

func (f *fakeNet) Devices(context.Context) ([]gwsync.Device, error) { return f.devs, nil }
func (f *fakeNet) Policy(context.Context) (*gwsync.PolicyView, error) {
	p := f.policy
	return &p, nil
}
func (f *fakeNet) head() gwsync.Head {
	h := gwsync.Head{Version: f.policy.Version}
	for _, d := range f.drafts {
		if d.State == gwsync.DraftPending && d.ID > h.DraftID {
			h.DraftID = d.ID
		}
	}
	return h
}
func (f *fakeNet) DraftHead(context.Context) (gwsync.Head, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.head(), nil
}
func (f *fakeNet) ParseDraft(body []byte) ([]control.DraftRule, error) {
	var file control.DraftFile
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, fmt.Errorf("%w: 不是合法的 JSON 策略文件", gwsync.ErrDraftInvalid)
	}
	return file.Rules, nil
}
func (f *fakeNet) SubmitDraft(_ context.Context, expect gwsync.Head, rules []control.DraftRule, note, author string) (*gwsync.Draft, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if h := f.head(); h != expect {
		c := &gwsync.ConflictError{Head: h}
		for i := range f.drafts {
			if f.drafts[i].ID == h.DraftID && h.DraftID != expect.DraftID {
				c.Other, c.Lines = &f.drafts[i], f.drafts[i].Lines()
			}
		}
		return nil, c
	}
	d := gwsync.Draft{ID: int64(len(f.drafts) + 1), BaseVersion: f.policy.Version, Rules: rules, Note: note, Author: author, State: gwsync.DraftPending, CreatedAt: f.now().Unix()}
	f.drafts = append(f.drafts, d)
	return &d, nil
}
func (f *fakeNet) Drafts(_ context.Context, pendingOnly bool, _ int) ([]gwsync.Draft, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []gwsync.Draft{}
	for i := len(f.drafts) - 1; i >= 0; i-- {
		if !pendingOnly || f.drafts[i].State == gwsync.DraftPending {
			out = append(out, f.drafts[i])
		}
	}
	return out, nil
}
func (f *fakeNet) Draft(_ context.Context, id int64) (*gwsync.Draft, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.drafts {
		if f.drafts[i].ID == id {
			d := f.drafts[i]
			d.Stale = d.State == gwsync.DraftPending && d.BaseVersion != f.policy.Version
			return &d, nil
		}
	}
	return nil, gwsync.ErrNoDraft
}
func (f *fakeNet) ResolveDraft(_ context.Context, id int64, state, by, reason string, _ uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if state == gwsync.DraftSigned {
		f.signed++
	}
	for i := range f.drafts {
		if f.drafts[i].ID == id {
			if f.drafts[i].State != gwsync.DraftPending {
				return gwsync.ErrDraftState
			}
			f.drafts[i].State, f.drafts[i].ResolvedBy, f.drafts[i].Reason = state, by, reason
			f.resolve = append(f.resolve, by)
			return nil
		}
	}
	return gwsync.ErrNoDraft
}

type fakeEnroll struct{ list []enroll.Enrollment }

func (f *fakeEnroll) Pending(context.Context) ([]enroll.Enrollment, error) { return f.list, nil }

const evilName = `<script>alert(1)</script>"x`

func seed(s *site) {
	now := s.clock().Unix()
	s.net.devs = []gwsync.Device{
		{DeviceID: "dev-a", Name: "开发笔记本", IP: "10.77.0.2", Fingerprint: "aaaa1111", CertFingerprint: "cccc1", Presence: gwsync.PresenceOnline, LastSync: now - 5, Published: 3, Delivered: 3, AckVersion: 3, AckApplied: true, AckAt: now - 4},
		{DeviceID: "dev-b", Name: "推理机", IP: "10.77.0.3", Fingerprint: "bbbb2222", CertFingerprint: "cccc2", Presence: gwsync.PresenceStale, LastSync: now - 900, Published: 3, Delivered: 2, AckVersion: 2, AckApplied: true, AckAt: now - 900},
		{DeviceID: "dev-c", Name: evilName, IP: "10.77.0.4", Fingerprint: "dddd3333", CertFingerprint: "cccc3", Presence: gwsync.PresenceOnline, LastSync: now - 3, Published: 3, Delivered: 3, AckVersion: 3, AckApplied: false, AckReason: "nft: <b>规则装不上</b>", AckAt: now - 2},
		{DeviceID: "dev-d", Name: "新设备", IP: "10.77.0.5", Fingerprint: "eeee4444", CertFingerprint: "cccc4", Presence: gwsync.PresenceUnknown, Published: 3},
	}
	s.net.policy = gwsync.PolicyView{Version: 3, IssuedAt: now - 60, Rules: []gwsync.RuleView{{SrcID: "dev-a", DstID: "dev-b", SrcName: "开发笔记本", DstName: "推理机", Proto: "tcp", Port: 22, MaxSeconds: 3600}}}
	s.enr.list = []enroll.Enrollment{{ID: "req-1", Name: `新来的<i>`, VirtualIP: "10.77.0.9", Fingerprint: "ffff5555", CreatedAt: s.clock()}}
}

func (s *site) user(email string, role auth.Role) *ua {
	s.t.Helper()
	if _, err := s.auth.AddAccount(context.Background(), email, role); err != nil {
		s.t.Fatal(err)
	}
	s.advance(16 * time.Minute) // 让发信配额翻篇
	u := s.browser()
	u.login(email)
	return u
}

func (s *site) ops(action, result string) (n int) {
	list, err := s.auth.Ops(context.Background(), 500)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, o := range list {
		if o.Action == action && o.Result == result {
			n++
		}
	}
	return
}

func want(t *testing.T, page string, subs ...string) {
	t.Helper()
	for _, x := range subs {
		if !strings.Contains(page, x) {
			t.Errorf("页面上应有 %q", x)
		}
	}
}

// 未登录不能看任何页面。
func TestPagesNeedLogin(t *testing.T) {
	s := newSite(t)
	u := s.browser()
	for _, p := range []string{"/overview", "/devices", "/policy", "/policy/drafts/1", "/audit", "/accounts"} {
		if code, _, loc := u.get(p); code != 303 || loc != "/login" {
			t.Errorf("%s: %d %s", p, code, loc)
		}
	}
}

// GW-03、X03 的显示：三态分开，来源写明；设备报告的失败原因原样（编码后）显示。
func TestPolicyTriStateAndEscaping(t *testing.T) {
	s := newSite(t)
	seed(s)
	u := s.user("ro@x.test", auth.RoleAuditor)
	code, page, _ := u.get("/policy")
	if code != 200 {
		t.Fatal(code)
	}
	want(t, page, "版本 3", "网关记录", "设备签名确认", "已生效", "应用失败", "不是当前版本", "尚未送达", "未送达",
		"nft: &lt;b&gt;规则装不上&lt;/b&gt;", "&lt;script&gt;alert(1)&lt;/script&gt;", "最长 1 小时", "你的角色是只读的")
	if strings.Contains(page, "<script") || strings.Contains(page, "<b>规则装不上") {
		t.Error("设备名或失败原因未经编码")
	}
	if strings.Contains(page, `action="/policy/drafts"`) {
		t.Error("只读角色不应看到草稿表单")
	}
	_, page, _ = u.get("/devices")
	want(t, page, "近期在线", "状态陈旧", "状态未知", "从未同步", "aaaa1111", "cccc1", "新来的&lt;i&gt;", "ffff5555", "网站不能批准入网")
	if strings.Contains(page, "离线") {
		t.Error("没有明确证据不应显示“离线”")
	}
	_, page, _ = u.get("/devices?q=" + url.QueryEscape("推理"))
	if !strings.Contains(page, "bbbb2222") || strings.Contains(page, "aaaa1111") {
		t.Error("按名称搜索")
	}
	_, page, _ = u.get("/devices?q=10.77.0.2")
	if !strings.Contains(page, "aaaa1111") || strings.Contains(page, "bbbb2222") {
		t.Error("按地址搜索")
	}
	_, page, _ = u.get("/devices?q=" + url.QueryEscape(`"><script>x`))
	if strings.Contains(page, "<script>x") {
		t.Error("搜索词未经编码")
	}
	_, page, _ = u.get("/overview")
	want(t, page, "近期在线 2 · 状态陈旧 1 · 状态未知 1", "已生效 1 · 待确认 2 · 失败 1", "不等于没有连接发生", "不等于已经允许访问")
	_, page, _ = u.get("/audit")
	want(t, page, "暂无资料", "不等于")
}

// WEB-04、T14：只读角色改策略、管账号一律 403 并留痕；受限操作者不能管账号。
func TestRoleEnforcement(t *testing.T) {
	s := newSite(t)
	seed(s)
	ro, op := s.user("ro@x.test", auth.RoleAuditor), s.user("op@x.test", auth.RoleOperator)
	body := `{"rules":[]}`
	if code, _, _ := ro.post("/account", "/policy/drafts", url.Values{"head": {"3:0"}, "body": {body}}); code != 403 {
		t.Errorf("只读提交草稿: %d", code)
	}
	if len(s.net.drafts) != 0 {
		t.Fatal("只读角色的草稿被保存了")
	}
	if code, _, _ := ro.get("/accounts"); code != 403 {
		t.Errorf("只读看账号管理: %d", code)
	}
	if code, _, _ := op.get("/accounts"); code != 403 {
		t.Errorf("操作者看账号管理: %d", code)
	}
	if code, _, _ := op.post("/account", "/accounts", url.Values{"email": {"evil@x.test"}, "role": {"admin"}}); code != 403 {
		t.Errorf("操作者加账号: %d", code)
	}
	if code, _, _ := op.post("/account", "/accounts/1", url.Values{"role": {"admin"}, "disabled": {"0"}}); code != 403 {
		t.Errorf("操作者改账号: %d", code)
	}
	if n := s.ops("access.denied", "denied"); n != 5 {
		t.Errorf("越权应留 5 条记录，实际 %d", n)
	}
	list, _ := s.auth.Accounts(context.Background())
	if len(list) != 2 {
		t.Errorf("账号数 %d", len(list))
	}
	// 操作者能提交；不带防伪令牌或来源不对的提交被拒。
	if code, _, loc := op.post("/policy", "/policy/drafts", url.Values{"head": {"3:0"}, "body": {body}, "note": {"清空"}}); code != 303 || loc != "/policy?submitted=1" {
		t.Fatalf("操作者提交草稿: %d %s", code, loc)
	}
	if code, _, _ := op.do("POST", "/policy/drafts", url.Values{"head": {"3:1"}, "body": {body}, "csrf": {"x"}}, s.ts.URL); code != 403 {
		t.Errorf("错误的防伪令牌: %d", code)
	}
	// 另一位操作者不能撤回别人的草稿；只读角色也不能；提交者本人可以。
	op2 := s.user("op2@x.test", auth.RoleOperator)
	if code, _, _ := op2.post("/policy", "/policy/drafts/1/withdraw", nil); code != 403 {
		t.Errorf("他人撤回: %d", code)
	}
	if code, _, _ := ro.post("/account", "/policy/drafts/1/withdraw", nil); code != 403 {
		t.Errorf("只读撤回: %d", code)
	}
	if s.net.drafts[0].State != gwsync.DraftPending {
		t.Fatal("草稿被无权者撤回")
	}
	if code, _, loc := op.post("/policy/drafts/1", "/policy/drafts/1/withdraw", nil); code != 303 || loc != "/policy" {
		t.Errorf("本人撤回: %d %s", code, loc)
	}
	if code, _, _ := op.post("/policy", "/policy/drafts/1/withdraw", nil); code != 409 {
		t.Errorf("重复撤回: %d", code)
	}
	if s.net.signed != 0 {
		t.Error("网站触发了签署")
	}
}

// X03：两个人基于同一状态提交，后到的得到 409 与差异；看过后再提交才成功。
func TestDraftConflictShowsDiff(t *testing.T) {
	s := newSite(t)
	seed(s)
	a, b := s.user("a@x.test", auth.RoleAdmin), s.user("b@x.test", auth.RoleOperator)
	mine := `{"rules":[{"src":"开发笔记本","dst":"推理机","proto":"tcp","port":22,"max":"1h"},{"src":"开发笔记本","dst":"推理机","proto":"tcp","port":443}]}`
	theirs := `{"rules":[{"src":"开发笔记本","dst":"推理机","proto":"tcp","port":8080,"max":"8h"}]}`
	// 两人都打开了页面（Head 都是 3:0）。
	_, pa, _ := a.get("/policy")
	want(t, pa, `name="head" value="3:0"`)
	csrfB := csrfRE.FindStringSubmatch(func() string { _, p, _ := b.get("/policy"); return p }())[1]
	if code, _, _ := a.post("/policy", "/policy/drafts", url.Values{"head": {"3:0"}, "body": {theirs}}); code != 303 {
		t.Fatal(code)
	}
	code, page, _ := b.do("POST", "/policy/drafts", url.Values{"csrf": {csrfB}, "head": {"3:0"}, "body": {mine}, "note": {"加 443"}}, s.ts.URL)
	if code != 409 {
		t.Fatalf("后到的提交应为 409，实际 %d", code)
	}
	want(t, page, "没有保存", "a@x.test", "草稿 1", "- 开发笔记本 → 推理机  tcp/8080  单次最长 8 小时", "+ 开发笔记本 → 推理机  tcp/443  不限时长",
		`name="head" value="3:1"`, "加 443", "&#34;port&#34;:443")
	if len(s.net.drafts) != 1 {
		t.Fatal("冲突的草稿被保存了")
	}
	// 看过差异后基于新状态再提交。
	if code, _, loc := b.do("POST", "/policy/drafts", url.Values{"csrf": {csrfB}, "head": {"3:1"}, "body": {mine}}, s.ts.URL); code != 303 || loc != "/policy?submitted=2" {
		t.Fatalf("重新提交: %d %s", code, loc)
	}
	// 已发布版本变化同样算冲突。
	s.net.mu.Lock()
	s.net.policy.Version = 4
	s.net.mu.Unlock()
	if code, page, _ := b.do("POST", "/policy/drafts", url.Values{"csrf": {csrfB}, "head": {"3:2"}, "body": {mine}}, s.ts.URL); code != 409 || !strings.Contains(page, "已发布的策略已经是版本 4") {
		t.Errorf("版本变化: %d", code)
	}
	// 内容不合法：400，原文留在表单里。
	if code, page, _ := b.do("POST", "/policy/drafts", url.Values{"csrf": {csrfB}, "head": {"4:2"}, "body": {"{oops"}}, s.ts.URL); code != 400 || !strings.Contains(page, "{oops") {
		t.Errorf("坏内容: %d", code)
	}
	_, page, _ = a.get("/policy/drafts/2")
	want(t, page, "b@x.test", "+ 开发笔记本 → 推理机  tcp/443  不限时长", "撤回这份草稿", "不能再签署")
	if s.ops("policy.draft", "ok") != 2 || s.ops("policy.draft", "failed") != 3 {
		t.Errorf("草稿记录 ok=%d failed=%d", s.ops("policy.draft", "ok"), s.ops("policy.draft", "failed"))
	}
}

// 账号管理：管理员可加、改、停用；最后一位管理员不能被降级；变更后对方会话立即失效。
func TestAccountAdmin(t *testing.T) {
	s := newSite(t)
	adm := s.user("root@x.test", auth.RoleAdmin)
	op := s.user("op@x.test", auth.RoleOperator)
	if code, page, _ := adm.post("/accounts", "/accounts", url.Values{"email": {"new@x.test"}, "role": {"auditor"}}); code != 200 || !strings.Contains(page, "已添加 new@x.test") {
		t.Fatalf("添加: %d", code)
	}
	if code, _, _ := adm.post("/accounts", "/accounts", url.Values{"email": {"new@x.test"}, "role": {"auditor"}}); code != 400 {
		t.Errorf("重复添加: %d", code)
	}
	if code, _, _ := adm.post("/accounts", "/accounts", url.Values{"email": {"z@x.test"}, "role": {"root"}}); code != 400 {
		t.Errorf("坏角色: %d", code)
	}
	list, _ := s.auth.Accounts(context.Background())
	id := map[string]int64{}
	for _, a := range list {
		id[a.Email] = a.ID
	}
	if code, _, _ := op.get("/policy"); code != 200 {
		t.Fatal(code)
	}
	if code, _, _ := adm.post("/accounts", fmt.Sprintf("/accounts/%d", id["op@x.test"]), url.Values{"role": {"auditor"}, "disabled": {"0"}}); code != 200 {
		t.Fatalf("改角色: %d", code)
	}
	if code, _, loc := op.get("/policy"); code != 303 || loc != "/login" {
		t.Errorf("改角色后旧会话应失效: %d %s", code, loc)
	}
	if code, page, _ := adm.post("/accounts", fmt.Sprintf("/accounts/%d", id["root@x.test"]), url.Values{"role": {"auditor"}, "disabled": {"0"}}); code != 409 || !strings.Contains(page, "最后一位") {
		t.Errorf("降级最后一位管理员: %d", code)
	}
	if code, _, _ := adm.post("/accounts", "/accounts/9999", url.Values{"role": {"auditor"}, "disabled": {"0"}}); code != 404 {
		t.Errorf("不存在的账号: %d", code)
	}
	_, page, _ := adm.get("/audit")
	want(t, page, "添加账号", "修改账号", "new@x.test", "最后一位管理员")
}

// 界面细节（UX-01、GW-04、OPS-04）：导航角标给出待办数，总览列出最近操作，
// 时长、角色、动作都写成中文，不出现 8h0m0s、operator、policy.draft 这类内部写法；
// 草稿编辑器平时收起，出错时展开并保留已填内容。
func TestReadablePages(t *testing.T) {
	s := newSite(t)
	seed(s)
	op := s.user("op@x.test", auth.RoleOperator)
	_, page, _ := op.get("/overview")
	want(t, page, `待审批的入网申请</span>1</span>`, "最近的操作", "查看全部操作记录", "登录")
	if strings.Contains(page, "m0s") {
		t.Error("总览上出现了未翻译的时长")
	}
	_, page, _ = op.get("/policy")
	want(t, page, `<details class="card fold">`, "提出对策略的修改")
	csrf := field(page, "csrf")
	code, page, _ := op.do("POST", "/policy/drafts", url.Values{"csrf": {csrf}, "head": {field(page, "head")}, "body": {"{oops"}}, s.ts.URL)
	if code != 400 {
		t.Fatal(code)
	}
	want(t, page, `<details class="card fold" open>`, "{oops", "没有保存：")
	_, page, _ = op.get("/audit")
	want(t, page, "受限操作者", "提交策略草稿", "失败")
	for _, raw := range []string{">operator<", "policy.draft", ">login<", "版本冲突"} {
		if strings.Contains(page, raw) {
			t.Errorf("审计页出现内部写法 %q", raw)
		}
	}
	_, page, _ = op.get("/audit?result=denied")
	want(t, page, "没有符合这个筛选条件的记录")
	_, page, _ = op.get("/devices")
	want(t, page, "dev-a", `placeholder="按名称、组网地址或指纹开头查找"`)
}

func TestDurationText(t *testing.T) {
	for d, w := range map[time.Duration]string{8 * time.Hour: "8 小时", 90 * time.Minute: "1 小时 30 分钟", 45 * time.Second: "45 秒", 2 * time.Minute: "2 分钟", 0: "0 秒"} {
		if g := control.DurationText(d); g != w {
			t.Errorf("%v: %q，应为 %q", d, g, w)
		}
	}
}

// field 从页面里取一个表单字段的值。
func field(page, name string) string {
	i := strings.Index(page, `name="`+name+`" value="`)
	if i < 0 {
		return ""
	}
	rest := page[i+len(`name="`+name+`" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

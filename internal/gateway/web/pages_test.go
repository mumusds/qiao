package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/recovery"
	"github.com/mumusds/qiao/internal/release"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/version"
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
	grants  []gwsync.GrantView
	events  []gwsync.AuditEvent
	gaps    []gwsync.AuditGap
	rejects []gwsync.AuditReject
	revoked []gwsync.Device
	rec     recovery.State
	health  store.Health
	fresh   gwsync.Freshness
	backup  *gwsync.BackupRecord
}

func (f *fakeNet) Recovery() recovery.State { return f.rec }
func (f *fakeNet) Storage() store.Health    { return f.health }
func (f *fakeNet) Freshness(context.Context) (gwsync.Freshness, error) {
	return f.fresh, nil
}

func (f *fakeNet) RevokedDevices() []gwsync.Device { return f.revoked }

func (f *fakeNet) Leaves(context.Context) ([]control.LeaveItem, error) {
	out := []control.LeaveItem{}
	for _, d := range f.devs {
		if d.LeaveAt != 0 {
			out = append(out, control.LeaveItem{DeviceID: d.DeviceID, RequestedAt: d.LeaveAt})
		}
	}
	return out, nil
}

func (f *fakeNet) LastBackup(context.Context) (*gwsync.BackupRecord, error) { return f.backup, nil }

func (f *fakeNet) Devices(context.Context) ([]gwsync.Device, error)   { return f.devs, nil }
func (f *fakeNet) Grants(context.Context) ([]gwsync.GrantView, error) { return f.grants, nil }
func (f *fakeNet) AuditEvents(context.Context, string, int) ([]gwsync.AuditEvent, error) {
	return f.events, nil
}
func (f *fakeNet) AuditGaps(context.Context) ([]gwsync.AuditGap, error) { return f.gaps, nil }
func (f *fakeNet) AuditRejects(context.Context, int) ([]gwsync.AuditReject, error) {
	return f.rejects, nil
}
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
	for _, p := range []string{"/overview", "/devices", "/policy", "/policy/drafts/1", "/audit", "/grants", "/accounts"} {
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
	want(t, page, "还没有设备上报授权事件", "没有连接记录")
	_, page, _ = u.get("/grants")
	want(t, page, "还没有设备上报授权", "网站不能批准、修改或撤回")
}

// ADR 0017：授权页与审计页只转述设备签名上报的事件；以目的端为准，两端不一致、日志缺口都照实显示；没有任何操作入口。
func TestGrantsAndDeviceEvents(t *testing.T) {
	s := newSite(t)
	seed(s)
	now := time.Now().Unix() // 页面按真实时钟判断是否到期
	side := func(kind string, na int64) gwsync.GrantSide {
		return gwsync.GrantSide{Kind: kind, At: now - 60, NotBefore: now - 60, NotAfter: na}
	}
	s.net.grants = []gwsync.GrantView{
		{RequestID: "r1", SrcID: "d1", DstID: "d2", SrcName: "甲", DstName: "乙", Proto: "tcp", Port: 22, At: now - 60,
			Src: side(core.AuditGrantActive, 0), Dst: side(core.AuditGrantApplied, 0)},
		{RequestID: "r2", SrcID: "d1", DstID: "d2", SrcName: "甲", DstName: "乙", Proto: core.ProtoAny, At: now - 50,
			Src: side(core.AuditGrantActive, 0), Dst: side(core.AuditGrantWithdrawn, 0)},
		{RequestID: "r3", SrcID: "d2", DstID: "<b>x</b>", DstName: "", Proto: "udp", Port: 53, At: now - 40, Src: side(core.AuditRequestSent, 0)},
		{RequestID: "r4", SrcID: "d1", DstID: "d2", SrcName: "甲", DstName: "乙", Proto: "tcp", Port: 80, At: now - 30,
			Dst: side(core.AuditGrantApplied, now-10)},
	}
	s.net.events = []gwsync.AuditEvent{{DeviceID: "d2", DeviceName: "乙", PeerID: "d1", PeerName: "甲",
		AuditEvent: core.AuditEvent{At: now - 60, Kind: core.AuditGrantApproved, Direction: "in", RequestID: "r1", Proto: "tcp", Port: 22}}}
	s.net.gaps = []gwsync.AuditGap{{DeviceID: "d1", DeviceName: "甲", Kind: "missing", From: 2, To: 4, At: now}}
	s.net.rejects = []gwsync.AuditReject{{DeviceID: "d2", DeviceName: "乙", Reason: "签名不符", At: now}}
	u := s.user("ro@x.test", auth.RoleAuditor)
	code, page, _ := u.get("/grants")
	if code != 200 {
		t.Fatal(code)
	}
	want(t, page, "生效中或等待批准的 2 条", "tcp/22", "生效中", "直到撤回", "全部端口", "已撤回", "来源端的说法不同：生效中",
		"只有来源端上报", "&lt;b&gt;x&lt;/b&gt;", "已到期", "只有目的端上报", "有设备的日志不完整")
	if strings.Contains(page, "<form") && strings.Contains(page, "/grants") && strings.Contains(page, `action="/grants`) {
		t.Error("授权页不应有任何提交入口")
	}
	if strings.Contains(page, "<b>x</b>") {
		t.Error("设备编号未经编码")
	}
	_, page, _ = u.get("/audit")
	want(t, page, "日志不完整", "第 2～4 批没有收到", "拒收", "签名不符", "乙", "批准", "tcp/22")
	// 已撤销的设备单列一节；没有时不出现这一节。
	if _, page, _ = u.get("/devices"); strings.Contains(page, "已撤销的设备") {
		t.Error("没有被撤销的设备时不应出现这一节")
	}
	s.net.revoked = []gwsync.Device{{DeviceID: "d9", Name: "<i>旧机</i>", IP: "10.77.0.9", Fingerprint: "SHA256:ffff"}}
	// T07“界面标注缺报”：没有签名确认按当前撤销名单执行的成员逐个列出。
	saved := s.net.devs
	s.net.devs = []gwsync.Device{{DeviceID: "d1", Name: "甲", Revocation: 3, AckRevocation: 3, LastSync: now},
		{DeviceID: "d2", Name: "<b>乙</b>", Revocation: 3, AckRevocation: 2, LastSync: now - 600}, {DeviceID: "d3", Name: "丙", Revocation: 3}}
	_, page, _ = u.get("/devices")
	want(t, page, "已撤销的设备", "&lt;i&gt;旧机&lt;/i&gt;", "10.77.0.9", "原有的授权不会继承", "撤销名单版本 3", "2 台未确认", "&lt;b&gt;乙&lt;/b&gt;</b>（最后同步", "丙</b>（从未同步）")
	if strings.Contains(page, "甲</b>（") {
		t.Error("已确认的甲不应列为未确认")
	}
	s.net.devs[1].AckRevocation, s.net.devs[2].AckRevocation = 3, 4
	_, page, _ = u.get("/devices")
	want(t, page, "全部 3 台已确认")
	s.net.devs = saved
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

// 证书到期提醒（T19）：横幅里的命令参数可以直接复制（分钟级阈值不写成 0h）；网关自身证书同样提醒。
func TestCertExpiryNotices(t *testing.T) {
	s := newSite(t)
	now := time.Now() // 页面用真实时钟判断到期
	s.srv.cfg.CertWarnBefore = 7 * time.Minute
	s.srv.cfg.GatewayCertNotAfter = now.Add(3 * time.Minute).Unix()
	s.net.devs = []gwsync.Device{
		{DeviceID: "dev-a", Name: "soon", CertNotAfter: now.Add(5 * time.Minute).Unix()},
		{DeviceID: "dev-c", Name: "fine", CertNotAfter: now.Add(time.Hour).Unix()},
	}
	op := s.user("op@x.test", auth.RoleOperator)
	_, page, _ := op.get("/overview")
	want(t, page, "有 1 台设备的证书在 7 分钟内到期", "qiao-admin renew --due 7m", "网关的隧道证书将于")
	_, page, _ = op.get("/devices")
	if n := strings.Count(page, ">即将到期<"); n != 1 {
		t.Errorf("设备页：即将到期 %d 处，应 1 处", n)
	}
	s.srv.cfg.GatewayCertNotAfter = -1
	_, page, _ = op.get("/overview")
	want(t, page, "网关的隧道证书无效或已过期")
	s.srv.cfg.CertWarnBefore, s.srv.cfg.GatewayCertNotAfter = 240*time.Hour, 0
	s.net.devs = s.net.devs[1:]
	_, page, _ = op.get("/overview")
	want(t, page, "qiao-admin renew --due 240h")
	if strings.Contains(page, "网关的隧道证书") {
		t.Error("网关没有隧道证书时不该提示它的证书")
	}
}

// 恢复模式（T10、ADR 0020）：总览页说明暂停了什么、何时解除；解除后不再显示。
func TestRecoveryNotice(t *testing.T) {
	s := newSite(t)
	s.net.rec = recovery.State{Active: true, RestoredAt: time.Now().Unix()}
	op := s.user("op@x.test", auth.RoleOperator)
	_, page, _ := op.get("/overview")
	want(t, page, "网关处于恢复模式", "恢复码与独立恢复凭据已作废")
	s.net.rec.Active = false
	if _, page, _ = op.get("/overview"); strings.Contains(page, "恢复模式") {
		t.Error("解除后仍显示恢复模式")
	}
}

// 网关健康（GW-06；T12）：存储故障、签名器停推与证明到期、中继限速受影响的设备，各在总览上一条横幅，正常时没有。
func TestOverviewHealth(t *testing.T) {
	s := newSite(t)
	op := s.user("op@x.test", auth.RoleOperator)
	now := s.srv.now()
	s.net.devs = []gwsync.Device{{DeviceID: "dev-a", Name: "开发笔记本", IP: "10.77.0.2"}}
	s.net.fresh = gwsync.Freshness{IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(4 * time.Minute).Unix()}
	_, page, _ := op.get("/overview")
	for _, no := range []string{"网关存储故障", "状态签名器已", "状态证明已于", "中继限速"} {
		if strings.Contains(page, no) {
			t.Errorf("正常时不应出现 %q", no)
		}
	}
	s.net.health = store.Health{Err: "database or disk is full", Since: now.Add(-time.Minute)}
	s.net.fresh.IssuedAt = now.Add(-5 * time.Minute).Unix() // 寿命 9 分钟，已过一半
	s.srv.cfg.RelayLimited = func() []RelayHit {
		return []RelayHit{{IP: netip.MustParseAddr("10.77.0.2"), Drops: 42, Last: now.Unix()}, {IP: netip.MustParseAddr("10.77.0.9"), Drops: 1, Last: now.Unix()}}
	}
	_, page, _ = op.get("/overview")
	want(t, page, "网关存储故障", "网关的库写不进", "全部设备将于", "腾出网关状态目录所在磁盘的空间",
		"状态签名器已 5 分钟没有推来新状态", "qiao-admin signer",
		"中继限速：2 台设备", "开发笔记本", "10.77.0.2", "丢弃 42 个包", "10.77.0.9", "relay_rate_mbit")
	if strings.Contains(page, "database or disk is full") {
		t.Error("总览不应把底层错误原文给网页")
	}
	s.net.fresh.ExpiresAt = now.Add(-time.Second).Unix()
	_, page, _ = op.get("/overview")
	want(t, page, "状态证明已于", "全部设备的业务访问已暂停")
	if strings.Contains(page, "状态签名器已 ") || strings.Contains(page, "全部设备将于") {
		t.Error("证明已到期时不应再写“将于”")
	}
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

// 设备页的程序版本与退网申请（L341、CL-06）：版本是设备上报的，没报的写“未上报”；申请退网的设备标出来，
// 并说明撤销要在签发端做；导航角标把待撤销的退网设备算进去，提示文字只写有的那几类。
func TestDevicesVersionAndLeave(t *testing.T) {
	s := newSite(t)
	seed(s)
	now := s.clock().Unix()
	s.net.devs[0].Version = "v1.0.0-rc.1"
	s.net.devs[1].LeaveAt = now - 60
	op := s.user("op@x.test", auth.RoleOperator)
	_, page, _ := op.get("/devices")
	want(t, page, `程序 <span class="mono nowrap">v1.0.0-rc.1</span>`, "程序版本未上报", "已申请退网 · 待撤销", "qiao-admin revoke --device",
		`待审批的入网申请与待撤销的退网设备</span>2</span>`)
	if strings.Count(page, "已申请退网 · 待撤销") != 1 {
		t.Error("只有一台设备申请了退网")
	}
	s.enr.list = nil
	_, page, _ = op.get("/devices")
	want(t, page, `待撤销的退网设备</span>1</span>`)
	s.net.devs[1].LeaveAt = 0
	_, page, _ = op.get("/devices")
	if strings.Contains(page, "已申请退网") || strings.Contains(page, `class="badge"`) {
		t.Error("没有待办时不该有退网说明与角标")
	}
}

// 维护页（L152）：程序版本、发行信任、最近一次备份与恢复、离线升级步骤；网站不执行升级。
// 三种角色都能看；读不出发行信任、备份核验没通过时如实写出，原因按文本输出。
func TestMaintenancePage(t *testing.T) {
	s := newSite(t)
	seed(s)
	aud := s.user("aud@x.test", auth.RoleAuditor)
	_, page, _ := aud.get("/maintenance")
	want(t, page, "<h1>维护</h1>", version.Version, "不是用发行包装的", "还没有用 <code>qiao-gateway backup</code> 做过备份",
		"没有从备份恢复过", "qiao-install upgrade --component qiao-gateway 发行目录", "先升级网关")
	if strings.Contains(page, `href="/accounts"`) {
		t.Error("只读审计员看到了账号管理的入口")
	}
	if _, body, ok := strings.Cut(page, "<main>"); !ok || strings.Contains(body, "<form") || strings.Contains(body, "<button") {
		t.Error("维护页的正文不该有表单或按钮")
	}

	fp := "SHA256:" + strings.Repeat("ab", 32)
	s.srv.cfg.ReleaseTrust = func() (*release.Trust, error) {
		return &release.Trust{Fingerprint: fp, State: release.State{RootVersion: 2, Sequence: 5, MinSecure: "v1.0.0"},
			Root: &release.Root{Expires: time.Date(2029, 12, 1, 0, 0, 0, 0, time.Local)}}, nil
	}
	s.net.backup = &gwsync.BackupRecord{MadeAt: s.clock().Unix() - 3600, StateSeq: 42, Bytes: 9000, Verified: true}
	s.net.rec = recovery.State{RestoredAt: s.clock().Unix() - 86400, BackupAt: s.clock().Unix() - 90000, EndedAt: s.clock().Unix() - 80000}
	adm := s.user("adm@x.test", auth.RoleAdmin)
	_, page, _ = adm.get("/maintenance")
	want(t, page, fp, "第 2 版，2029-12-01 到期", "序号 5，最低安全版本 v1.0.0", "状态序号 42", `<span class="chip ok">通过</span>`,
		"解除恢复模式", `href="/accounts"`)

	s.srv.cfg.ReleaseTrust = func() (*release.Trust, error) { return nil, errors.New("权限不够 <x>") }
	s.net.backup = &gwsync.BackupRecord{MadeAt: s.clock().Unix(), StateSeq: 43, Detail: "解密：<b>秘密不对</b>"}
	_, page, _ = adm.get("/maintenance")
	want(t, page, "读不出本机的发布信任：权限不够 &lt;x&gt;", `<span class="chip bad">没通过</span> 解密：&lt;b&gt;秘密不对&lt;/b&gt;`)
}

// 表单式规则编辑（ADR 0014 修订）：一行一条规则，无脚本；与 JSON 文本框写成同一种草稿、走同一条提交路径。
func TestRuleFormEditor(t *testing.T) {
	s := newSite(t)
	seed(s)
	op := s.user("op@x.test", auth.RoleOperator)
	_, page, _ := op.get("/policy")
	// 现有规则摆成一行（来源、目的选中，端口与上限填好），后面有空行；JSON 文本框仍在。
	want(t, page, `name="mode" value="form"`, `<option value="dev-a" selected>开发笔记本 · 10.77.0.2</option>`,
		`<option value="dev-b" selected>推理机 · 10.77.0.3</option>`, `name="port" type="text" inputmode="numeric" maxlength="5" size="6" value="22"`,
		`value="1h"`, `name="del" value="1"`, `name="del" value="5"`, `<textarea id="body" name="body"`, "再加几行")
	if strings.Contains(page, `name="del" value="6"`) {
		t.Error("空行多于 4 行")
	}
	if strings.Contains(page, "<script") {
		t.Error("策略页出现了脚本")
	}
	// 设备名里的标记被转义（evilName 在下拉里）
	if strings.Contains(page, evilName) {
		t.Error("设备名没有转义")
	}
	form := func(rows [][5]string, extra url.Values) url.Values {
		v := url.Values{"head": {"3:0"}, "mode": {"form"}}
		for _, r := range rows {
			v.Add("src", r[0])
			v.Add("dst", r[1])
			v.Add("proto", r[2])
			v.Add("port", r[3])
			v.Add("max", r[4])
		}
		for k, x := range extra {
			v[k] = x
		}
		return v
	}
	rows := [][5]string{{"dev-a", "dev-b", "tcp", "22", "1h"}, {"dev-a", "dev-b", "tcp", "8080", ""}, {"*", "*", "any", "", ""},
		{"dev-b", "dev-a", "udp", "*", "permanent"}, {"", "", "tcp", "", ""}}

	// “再加几行”：不保存，填过的行原样回来，后面多出空行。
	code, page, _ := op.post("/policy", "/policy/drafts", form(rows, url.Values{"more": {"1"}, "note": {"加 8080"}}))
	if code != 200 || len(s.net.drafts) != 0 {
		t.Fatalf("再加几行不该保存：%d，草稿 %d 份", code, len(s.net.drafts))
	}
	want(t, page, `value="8080"`, `name="del" value="9"`, "加 8080", `<details class="card fold" open>`)
	if strings.Contains(page, `name="del" value="10"`) {
		t.Error("再加几行加多了")
	}

	// 一行填错：400，说明第几行，填过的内容都留着，不保存。
	bad := append([][5]string{}, rows...)
	bad[1][3] = "99999"
	code, page, _ = op.post("/policy", "/policy/drafts", form(bad, nil))
	if code != 400 || len(s.net.drafts) != 0 {
		t.Fatalf("端口填错：%d", code)
	}
	want(t, page, "没有保存", "第 2 行：端口须在 1～65535", `value="99999"`)
	half := append([][5]string{}, rows...)
	half[4] = [5]string{"dev-a", "", "tcp", "80", ""}
	if code, page, _ = op.post("/policy", "/policy/drafts", form(half, nil)); code != 400 || !strings.Contains(page, "第 5 行：来源与目的都要选") {
		t.Errorf("只选了来源：%d", code)
	}
	// 字段个数对不上：拒绝。
	v := form(rows, nil)
	v["max"] = v["max"][:2]
	if code, _, _ = op.post("/policy", "/policy/drafts", v); code != 400 {
		t.Errorf("字段个数对不上：%d", code)
	}

	// 勾掉第 1 行，其余提交：空行不算；any 的端口留空即 *；写成的草稿与 JSON 填法相同。
	code, _, loc := op.post("/policy", "/policy/drafts", form(rows, url.Values{"del": {"1"}, "note": {"去掉 22，加 8080"}}))
	if code != 303 || loc != "/policy?submitted=1" {
		t.Fatalf("表单提交：%d %s", code, loc)
	}
	got := s.net.drafts[0]
	wantRules := []control.DraftRule{{Src: "dev-a", Dst: "dev-b", Proto: "tcp", Port: 8080}, {Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny},
		{Src: "dev-b", Dst: "dev-a", Proto: "udp", Port: core.RulePortAny, Max: "permanent"}}
	if !reflect.DeepEqual(got.Rules, wantRules) || got.Note != "去掉 22，加 8080" || got.Author != "op@x.test" {
		t.Fatalf("草稿内容不对：%+v", got)
	}
	if s.net.signed != 0 {
		t.Error("网站触发了签署")
	}
	// Head 核对照旧：基于旧状态再提交得到 409，行内容留着。
	code, page, _ = op.post("/policy", "/policy/drafts", form(rows, nil))
	if code != 409 || !strings.Contains(page, "没有保存") || !strings.Contains(page, `value="8080"`) {
		t.Errorf("冲突：%d", code)
	}
	// 只读角色不能用表单提交。
	ro := s.user("ro@x.test", auth.RoleAuditor)
	if code, _, _ := ro.post("/account", "/policy/drafts", form(rows, url.Values{"head": {"3:1"}})); code != 403 {
		t.Errorf("只读提交：%d", code)
	}
	// 规则里有已不在册的设备：下拉里原样留一个选项，不悄悄换成别的。
	s.net.mu.Lock()
	s.net.policy.Rules = append(s.net.policy.Rules, gwsync.RuleView{SrcID: "dev-gone", DstID: "dev-b", Proto: "udp", Port: 0})
	s.net.mu.Unlock()
	_, page, _ = op.get("/policy")
	want(t, page, `<option value="dev-gone" selected>不在册：dev-gone</option>`, `value="*"`)
}

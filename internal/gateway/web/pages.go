package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	"github.com/mumusds/qiao/internal/gateway/mail"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
)

// 页面与角色（WEB-04，逐个入口校验，默认拒绝）：
//   - 总览、设备、访问策略、审计：三种角色都能看；
//   - 提交、撤回策略草稿：管理员与受限操作者；只读审计员被拒并留痕（T14）；
//   - 账号管理：只有管理员。
// 网站没有签署或发布策略的入口：草稿只是意图，签署在 qiao-admin（GW-03、阻断项 2）。

var editors = []auth.Role{auth.RoleAdmin, auth.RoleOperator}

func (s *Server) routesPages() {
	s.mux.HandleFunc("GET /overview", s.overviewPage)
	s.mux.HandleFunc("GET /devices", s.devicesPage)
	s.mux.HandleFunc("GET /policy", s.policyPage)
	s.mux.HandleFunc("POST /policy/drafts", s.draftSubmit)
	s.mux.HandleFunc("GET /policy/drafts/{id}", s.draftPage)
	s.mux.HandleFunc("POST /policy/drafts/{id}/withdraw", s.draftWithdraw)
	s.mux.HandleFunc("GET /audit", s.auditPage)
	s.mux.HandleFunc("GET /accounts", s.accountsPage)
	s.mux.HandleFunc("POST /accounts", s.accountAdd)
	s.mux.HandleFunc("POST /accounts/{id}", s.accountSet)
}

func (s *Server) fail(w http.ResponseWriter, what string, err error) {
	s.cfg.Log.Error(what, "error", err)
	http.Error(w, "服务暂时不可用", http.StatusInternalServerError)
}

// ---------- 总览 ----------

type overviewData struct {
	page
	Mail                        *mail.Status
	MailClass                   string
	Devices, Online, Stale, Unk int
	Version                     uint64
	Effective, Failed, Waiting  int
	Rules, PendingDrafts        int
	PendingEnroll               int
	Denied                      int
	StaleAfter                  string
	Directory                   bool
	Recent                      []opRow
}

func (s *Server) overviewPage(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	st, err := s.cfg.Mail.Status(ctx)
	if err != nil {
		s.cfg.Log.Error("读取邮件状态失败", "error", err)
	}
	d := overviewData{page: s.base(r, "总览", se, ""), Mail: &st, MailClass: mail.ClassText[mail.Class(st.LastClass)],
		StaleAfter: control.DurationText(s.cfg.StaleAfter), Directory: s.cfg.DirectoryVisible}
	devs, err := s.cfg.Net.Devices(ctx)
	if err != nil {
		s.fail(w, "读取设备失败", err)
		return
	}
	for i := range devs {
		x := &devs[i]
		d.Devices++
		switch x.Presence {
		case gwsync.PresenceOnline:
			d.Online++
		case gwsync.PresenceStale:
			d.Stale++
		default:
			d.Unk++
		}
		switch {
		case x.Published == 0:
		case x.Effective():
			d.Effective++
		case x.Failed():
			d.Failed++
		default:
			d.Waiting++
		}
	}
	pv, err := s.cfg.Net.Policy(ctx)
	if err != nil {
		s.fail(w, "读取策略失败", err)
		return
	}
	d.Version, d.Rules = pv.Version, len(pv.Rules)
	if ds, err := s.cfg.Net.Drafts(ctx, true, 200); err == nil {
		d.PendingDrafts = len(ds)
	}
	if es, err := s.cfg.Enroll.Pending(ctx); err == nil {
		d.PendingEnroll = len(es)
	}
	if ops, err := s.cfg.Auth.Ops(ctx, 200); err == nil {
		day := s.now().Add(-24 * time.Hour).Unix()
		for i, o := range ops {
			if o.At >= day && o.Result == "denied" {
				d.Denied++
			}
			if i < 6 {
				d.Recent = append(d.Recent, newOpRow(o))
			}
		}
	}
	s.render(w, http.StatusOK, "overview", d)
}

// ---------- 设备 ----------

type deviceRow struct {
	gwsync.Device
	PresenceText, PresenceClass string
	Ago                         string
}

func ago(now time.Time, unix int64) string {
	if unix == 0 {
		return "从未同步"
	}
	d := now.Sub(time.Unix(unix, 0)).Round(time.Second)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d/time.Second)) + " 秒前"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + " 分钟前"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + " 小时前"
	}
	return strconv.Itoa(int(d/(24*time.Hour))) + " 天前"
}

func (s *Server) deviceRows(devs []gwsync.Device) []deviceRow {
	now := s.now()
	out := make([]deviceRow, 0, len(devs))
	for _, d := range devs {
		row := deviceRow{Device: d, Ago: ago(now, d.LastSync)}
		switch d.Presence {
		case gwsync.PresenceOnline:
			row.PresenceText, row.PresenceClass = "近期在线", "ok"
		case gwsync.PresenceStale:
			row.PresenceText, row.PresenceClass = "状态陈旧", "warn"
		default:
			row.PresenceText = "状态未知"
		}
		out = append(out, row)
	}
	return out
}

func (s *Server) devicesPage(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok {
		return
	}
	devs, err := s.cfg.Net.Devices(r.Context())
	if err != nil {
		s.fail(w, "读取设备失败", err)
		return
	}
	total := len(devs)
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) > 100 {
		q = q[:100]
	}
	if q != "" {
		// 名称或组网地址（子串），或指纹、设备编号（前缀）。名称不是身份：同名或改名都要以指纹为准（T19）。
		lq, kept := strings.ToLower(q), make([]gwsync.Device, 0, len(devs))
		for _, d := range devs {
			if strings.Contains(strings.ToLower(d.Name), lq) || strings.Contains(d.IP, lq) ||
				strings.HasPrefix(strings.ToLower(d.Fingerprint), lq) || strings.HasPrefix(strings.ToLower(d.CertFingerprint), lq) || strings.HasPrefix(strings.ToLower(d.DeviceID), lq) {
				kept = append(kept, d)
			}
		}
		devs = kept
	}
	pend, err := s.cfg.Enroll.Pending(r.Context())
	if err != nil {
		s.fail(w, "读取入网申请失败", err)
		return
	}
	s.render(w, http.StatusOK, "devices", struct {
		page
		Q          string
		Total      int
		Rows       []deviceRow
		Pending    []enroll.Enrollment
		StaleAfter string
	}{s.base(r, "设备", se, ""), q, total, s.deviceRows(devs), pend, control.DurationText(s.cfg.StaleAfter)})
}

// ---------- 访问策略 ----------

type stateRow struct {
	Name, IP, DeviceID string
	Delivered          uint64
	DeliveredOK        bool
	LastSync           int64
	State, Class       string // 第三态的文字与样式
	Reason             string
	AckVersion         uint64
	AckAt              int64
}

type policyData struct {
	page
	Policy    *gwsync.PolicyView
	States    []stateRow
	Head      string
	Body      string
	Note      string
	CanEdit   bool
	Drafts    []draftRow
	FormErr   string
	Conflict  *conflictView
	Submitted int64
	Editing   bool // 草稿编辑器是否展开：刚提交失败、有冲突时展开，平时收起
}

type draftRow struct {
	gwsync.Draft
	StateText, Class string
	Mine             bool
}

type conflictView struct {
	Who            string // 对方是谁（另一份草稿的作者），或空（已发布版本变了）
	OtherID        int64
	Version        uint64
	Removed, Added []string // 以对方内容为基准，你的提交会删去 / 新增的行
}

func draftText(d *gwsync.Draft) (string, string) {
	switch {
	case d.State == gwsync.DraftSigned:
		return "已签署发布", "ok"
	case d.State == gwsync.DraftRejected:
		return "已拒绝或撤回", ""
	case d.Stale:
		return "已过时（基线已变）", "warn"
	}
	return "待签署", "warn"
}

// ruleBody 把当前发布的规则写成草稿文件的样子，作为编辑的起点。
func ruleBody(pv *gwsync.PolicyView) string {
	f := control.DraftFile{Rules: []control.DraftRule{}}
	for _, r := range pv.Rules {
		name := func(n, id string) string {
			if n == "" {
				return id
			}
			return n
		}
		dr := control.DraftRule{Src: name(r.SrcName, r.SrcID), Dst: name(r.DstName, r.DstID), Proto: r.Proto, Port: core.RulePortOf(r.Port)}
		if r.MaxSeconds > 0 {
			dr.Max = (time.Duration(r.MaxSeconds) * time.Second).String()
		}
		f.Rules = append(f.Rules, dr)
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	return string(b)
}

func (s *Server) policyView(w http.ResponseWriter, r *http.Request, se *auth.Session, status int, fill func(*policyData)) {
	ctx := r.Context()
	pv, err := s.cfg.Net.Policy(ctx)
	if err != nil {
		s.fail(w, "读取策略失败", err)
		return
	}
	devs, err := s.cfg.Net.Devices(ctx)
	if err != nil {
		s.fail(w, "读取设备失败", err)
		return
	}
	head, err := s.cfg.Net.DraftHead(ctx)
	if err != nil {
		s.fail(w, "读取草稿失败", err)
		return
	}
	drafts, err := s.cfg.Net.Drafts(ctx, false, 20)
	if err != nil {
		s.fail(w, "读取草稿失败", err)
		return
	}
	d := policyData{page: s.base(r, "访问策略", se, ""), Policy: pv, Head: head.String(), Body: ruleBody(pv), CanEdit: has(editors, se.Role)}
	for _, x := range devs {
		row := stateRow{Name: x.Name, IP: x.IP, DeviceID: x.DeviceID, Delivered: x.Delivered, DeliveredOK: x.Published > 0 && x.Delivered == x.Published,
			LastSync: x.LastSync, AckVersion: x.AckVersion, AckAt: x.AckAt}
		switch {
		case x.Published == 0:
			row.State = "尚无策略"
		case x.Effective():
			row.State, row.Class = "已生效", "ok"
		case x.Failed():
			row.State, row.Class, row.Reason = "应用失败", "bad", x.AckReason
		case row.DeliveredOK:
			row.State, row.Class = "已送达，未收到生效确认", "warn"
		default:
			row.State, row.Class = "未送达", "warn"
		}
		d.States = append(d.States, row)
	}
	for i := range drafts {
		t, c := draftText(&drafts[i])
		d.Drafts = append(d.Drafts, draftRow{drafts[i], t, c, drafts[i].Author == se.Email})
	}
	if fill != nil {
		fill(&d)
	}
	s.render(w, status, "policy", d)
}

func (s *Server) policyPage(w http.ResponseWriter, r *http.Request) {
	if se, _, ok := s.authed(w, r); ok {
		var sub int64
		if v, err := strconv.ParseInt(r.URL.Query().Get("submitted"), 10, 64); err == nil && v > 0 {
			sub = v
		}
		s.policyView(w, r, se, http.StatusOK, func(d *policyData) { d.Submitted = sub })
	}
}

// draftSubmit 接收一份策略草稿。提交必须带页面上的 Head（已发布版本:最新待处理草稿）；
// 与当前不符说明别人先动过，返回 409 与差异，由提交者看过后重新提交（X03）。
func (s *Server) draftSubmit(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r, editors...)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	body, note := r.PostForm.Get("body"), strings.TrimSpace(r.PostForm.Get("note"))
	again := func(status int, f func(*policyData)) {
		s.policyView(w, r, se, status, func(d *policyData) {
			d.Body, d.Note, d.Editing = body, note, true
			f(d)
		})
	}
	head, err := gwsync.ParseHead(r.PostForm.Get("head"))
	if err != nil {
		again(http.StatusBadRequest, func(d *policyData) { d.FormErr = "页面已过期，请核对下面的内容后重新提交。" })
		return
	}
	rules, err := s.cfg.Net.ParseDraft([]byte(body))
	if err != nil {
		s.log(r, se.Email, string(se.Role), "policy.draft", "", "failed", "内容不合法")
		msg := strings.TrimPrefix(err.Error(), gwsync.ErrDraftInvalid.Error()+": ")
		again(http.StatusBadRequest, func(d *policyData) { d.FormErr = msg })
		return
	}
	d, err := s.cfg.Net.SubmitDraft(r.Context(), head, rules, note, se.Email)
	var conflict *gwsync.ConflictError
	switch {
	case errors.As(err, &conflict):
		mine := (&gwsync.Draft{Rules: rules}).Lines()
		cv := &conflictView{Version: conflict.Head.Version}
		if conflict.Other != nil {
			cv.Who, cv.OtherID = conflict.Other.Author, conflict.Other.ID
		}
		cv.Removed, cv.Added = gwsync.DiffLines(conflict.Lines, mine)
		s.log(r, se.Email, string(se.Role), "policy.draft", "", "failed", conflictDetail(head, conflict.Head))
		// 表单里的 Head 换成最新的：提交者看过差异后再点一次提交，就是明确地基于新状态提交。
		again(http.StatusConflict, func(pd *policyData) { pd.Conflict = cv })
	case err != nil:
		s.fail(w, "保存草稿失败", err)
	default:
		s.log(r, se.Email, string(se.Role), "policy.draft", "草稿 "+strconv.FormatInt(d.ID, 10), "ok",
			"基于版本 "+strconv.FormatUint(d.BaseVersion, 10)+"，"+strconv.Itoa(len(d.Rules))+" 条规则；待 qiao-admin 签署")
		redirect(w, r, "/policy?submitted="+strconv.FormatInt(d.ID, 10))
	}
}

func (s *Server) draftOf(w http.ResponseWriter, r *http.Request) (*gwsync.Draft, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return nil, false
	}
	d, err := s.cfg.Net.Draft(r.Context(), id)
	switch {
	case errors.Is(err, gwsync.ErrNoDraft):
		http.NotFound(w, r)
		return nil, false
	case err != nil:
		s.fail(w, "读取草稿失败", err)
		return nil, false
	}
	return d, true
}

func (s *Server) draftPage(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok {
		return
	}
	d, ok := s.draftOf(w, r)
	if !ok {
		return
	}
	pv, err := s.cfg.Net.Policy(r.Context())
	if err != nil {
		s.fail(w, "读取策略失败", err)
		return
	}
	cur := make([]string, 0, len(pv.Rules))
	for _, x := range pv.Rules {
		cur = append(cur, x.Line())
	}
	removed, added := gwsync.DiffLines(cur, d.Lines())
	t, c := draftText(d)
	s.render(w, http.StatusOK, "draft", struct {
		page
		D              *gwsync.Draft
		StateText      string
		Class          string
		Lines          []string
		Removed, Added []string
		Published      uint64
		CanWithdraw    bool
	}{s.base(r, "策略草稿", se, ""), d, t, c, d.Lines(), removed, added, pv.Version,
		d.State == gwsync.DraftPending && (se.Role == auth.RoleAdmin || (se.Role == auth.RoleOperator && d.Author == se.Email))})
}

// draftWithdraw 撤回一份待处理的草稿：提交者本人，或管理员。
func (s *Server) draftWithdraw(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r, editors...)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	d, ok := s.draftOf(w, r)
	if !ok {
		return
	}
	obj := "草稿 " + strconv.FormatInt(d.ID, 10)
	if se.Role != auth.RoleAdmin && d.Author != se.Email {
		s.log(r, se.Email, string(se.Role), "policy.draft.withdraw", obj, "denied", "不是提交者")
		s.message(w, r, http.StatusForbidden, "没有权限", "只有提交者本人或管理员可以撤回这份草稿。这次尝试已记录。", "/policy", "返回")
		return
	}
	err := s.cfg.Net.ResolveDraft(r.Context(), d.ID, gwsync.DraftRejected, se.Email, "在网站撤回", 0)
	switch {
	case errors.Is(err, gwsync.ErrDraftState):
		s.log(r, se.Email, string(se.Role), "policy.draft.withdraw", obj, "failed", "已不在待处理状态")
		s.message(w, r, http.StatusConflict, "草稿已被处理", "这份草稿已经被签署、拒绝或撤回，不能再撤回。", "/policy", "返回")
	case err != nil:
		s.fail(w, "撤回草稿失败", err)
	default:
		s.log(r, se.Email, string(se.Role), "policy.draft.withdraw", obj, "ok", "")
		redirect(w, r, "/policy")
	}
}

// ---------- 审计 ----------

var actionText = map[string]string{
	"login": "登录", "login.email": "登录（邮件验证码）", "login.totp": "登录（动态码）", "logout": "退出",
	"policy.publish": "发布策略", "account.role": "修改账号角色", "account.disable": "停用账号", "account.enable": "启用账号", "totp.reset": "重置动态码",
	"access.denied": "越权访问", "request.forged": "伪造或过期的请求", "totp.begin": "生成动态码种子", "totp.confirm": "确认动态码", "totp.enable": "开启动态码",
	"account.add": "添加账号", "account.set": "修改账号", "policy.draft": "提交策略草稿", "policy.draft.withdraw": "撤回策略草稿",
	"policy.draft.signed": "签署并发布草稿", "policy.draft.rejected": "退回草稿", "smtp.test": "邮件试发",
}

// actorText 是不属于任何登录账号的操作者：页面上写明它是谁，不显示内部名。
var actorText = map[string]string{"console": "网关主机控制台", "qiao-admin": "签发端（qiao-admin）", "-": "未登录"}

// opRow 是一条操作记录在页面上的样子：动作、角色、操作者都换成读得懂的文字。
type opRow struct {
	auth.Op
	Who, RoleText, ActionText, ResultText, Class string
}

func newOpRow(o auth.Op) opRow {
	x := opRow{Op: o, Who: o.Actor, RoleText: auth.RoleText[auth.Role(o.Role)], ActionText: actionText[o.Action], ResultText: "失败", Class: "warn"}
	if t := actorText[o.Actor]; t != "" {
		x.Who = t
	}
	if x.RoleText == "" {
		x.RoleText = o.Role
	}
	if x.ActionText == "" {
		x.ActionText = o.Action
	}
	switch o.Result {
	case "ok":
		x.ResultText, x.Class = "成功", "ok"
	case "denied":
		x.ResultText, x.Class = "被拒绝", "bad"
	}
	return x
}

// conflictDetail 把一次草稿冲突写成一句话，记进操作记录。
func conflictDetail(page, now gwsync.Head) string {
	switch {
	case now.Version != page.Version:
		return fmt.Sprintf("没有保存：打开页面时策略是版本 %d，提交时已是版本 %d", page.Version, now.Version)
	case now.DraftID != 0:
		return fmt.Sprintf("没有保存：打开页面之后，别人先提交了草稿 %d", now.DraftID)
	}
	return "没有保存：打开页面之后，待签署的草稿已经变了"
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok {
		return
	}
	ops, err := s.cfg.Auth.Ops(r.Context(), 300)
	if err != nil {
		s.fail(w, "读取操作记录失败", err)
		return
	}
	only := r.URL.Query().Get("result")
	rows := make([]opRow, 0, len(ops))
	for _, o := range ops {
		if only != "" && o.Result != only {
			continue
		}
		rows = append(rows, newOpRow(o))
	}
	s.render(w, http.StatusOK, "audit", struct {
		page
		Rows []opRow
		Only string
	}{s.base(r, "审计", se, ""), rows, only})
}

// ---------- 账号管理（仅管理员） ----------

func (s *Server) accountsView(w http.ResponseWriter, r *http.Request, se *auth.Session, status int, flash string, bad bool) {
	list, err := s.cfg.Auth.Accounts(r.Context())
	if err != nil {
		s.fail(w, "读取账号失败", err)
		return
	}
	p := s.base(r, "账号管理", se, "")
	p.Flash, p.Err = flash, bad
	s.render(w, status, "accounts", struct {
		page
		List  []auth.Account
		Roles []auth.Role
		Text  map[auth.Role]string
	}{p, list, []auth.Role{auth.RoleAdmin, auth.RoleOperator, auth.RoleAuditor}, auth.RoleText})
}

func (s *Server) accountsPage(w http.ResponseWriter, r *http.Request) {
	if se, _, ok := s.authed(w, r, auth.RoleAdmin); ok {
		s.accountsView(w, r, se, http.StatusOK, "", false)
	}
}

func validRole(x string) (auth.Role, bool) {
	switch r := auth.Role(x); r {
	case auth.RoleAdmin, auth.RoleOperator, auth.RoleAuditor:
		return r, true
	}
	return "", false
}

func (s *Server) accountAdd(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r, auth.RoleAdmin)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	role, okRole := validRole(r.PostForm.Get("role"))
	if !okRole {
		s.accountsView(w, r, se, http.StatusBadRequest, "角色不正确。", true)
		return
	}
	a, err := s.cfg.Auth.AddAccount(r.Context(), r.PostForm.Get("email"), role)
	if err != nil {
		s.log(r, se.Email, string(se.Role), "account.add", "", "failed", "邮箱不合法或已存在")
		s.accountsView(w, r, se, http.StatusBadRequest, "没有添加：邮箱格式不正确，或这个邮箱已经在名单里。", true)
		return
	}
	s.log(r, se.Email, string(se.Role), "account.add", a.Email, "ok", "角色 "+auth.RoleText[a.Role])
	s.accountsView(w, r, se, http.StatusOK, "已添加 "+a.Email+"。对方用这个邮箱即可登录；本站不会主动发通知邮件。", false)
}

func (s *Server) accountSet(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r, auth.RoleAdmin)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	role, okRole := validRole(r.PostForm.Get("role"))
	if err != nil || !okRole {
		s.accountsView(w, r, se, http.StatusBadRequest, "请求不正确。", true)
		return
	}
	disabled := r.PostForm.Get("disabled") == "1"
	list, err := s.cfg.Auth.Accounts(r.Context())
	if err != nil {
		s.fail(w, "读取账号失败", err)
		return
	}
	var target *auth.Account
	for i := range list {
		if list[i].ID == id {
			target = &list[i]
		}
	}
	if target == nil {
		http.NotFound(w, r)
		return
	}
	switch err := s.cfg.Auth.SetAccount(r.Context(), id, role, disabled); {
	case errors.Is(err, auth.ErrLastAdmin):
		// 不能把最后一位可用的管理员降级或停用：那样网站就再也没人能管账号。
		s.log(r, se.Email, string(se.Role), "account.set", target.Email, "failed", "最后一位管理员")
		s.accountsView(w, r, se, http.StatusConflict, "没有修改：这是最后一位可用的管理员。", true)
		return
	case err != nil:
		s.fail(w, "修改账号失败", err)
		return
	}
	detail := "角色 " + auth.RoleText[role]
	if disabled {
		detail += "，已停用"
	}
	s.log(r, se.Email, string(se.Role), "account.set", target.Email, "ok", detail+"；该账号的会话已作废")
	if target.Email == se.Email {
		redirect(w, r, "/login")
		return
	}
	s.accountsView(w, r, se, http.StatusOK, "已修改 "+target.Email+"。", false)
}

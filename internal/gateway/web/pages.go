package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	"github.com/mumusds/qiao/internal/gateway/mail"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/store"
)

// 页面与角色（WEB-04，逐个入口校验，默认拒绝）：
//   - 总览、设备、授权、访问策略、审计：三种角色都能看；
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
	s.mux.HandleFunc("GET /grants", s.grantsPage)
	s.mux.HandleFunc("GET /maintenance", s.maintenancePage)
	s.mux.HandleFunc("GET /accounts", s.accountsPage)
	s.mux.HandleFunc("POST /accounts", s.accountAdd)
	s.mux.HandleFunc("POST /accounts/{id}", s.accountSet)
}

// fail 用于页面依赖的数据读不出或写不进：记日志，给一个说明页（而不是一行裸文本）。
// 存储故障回 503，其余回 500；页面不带导航，避免导航角标再去读同一个出故障的库。
func (s *Server) fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	s.cfg.Log.Error(what, "error", err)
	status := http.StatusInternalServerError
	if store.IsStorage(err) {
		status = http.StatusServiceUnavailable
	}
	s.message(w, r, status, "这个页面暂时打不开", "网关读写自己的数据时出了问题，这一步没有完成。已建立的组网连接不受影响。请稍后重试；一直这样时，请在网关主机上运行 qiao-gateway status 并查看服务日志。", "/overview", "返回总览")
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
	// 证书到期提醒（T19）：CertDue 台设备的证书在 WarnText 之内到期（证书已过期的设备网关已不列出）；
	// WarnFlag 是同一时长的命令行写法；GatewayCert 是网关隧道证书的截止时间。
	CertDue                 int
	WarnText, WarnFlag      string
	GatewayCert             int64
	GatewaySoon, GatewayBad bool
	// Restored 是网关从备份恢复的时刻；非 0 表示仍在恢复模式（T10、ADR 0020）。
	Restored int64
	// 网关健康（GW-06）。StorageSince 非 0 表示库写不进；ProofUntil 是网关存着的最新状态证明的截止，
	// 签名器超过证明寿命的一半没推来新状态时 SignerLate，证明已过期时 ProofGone（全部设备已停止业务）。
	StorageSince          int64
	ProofUntil            int64
	SignerAgo             string
	SignerLate, ProofGone bool
	Relay                 []relayRow
}

// relayRow 是总览上“中继限速”一行：被丢过包的节点。
type relayRow struct {
	Name, IP string
	Drops    uint64
	Last     int64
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
		s.fail(w, r, "读取设备失败", err)
		return
	}
	if rec := s.cfg.Net.Recovery(); rec.Active {
		d.Restored = rec.RestoredAt
	}
	if h := s.cfg.Net.Storage(); h.Err != "" {
		d.StorageSince = h.Since.Unix()
	}
	if f, err := s.cfg.Net.Freshness(ctx); err != nil {
		s.cfg.Log.Error("读取状态证明失败", "error", err)
	} else if f.ExpiresAt > 0 {
		now := s.now().Unix()
		d.ProofUntil = f.ExpiresAt
		d.ProofGone = now >= f.ExpiresAt
		d.SignerLate = !d.ProofGone && now-f.IssuedAt > (f.ExpiresAt-f.IssuedAt)/2
		d.SignerAgo = control.DurationText(time.Duration(now-f.IssuedAt) * time.Second)
	}
	warn := s.cfg.CertWarnBefore
	d.WarnText, d.WarnFlag = control.DurationText(warn), flagDur(warn)
	d.GatewayCert, d.GatewayBad = s.cfg.GatewayCertNotAfter, s.cfg.GatewayCertNotAfter < 0
	d.GatewaySoon = d.GatewayCert > 0 && s.certSoon(d.GatewayCert)
	for i := range devs {
		x := &devs[i]
		d.Devices++
		if s.certSoon(x.CertNotAfter) {
			d.CertDue++
		}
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
	if s.cfg.RelayLimited != nil {
		names := map[string]string{}
		for _, x := range devs {
			names[x.IP] = x.Name
		}
		for _, h := range s.cfg.RelayLimited() {
			ip := h.IP.String()
			d.Relay = append(d.Relay, relayRow{Name: names[ip], IP: ip, Drops: h.Drops, Last: h.Last})
		}
	}
	pv, err := s.cfg.Net.Policy(ctx)
	if err != nil {
		s.fail(w, r, "读取策略失败", err)
		return
	}
	d.Version, d.Rules = pv.Version, len(pv.Rules)
	if ds, err := s.cfg.Net.Drafts(ctx, true, 200); err == nil {
		d.PendingDrafts = len(ds)
	}
	if es, err := s.cfg.Enroll.Pending(ctx); err == nil {
		d.PendingEnroll = len(es)
	}
	// 24 小时内被拒绝的次数在库里数：只看最近若干条的话，记录一多就会少算。
	if n, err := s.cfg.Auth.CountOps(ctx, s.now().Add(-24*time.Hour).Unix(), "denied"); err == nil {
		d.Denied = n
	}
	if ops, err := s.cfg.Auth.Ops(ctx, 6); err == nil {
		for _, o := range ops {
			d.Recent = append(d.Recent, newOpRow(o))
		}
	}
	s.render(w, http.StatusOK, "overview", d)
}

// ---------- 设备 ----------

type deviceRow struct {
	gwsync.Device
	PresenceText, PresenceClass string
	Ago                         string
	CertSoon                    bool // 证书在 devices.cert_warn_before 之内到期
}

// flagDur 把时长写成命令行参数接受的形式（240h、7m）。
func flagDur(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

// certSoon 报告截止时间 notAfter 是否已在到期提醒的范围内。
func (s *Server) certSoon(notAfter int64) bool {
	return s.cfg.CertWarnBefore > 0 && notAfter > 0 && time.Unix(notAfter, 0).Sub(s.now()) <= s.cfg.CertWarnBefore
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
		row := deviceRow{Device: d, Ago: ago(now, d.LastSync), CertSoon: s.certSoon(d.CertNotAfter)}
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
		s.fail(w, r, "读取设备失败", err)
		return
	}
	total := len(devs)
	// 撤销名单的确认（T07“界面标注缺报”）：按全部成员算，不受查找条件影响。
	var rev revConfirm
	for _, d := range devs {
		rev.Version = d.Revocation
		if !d.RevocationConfirmed() {
			rev.Missing = append(rev.Missing, d)
		}
	}
	rev.Members = len(devs)
	leaving := 0
	for _, d := range devs {
		if d.LeaveAt != 0 {
			leaving++
		}
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if rs := []rune(q); len(rs) > 100 {
		q = string(rs[:100]) // 按字符截断，不把一个汉字切成半个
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
		s.fail(w, r, "读取入网申请失败", err)
		return
	}
	s.render(w, http.StatusOK, "devices", struct {
		page
		Q          string
		Total      int
		Rows       []deviceRow
		Pending    []enroll.Enrollment
		Revoked    []gwsync.Device
		Rev        revConfirm
		StaleAfter string
		Leaving    int
	}{s.base(r, "设备", se, ""), q, total, s.deviceRows(devs), pend, s.cfg.Net.RevokedDevices(), rev, control.DurationText(s.cfg.StaleAfter), leaving})
}

// revConfirm：当前撤销名单的版本，成员数，还没签名确认按它执行的成员。
type revConfirm struct {
	Version uint64
	Members int
	Missing []gwsync.Device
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
	// 表单式规则编辑（ADR 0014 修订）：每条规则一行，另加若干空行。JSONMode 表示上一次提交用的是 JSON 文本框。
	Rows     []ruleRow
	Devices  []deviceOpt
	JSONMode bool
}

// ruleRow 是表单里的一行规则。Src、Dst 是设备编号、"*" 或空（空行）；Port 是数字、"*" 或空。
type ruleRow struct {
	N                  int // 行号，从 1 起（给屏幕阅读器与“删除”勾选框用）
	Src, Dst           string
	Proto, Port, Max   string
	Del                bool
	SrcOther, DstOther bool // 值不在设备下拉里（设备已不在册，或手工提交的内容）：原样留一个选项，不悄悄换掉
}

type deviceOpt struct{ ID, Label string }

const (
	ruleBlankRows = 4   // 表单末尾留的空行
	ruleRowsMax   = 600 // 一次提交最多读多少行（规则上限 500，另留空行）
)

// ruleRows 把当前发布的规则摆成表单行，作为编辑的起点。
func ruleRows(pv *gwsync.PolicyView) []ruleRow {
	var rows []ruleRow
	for _, r := range pv.Rules {
		row := ruleRow{Src: r.SrcID, Dst: r.DstID, Proto: r.Proto, Port: "*"}
		if r.Port != 0 {
			row.Port = strconv.Itoa(int(r.Port))
		}
		if r.MaxSeconds > 0 {
			// 1h0m0s 写成 1h：去掉末尾为零的分、秒（time.ParseDuration 照样认）
			row.Max = (time.Duration(r.MaxSeconds) * time.Second).String()
			if t := strings.TrimSuffix(row.Max, "0s"); t != row.Max && strings.HasSuffix(t, "m") {
				row.Max = t
				if t2 := strings.TrimSuffix(t, "0m"); t2 != t && strings.HasSuffix(t2, "h") {
					row.Max = t2
				}
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// finishRows 补上空行、行号与“值不在下拉里”的标记。
func finishRows(rows []ruleRow, devs []deviceOpt, blanks int) []ruleRow {
	known := map[string]bool{"": true, core.AnyDevice: true}
	for _, d := range devs {
		known[d.ID] = true
	}
	for i := 0; i < blanks && len(rows) < ruleRowsMax; i++ {
		rows = append(rows, ruleRow{Proto: "tcp"})
	}
	for i := range rows {
		rows[i].N, rows[i].SrcOther, rows[i].DstOther = i+1, !known[rows[i].Src], !known[rows[i].Dst]
	}
	return rows
}

// formRows 读出表单提交的各行（src、dst、proto、port、max 五个同名字段按顺序一一对应，del 是要删的行号）。
func formRows(f url.Values) ([]ruleRow, error) {
	n := len(f["src"])
	if n > ruleRowsMax || len(f["dst"]) != n || len(f["proto"]) != n || len(f["port"]) != n || len(f["max"]) != n {
		return nil, errors.New("表单内容不完整，请刷新页面后重新填写。")
	}
	del := map[string]bool{}
	for _, v := range f["del"] {
		del[v] = true
	}
	rows := make([]ruleRow, n)
	for i := range rows {
		rows[i] = ruleRow{Src: strings.TrimSpace(f["src"][i]), Dst: strings.TrimSpace(f["dst"][i]), Proto: strings.TrimSpace(f["proto"][i]),
			Port: strings.TrimSpace(f["port"][i]), Max: strings.TrimSpace(f["max"][i]), Del: del[strconv.Itoa(i+1)]}
	}
	return rows, nil
}

// rowsBody 把表单行写成草稿文件（与 JSON 文本框、qiao-admin policy 同一种格式），交给同一个 ParseDraft 校验：
// 表单只是另一种填法，不另立一套规则。勾了删除的行与空行（来源、目的、端口都没填）不写进去。
func rowsBody(rows []ruleRow) ([]byte, error) {
	f := control.DraftFile{Rules: []control.DraftRule{}}
	for _, r := range rows {
		if r.Del || (r.Src == "" && r.Dst == "" && r.Port == "") {
			continue
		}
		if r.Src == "" || r.Dst == "" {
			return nil, fmt.Errorf("第 %d 行：来源与目的都要选。", r.N)
		}
		dr := control.DraftRule{Src: r.Src, Dst: r.Dst, Proto: r.Proto, Max: r.Max}
		switch {
		case r.Port == "*" || (r.Port == "" && r.Proto == core.ProtoAny):
			dr.Port = core.RulePortAny
		default:
			n, err := strconv.Atoi(r.Port)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("第 %d 行：端口须在 1～65535，或写 * 表示任意端口。", r.N)
			}
			dr.Port = core.RulePort(n)
		}
		f.Rules = append(f.Rules, dr)
	}
	return json.Marshal(f)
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
		s.fail(w, r, "读取策略失败", err)
		return
	}
	devs, err := s.cfg.Net.Devices(ctx)
	if err != nil {
		s.fail(w, r, "读取设备失败", err)
		return
	}
	head, err := s.cfg.Net.DraftHead(ctx)
	if err != nil {
		s.fail(w, r, "读取草稿失败", err)
		return
	}
	drafts, err := s.cfg.Net.Drafts(ctx, false, 20)
	if err != nil {
		s.fail(w, r, "读取草稿失败", err)
		return
	}
	d := policyData{page: s.base(r, "访问策略", se, ""), Policy: pv, Head: head.String(), Body: ruleBody(pv), CanEdit: has(editors, se.Role)}
	for _, x := range devs {
		d.Devices = append(d.Devices, deviceOpt{ID: x.DeviceID, Label: x.Name + " · " + x.IP})
	}
	d.Rows = ruleRows(pv)
	for _, x := range devs {
		row := stateRow{Name: x.Name, IP: x.IP, DeviceID: x.DeviceID, Delivered: x.Delivered, DeliveredOK: x.Published > 0 && x.Delivered == x.Published,
			LastSync: x.LastSync, AckVersion: x.AckVersion, AckAt: x.AckAt}
		switch x.State() {
		case gwsync.PolicyNone:
			row.State = "尚无策略"
		case gwsync.PolicyApplied:
			row.State, row.Class = "已生效", "ok"
		case gwsync.PolicyFailed:
			row.State, row.Class, row.Reason = "应用失败", "bad", x.AckReason
		case gwsync.PolicyDelivered:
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
	blanks := ruleBlankRows
	if fill != nil {
		n := len(d.Rows)
		fill(&d)
		if len(d.Rows) != n || d.Editing {
			blanks = 0 // 提交回来的行原样摆回去（它自己带着空行），不再往后加
		}
	}
	d.Rows = finishRows(d.Rows, d.Devices, blanks)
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
	if se0, _ := s.session(r); se0 == nil && s.draftLost(w, r) {
		return
	}
	se, _, ok := s.authed(w, r, editors...)
	if !ok || !s.postN(w, r, se.CSRF, se.Email, draftFormLimit) {
		return
	}
	body, note := r.PostForm.Get("body"), strings.TrimSpace(r.PostForm.Get("note"))
	// 两种填法：mode=form 是表单式规则编辑（每条规则一行），否则是 JSON 文本框。表单行先写成同一种草稿文件，
	// 之后两种填法走同一条路：同一个 ParseDraft、同一个 Head 核对、同一份审计。
	formMode := r.PostForm.Get("mode") == "form"
	var rows []ruleRow
	again := func(status int, f func(*policyData)) {
		s.policyView(w, r, se, status, func(d *policyData) {
			d.Note, d.Editing = note, true
			if formMode {
				if rows != nil {
					d.Rows = rows
				}
			} else {
				d.Body, d.JSONMode = body, true
			}
			f(d)
		})
	}
	if formMode {
		var err error
		if rows, err = formRows(r.PostForm); err != nil {
			again(http.StatusBadRequest, func(d *policyData) { d.FormErr = err.Error() })
			return
		}
		for i := range rows {
			rows[i].N = i + 1
		}
		if r.PostForm.Has("more") { // “再加几行”：不保存，只把填过的行摆回去并在后面加空行
			for i := 0; i < ruleBlankRows && len(rows) < ruleRowsMax; i++ {
				rows = append(rows, ruleRow{Proto: "tcp"})
			}
			again(http.StatusOK, func(*policyData) {})
			return
		}
		b, err := rowsBody(rows)
		if err != nil {
			s.log(r, se.Email, string(se.Role), "policy.draft", "", "failed", "内容不合法")
			again(http.StatusBadRequest, func(d *policyData) { d.FormErr = err.Error() })
			return
		}
		body = string(b)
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
		if formMode {
			msg += "（“第 N 条”按去掉空行与勾了删除的行之后的顺序数。）"
		}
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
		s.fail(w, r, "保存草稿失败", err)
	default:
		s.log(r, se.Email, string(se.Role), "policy.draft", "草稿 "+strconv.FormatInt(d.ID, 10), "ok",
			"基于版本 "+strconv.FormatUint(d.BaseVersion, 10)+"，"+strconv.Itoa(len(d.Rules))+" 条规则；待 qiao-admin 签署")
		redirect(w, r, "/policy?submitted="+strconv.FormatInt(d.ID, 10))
	}
}

// draftLost：会话在填写期间失效时，把刚提交的内容原样还给提交者去复制，不保存、不解析、不留痕。
// 页面一律 no-store、没有脚本，后退键回不到填过的表单，不这样做内容就丢了。
// 只对从本站页面发出的提交这样做（Origin 相符）；别的情况返回 false，由调用方照常答“需要登录”。
func (s *Server) draftLost(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != s.cfg.Origin {
		return false
	}
	if s.preLimited(w, r) { // 没有登录身份的提交：先限速再读正文
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, draftFormLimit)
	if err := r.ParseForm(); err != nil || r.PostForm.Get("body") == "" {
		return false
	}
	s.render(w, http.StatusUnauthorized, "draftlost", struct {
		page
		Body, Note string
	}{s.base(r, "需要登录", nil, ""), r.PostForm.Get("body"), strings.TrimSpace(r.PostForm.Get("note"))})
	return true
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
		s.fail(w, r, "读取草稿失败", err)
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
		s.fail(w, r, "读取策略失败", err)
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
		s.fail(w, r, "撤回草稿失败", err)
	default:
		s.log(r, se.Email, string(se.Role), "policy.draft.withdraw", obj, "ok", "")
		redirect(w, r, "/policy")
	}
}

// ---------- 审计 ----------

var actionText = map[string]string{
	"login": "登录", "login.email": "登录（邮件验证码）", "login.totp": "登录（动态码）", "logout": "退出",
	"policy.publish": "发布策略", "account.role": "修改账号角色", "account.disable": "停用账号", "account.enable": "启用账号", "account.recover": "控制台恢复账号",
	"login.recover": "登录（恢复码）", "totp.rebind": "更换认证器", "totp.recover": "用恢复码更换认证器", "totp.disable": "关闭动态码", "totp.codes": "重新生成恢复码",
	"account.email": "更换登录邮箱", "recovery.credential": "生成独立恢复凭据",
	"access.denied": "越权访问", "request.forged": "伪造或过期的请求", "totp.begin": "生成动态码种子", "totp.confirm": "确认动态码", "totp.enable": "开启动态码",
	"account.add": "添加账号", "account.set": "修改账号", "policy.draft": "提交策略草稿", "policy.draft.withdraw": "撤回策略草稿",
	"policy.draft.signed": "签署并发布草稿", "policy.draft.rejected": "退回草稿", "smtp.test": "邮件试发",
	"device.renew": "续证", "device.rename": "设备改名", "gateway.rotate": "信任世代轮换", "device.leave": "设备申请退网",
	"state.fork": "签名器状态分叉（已拒收）", control.ActionRedeliver: "网关恢复后补登设备",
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
	// 筛选在库里做：先取最近 300 条再筛的话，“被拒绝”会被大量成功记录挤出窗口。
	only := r.URL.Query().Get("result")
	switch only {
	case "ok", "denied", "failed":
	default:
		only = ""
	}
	ops, err := s.cfg.Auth.OpsBy(r.Context(), only, 300)
	if err != nil {
		s.fail(w, r, "读取操作记录失败", err)
		return
	}
	rows := make([]opRow, 0, len(ops))
	for _, o := range ops {
		rows = append(rows, newOpRow(o))
	}
	evs, err := s.cfg.Net.AuditEvents(r.Context(), "", 300)
	if err != nil {
		s.fail(w, r, "读取设备上报的事件失败", err)
		return
	}
	gaps, err := s.cfg.Net.AuditGaps(r.Context())
	if err != nil {
		s.fail(w, r, "读取设备上报的事件失败", err)
		return
	}
	rejects, err := s.cfg.Net.AuditRejects(r.Context(), 50)
	if err != nil {
		s.fail(w, r, "读取设备上报的事件失败", err)
		return
	}
	events := make([]eventRow, 0, len(evs))
	for i := range evs {
		events = append(events, newEventRow(&evs[i]))
	}
	s.render(w, http.StatusOK, "audit", struct {
		page
		Rows    []opRow
		Only    string
		Events  []eventRow
		Gaps    []gwsync.AuditGap
		Rejects []gwsync.AuditReject
	}{s.base(r, "审计", se, ""), rows, only, events, gaps, rejects})
}

// ---------- 设备上报的授权（ADR 0017）----------

// eventText 是事件种类在页面上的说法，按上报的一端区分（out：访问来源；in：访问目的）。
var eventText = map[string]string{
	"out/" + core.AuditRequestSent: "发出申请", "out/" + core.AuditRequestDelivered: "申请已送达对方", "out/" + core.AuditRequestCancelled: "取消了申请",
	"out/" + core.AuditRequestExpired: "申请过期，无人处理", "out/" + core.AuditGrantActive: "确认授权已生效", "out/" + core.AuditGrantDenied: "收到对方的拒绝",
	"out/" + core.AuditGrantWithdrawn: "收到对方的撤回", "out/" + core.AuditGrantExpired: "授权到期",
	"in/" + core.AuditRequestReceived: "收到申请", "in/" + core.AuditRequestCancelled: "对方取消了申请", "in/" + core.AuditRequestExpired: "申请过期，没有处理",
	"in/" + core.AuditGrantApproved: "批准", "in/" + core.AuditGrantApplied: "授权已生效", "in/" + core.AuditGrantDenied: "拒绝",
	"in/" + core.AuditGrantWithdrawn: "撤回", "in/" + core.AuditGrantExpired: "授权到期",
	"out/" + core.AuditGrantShortened: "确认对方缩短了时长", "in/" + core.AuditGrantShortened: "缩短时长",
}

// stateText 是一条授权按一端最近的事件得出的状态。
var stateText = map[string]string{
	core.AuditRequestSent: "已申请", core.AuditRequestDelivered: "等待批准", core.AuditRequestReceived: "等待批准", core.AuditGrantApproved: "已批准，正在生效",
	core.AuditGrantApplied: "生效中", core.AuditGrantActive: "生效中", core.AuditGrantDenied: "已拒绝", core.AuditGrantWithdrawn: "已撤回",
	core.AuditRequestCancelled: "已取消", core.AuditRequestExpired: "申请已过期", core.AuditGrantExpired: "已到期",
	core.AuditGrantShortened: "生效中（已缩短）",
}

func deviceLabel(name, id string) string {
	if name != "" {
		return name
	}
	return id // 不在册（已撤销或未知）的设备只能显示编号
}

type eventRow struct {
	At                     int64
	Reporter, Src, Dst     string
	Scope, What, RequestID string
}

func newEventRow(e *gwsync.AuditEvent) eventRow {
	_, sn := e.Src()
	si, _ := e.Src()
	di, dn := e.Dst()
	what := eventText[e.Direction+"/"+e.Kind]
	if what == "" {
		what = e.Kind
	}
	return eventRow{At: e.At, Reporter: deviceLabel(e.DeviceName, e.DeviceID), Src: deviceLabel(sn, si), Dst: deviceLabel(dn, di),
		Scope: control.ScopeText(e.Proto, e.Port, false), What: what, RequestID: e.RequestID}
}

type grantRow struct {
	Src, Dst, Scope string
	Until           string // 截止；仅生效中的授权有
	State, Class    string
	Note            string // 两端说法不一致或只有一端上报时的说明
	At              int64
	AllPorts        bool
	order           int
}

func (s *Server) grantRows(gs []gwsync.GrantView) []grantRow {
	now := s.now().Unix()
	out := make([]grantRow, 0, len(gs))
	for _, g := range gs {
		row := grantRow{Src: deviceLabel(g.SrcName, g.SrcID), Dst: deviceLabel(g.DstName, g.DstID), Scope: control.ScopeText(g.Proto, g.Port, false),
			At: g.At, AllPorts: g.Proto == core.ProtoAny}
		// 目的端是执行点：有它的说法时以它为准，来源端的说法只作对照。
		main, other, otherName := g.Dst, g.Src, "来源端"
		if main.Kind == "" {
			main, other, otherName = g.Src, g.Dst, "目的端"
		}
		class := main.Class(now)
		row.State = stateText[main.Kind]
		if class == gwsync.GrantEnded && (main.Kind == core.AuditGrantApplied || main.Kind == core.AuditGrantActive) {
			row.State = "已到期"
		}
		switch class {
		case gwsync.GrantActive:
			row.Class, row.order = "ok", 0
			row.Until = "直到撤回"
			if main.NotAfter != 0 {
				row.Until = "至 " + time.Unix(main.NotAfter, 0).Format("2006-01-02 15:04 MST")
			}
		case gwsync.GrantWaiting:
			row.Class, row.order = "warn", 1
		default:
			row.order = 2
		}
		switch oc := other.Class(now); {
		case other.Kind == "" && g.Dst.Kind == "":
			row.Note = "只有来源端上报；目的端还没有上报"
		case other.Kind == "":
			row.Note = "只有目的端上报；来源端还没有上报"
		case oc != class:
			row.Note = otherName + "的说法不同：" + stateText[other.Kind]
		}
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].order != out[j].order {
			return out[i].order < out[j].order
		}
		return out[i].At > out[j].At
	})
	return out
}

func (s *Server) grantsPage(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok {
		return
	}
	gs, err := s.cfg.Net.Grants(r.Context())
	if err != nil {
		s.fail(w, r, "读取设备上报的授权失败", err)
		return
	}
	gaps, err := s.cfg.Net.AuditGaps(r.Context())
	if err != nil {
		s.fail(w, r, "读取设备上报的授权失败", err)
		return
	}
	rows := s.grantRows(gs)
	live := 0
	for _, x := range rows {
		if x.order < 2 {
			live++
		}
	}
	s.render(w, http.StatusOK, "grants", struct {
		page
		Rows []grantRow
		Live int
		Gaps int
	}{s.base(r, "授权", se, ""), rows, live, len(gaps)})
}

// ---------- 账号管理（仅管理员） ----------

func (s *Server) accountsView(w http.ResponseWriter, r *http.Request, se *auth.Session, status int, flash string, bad bool) {
	s.accountsForm(w, r, se, status, flash, bad, "", "")
}

// accountsForm 同 accountsView，并把没有添加成功的邮箱与角色填回表单。
func (s *Server) accountsForm(w http.ResponseWriter, r *http.Request, se *auth.Session, status int, flash string, bad bool, email string, role auth.Role) {
	list, err := s.cfg.Auth.Accounts(r.Context())
	if err != nil {
		s.fail(w, r, "读取账号失败", err)
		return
	}
	p := s.base(r, "账号管理", se, "")
	p.Flash, p.Err = flash, bad
	s.render(w, status, "accounts", struct {
		page
		List  []auth.Account
		Roles []auth.Role
		Text  map[auth.Role]string
		Email string // 添加失败时填回
		Role  auth.Role
	}{p, list, []auth.Role{auth.RoleAdmin, auth.RoleOperator, auth.RoleAuditor}, auth.RoleText, email, role})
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
	email := r.PostForm.Get("email")
	a, err := s.cfg.Auth.AddAccount(r.Context(), email, role)
	switch {
	case errors.Is(err, auth.ErrExists):
		s.log(r, se.Email, string(se.Role), "account.add", "", "failed", "邮箱已存在")
		s.accountsForm(w, r, se, http.StatusConflict, "没有添加：这个邮箱已经在名单里。要改它的角色或恢复登录，请在上面的表格里修改。", true, email, role)
		return
	case errors.Is(err, auth.ErrBadEmail):
		s.log(r, se.Email, string(se.Role), "account.add", "", "failed", "邮箱不合法")
		s.accountsForm(w, r, se, http.StatusBadRequest, "没有添加：邮箱格式不正确。请写成 name@example.com 的样子。", true, email, role)
		return
	case err != nil:
		s.fail(w, r, "添加账号失败", err)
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
		s.fail(w, r, "读取账号失败", err)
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
		s.fail(w, r, "修改账号失败", err)
		return
	}
	detail := "角色 " + auth.RoleText[role]
	if disabled {
		detail += "，已停用"
	}
	s.log(r, se.Email, string(se.Role), "account.set", target.Email, "ok", detail+"；该账号的会话已作废")
	if target.Email == se.Email {
		// 改的是自己：会话已随之作废。说明原因，而不是悄悄把人送回登录页。
		s.setCookie(w, cookieSession, "", 0)
		msg := "你修改了自己的账号，这个账号已登录的会话随之失效。请重新登录；新的角色在登录后生效。"
		if disabled {
			msg = "你停用了自己的账号，会话已失效，这个账号不能再登录。要恢复，请让另一位管理员把它改回“可登录”。"
		}
		s.message(w, r, http.StatusOK, "已修改你自己的账号", msg, "/login", "去登录")
		return
	}
	s.accountsView(w, r, se, http.StatusOK, "已修改 "+target.Email+"。", false)
}

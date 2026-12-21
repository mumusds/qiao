package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/doctor"
	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/ipc"
)

// 终端上的排版（设计画布“命令行”）。只在标准输出是终端时使用；管道与 --json 走原来的输出，
// 字段与文字都不变。这里不做任何判定：显示的阶段、理由、上限全部来自 qiaod。

func stageStyle(s cli.Style, stage, text string) string {
	switch stage {
	case ipc.StageAllowed, ipc.StageWaitNotify:
		return s.OK(text)
	case ipc.StageApplyFailed:
		return s.Bad(text)
	case ipc.StageEnded, ipc.StageDraft:
		return s.Dim(text)
	}
	return s.Warn(text)
}

func scope(proto string, port uint16) string { return control.ScopeText(proto, port, false) }

// rowsTTY 打印两栏中的一栏。
func rowsTTY(w io.Writer, s cli.Style, title, peerHead string, rows []ipc.Row, now time.Time) {
	var pending, allowed, ended int
	for i := range rows {
		switch {
		case match("pending", &rows[i]):
			pending++
		case match("allowed", &rows[i]):
			allowed++
		case match("ended", &rows[i]):
			ended++
		}
	}
	fmt.Fprintf(w, "%s %s\n", s.Bold(title), s.Dim(fmt.Sprintf("· 待处理 %d · 已允许 %d · 已结束 %d", pending, allowed, ended)))
	if len(rows) == 0 {
		fmt.Fprintln(w, s.Dim("  （无）"))
		return
	}
	type line struct{ id, peer, ip, scope, stage, span, note string }
	lines := make([]line, len(rows))
	width := [4]int{cli.Width("编号"), cli.Width(peerHead), cli.Width("地址"), cli.Width("范围")}
	stageW := cli.Width("状态")
	for i := range rows {
		r := &rows[i]
		l := line{id: r.RequestID, peer: dash(r.PeerName), ip: dash(r.PeerIP), scope: scope(r.Proto, r.Port), stage: r.StageText}
		switch {
		case r.Stage == ipc.StageEnded:
			l.span = "—"
		case r.NotBefore != 0:
			l.span = span(r, now)
		default:
			l.span = "申请 " + forText(r.Seconds)
		}
		if !r.Effective && r.Reason != "" && r.Stage != ipc.StageEnded {
			l.note = r.Reason
		}
		if r.Service != nil {
			if l.note != "" {
				l.note += "；"
			}
			l.note += "服务：" + serviceText[r.Service.State]
		}
		lines[i] = l
		for j, v := range []string{l.id, l.peer, l.ip, l.scope} {
			if n := cli.Width(v); n > width[j] {
				width[j] = n
			}
		}
		if n := cli.Width(l.stage); n > stageW {
			stageW = n
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, s.Dim(strings.TrimRight(fmt.Sprintf("  %s  %s  %s  %s  %s  %s", cli.Pad("编号", width[0]), cli.Pad(peerHead, width[1]), cli.Pad("地址", width[2]),
		cli.Pad("范围", width[3]), cli.Pad("状态", stageW), "期限"), " ")))
	for i, l := range lines {
		fmt.Fprintf(w, "  %s  %s  %s  %s  %s  %s\n", cli.Pad(l.id, width[0]), cli.Pad(l.peer, width[1]), s.Dim(cli.Pad(l.ip, width[2])),
			s.Accent(cli.Pad(l.scope, width[3])), stageStyle(s, rows[i].Stage, cli.Pad(l.stage, stageW)), l.span)
		if l.note != "" {
			fmt.Fprintf(w, "  %s  %s\n", cli.Pad("", width[0]), s.Dim("└ "+l.note))
		}
	}
}

const cardWidth = 64

func rule(s cli.Style, title string) string {
	head := "── " + title + " "
	if n := cardWidth - cli.Width(head); n > 0 {
		head += strings.Repeat("─", n)
	}
	return s.Dim(head)
}

// cardTTY 打印批准卡片（UX-02）。指纹整行显示，不截断：名称可以改，身份看指纹。
// noteSource 说明申请说明是谁写的：对方写的只供参考，核对以名称、地址与指纹为准（UX-02）。
func noteSource(r *ipc.Row) string {
	if r.Direction == "in" {
		return "对方填写，只供参考"
	}
	return "本机填写"
}

func cardTTY(w io.Writer, s cli.Style, st *ipc.Status, r *ipc.Row, now time.Time) {
	inbound := r.Direction == "in"
	me, peer := dash(st.Self.Name), dash(r.PeerName)
	type side struct{ label, name, ip, fp string }
	src := side{"来源", peer, r.PeerIP, dash(r.PeerFingerprint)}
	dst := side{"目的", me + "（本机）", st.Self.IP, st.Self.Fingerprint}
	dir := "入站（对方访问本机）"
	if !inbound {
		src, dst = side{"来源", me + "（本机）", st.Self.IP, st.Self.Fingerprint}, side{"目的", peer, r.PeerIP, dash(r.PeerFingerprint)}
		dir = "出站（本机访问对方）"
	}
	field := func(label, value string) { fmt.Fprintf(w, "  %s  %s\n", s.Dim(label), value) }
	fmt.Fprintln(w, rule(s, fmt.Sprintf("访问申请 %s · 修订 %d", r.RequestID, r.Revision)))
	for _, x := range []side{src, dst} {
		field(x.label, s.Bold(x.name)+"  "+s.Dim(dash(x.ip)))
		field("    ", x.fp)
	}
	field("编号", s.Dim("对方设备 "+r.Peer))
	sc := scope(r.Proto, r.Port)
	if n, ok := services[r.Port]; ok && r.Proto == "tcp" {
		sc = n + " · " + sc // 与托盘卡片一样写出常见服务名（UX-02、T25）
	}
	field("范围", s.Accent(sc)+"  "+dir)
	if r.Proto == core.ProtoAny && inbound {
		field("    ", s.Warn(allPortsWarning))
	}
	if r.Note != "" {
		field("说明", r.Note+"  "+s.Dim(noteSource(r)))
	}
	limit := "中央策略没有覆盖这次访问的规则（不会放行）"
	switch {
	case r.HasRule && r.CapSeconds == 0:
		limit = fmt.Sprintf("上限 不限（规则 %s）", dash(r.RuleID))
	case r.HasRule:
		limit = fmt.Sprintf("上限 %s（规则 %s）", forText(r.CapSeconds), dash(r.RuleID))
	}
	if !r.HasRule {
		limit = s.Bad(limit)
	}
	field("时长", "申请 "+forText(r.Seconds)+" · "+limit)
	if r.NotBefore != 0 {
		field("期限", span(r, now))
	}
	state := stageStyle(s, r.Stage, r.StageText)
	if r.Effective {
		state += " · " + s.OK("本机此刻放行")
	} else {
		state += " · 本机此刻不放行：" + dash(r.Reason)
	}
	field("状态", state)
	if r.Stage == ipc.StageWaitMe && r.Expires != 0 {
		field("截止", "待处理至 "+time.Unix(r.Expires, 0).Local().Format("2006-01-02 15:04:05 MST"))
	}
	if r.Digest != "" {
		field("摘要", s.Dim(r.Digest))
	}
	for _, p := range st.Peers {
		if p.DeviceID == r.Peer {
			field("路径", fmt.Sprintf("%s %s", pathText[p.Path], s.Dim(pathSince(p))))
			if p.Path == "none" && p.Reason != "" {
				why := p.Reason
				if r := ipc.RetryText(p); r != "" {
					why += " · " + r
				}
				field("    ", s.Dim(why))
			}
		}
	}
	if r.Service != nil {
		field("服务", fmt.Sprintf("%s %s", serviceText[r.Service.State], s.Dim("本机检查于 "+clockText(r.Service.At)+"；授权有效不代表服务在运行")))
	}
	field("更新", s.Dim(time.Unix(r.Updated, 0).Local().Format("2006-01-02 15:04:05 MST")))
	fmt.Fprintln(w, s.Dim(strings.Repeat("─", cardWidth)))
}

// doctorTTY 打印自检结果：符号加文字，未通过的带处理办法。
func doctorTTY(w io.Writer, s cli.Style, r *doctor.Report) {
	idW := 0
	for _, c := range r.Checks {
		if n := cli.Width(c.ID); n > idW {
			idW = n
		}
	}
	failed := 0
	for _, c := range r.Checks {
		mark := s.OK("✓")
		switch c.Status {
		case doctor.Fail:
			mark, failed = s.Bad("✗"), failed+1
		case doctor.Skip:
			mark = s.Dim("–")
		}
		fmt.Fprintf(w, "%s %s  %s\n", mark, s.Bold(cli.Pad(c.ID, idW)), c.Detail)
		if c.Fix != "" && c.Status != doctor.Pass {
			fmt.Fprintf(w, "  %s  %s\n", cli.Pad("", idW), s.Dim("→ "+c.Fix))
		}
	}
	if failed > 0 {
		fmt.Fprintln(w, s.Bad(fmt.Sprintf("%d 项未通过", failed))+s.Dim(" · 退出码 1"))
	} else if !r.OK {
		// 没有失败项但整体不算通过（有没能检查的项）：不写“全部通过”，与退出码一致
		fmt.Fprintln(w, s.Warn("有检查没能进行")+s.Dim(" · 退出码 1"))
	} else {
		fmt.Fprintln(w, s.OK("全部通过"))
	}
}

// peersTTY 打印本机身份与本机看得到的设备。指纹整行显示；路径是本机观察，在线状态是网关上报，分开写。
// 没有证据不写“离线”：只有“近期在线 / 状态陈旧 / 状态未知”。
func peersTTY(w io.Writer, s cli.Style, st *ipc.Status, now time.Time) {
	clock := clockText
	fmt.Fprintf(w, "%s  %s  %s\n", s.Bold(nameOf(st.Self.Name, st.Self.IP, st.Self.DeviceID)), s.Dim(dash(st.Self.IP)), s.Dim("本机"))
	fmt.Fprintf(w, "  %s  %s\n", s.Dim(cli.Pad("身份指纹", 8)), st.Self.Fingerprint)
	label := func(text string) string { return s.Dim(cli.Pad(text, 8)) }
	gw := s.OK("已连接")
	if st.Gateway != "connected" {
		gw = s.Bad("不通")
	}
	relay := map[string]string{ipc.RelayAvailable: s.Dim("· 可经网关中继"), ipc.RelayOff: s.Warn("· 网关没有开启中继"),
		ipc.RelayUnreachable: s.Bad("· 无法中继")}[st.Relay]
	fmt.Fprintf(w, "  %s  %s %s %s %s\n", label("网关隧道"), gw, s.Dim("本机观察"), relay, s.Dim(fmt.Sprintf("· 策略版本 %d", st.PolicyVersion)))
	switch st.Control {
	case ipc.ControlOnline:
		fmt.Fprintf(w, "  %s  %s %s\n", label("控制面"), s.OK("在线"), s.Dim("本机观察 · 最后同步 "+clock(st.LastSyncOK)))
		if st.Storage == ipc.StorageGateway {
			line := s.Bad(ipc.StorageGatewayText + "。")
			if t := ipc.SafeDeadline(st, now); t != "" {
				line += s.Warn(t + "。")
			}
			fmt.Fprintf(w, "  %s  %s\n", label(""), line)
			fmt.Fprintf(w, "  %s  %s\n", label(""), s.Dim("→ "+ipc.StorageGatewayFix))
		}
	case ipc.ControlOffline:
		last := "从未同步"
		if st.LastSyncOK > 0 {
			last = "最后同步 " + clock(st.LastSyncOK)
		}
		line := s.Bad("离线") + " " + s.Dim("本机观察 · "+last)
		if t := ipc.SafeDeadline(st, now); t != "" {
			line += " · " + s.Warn(t)
		}
		fmt.Fprintf(w, "  %s  %s\n", label("控制面"), line)
	default:
		fmt.Fprintf(w, "  %s  %s\n", label("控制面"), s.Dim("尚未同步"))
	}
	if st.ProofValidUntil == 0 || st.ProofProblem != "" {
		fmt.Fprintf(w, "  %s  %s\n", label("状态证明"), s.Bad("不可用："+dash(st.ProofProblem)+"。业务访问全部暂停。"))
	} else {
		fmt.Fprintf(w, "  %s  %s %s\n", label("状态证明"), s.OK("有效至 "+clock(st.ProofValidUntil)), s.Dim("签名器签署"))
		if st.Signer == ipc.SignerLate {
			fmt.Fprintf(w, "  %s  %s\n", label(""), s.Warn(ipc.SignerLateText(st, now)))
		}
	}
	if st.NoDataPath {
		fmt.Fprintf(w, "  %s  %s\n", label("数据路径"), s.Bad(ipc.NoDataPathText+"。"))
		fmt.Fprintf(w, "  %s  %s\n", label(""), s.Dim("→ "+ipc.NoDataPathFix))
	}
	if st.Storage == ipc.StorageLocal {
		fmt.Fprintf(w, "  %s  %s\n", label("本机库"), s.Bad(ipc.StorageLocalText+"。"))
		fmt.Fprintf(w, "  %s  %s\n", label(""), s.Dim("→ "+ipc.StorageLocalFix))
	}
	if text, fix := ipc.AuditText(st); text != "" {
		tone := s.Warn
		if st.Audit.Full {
			tone = s.Bad
		}
		fmt.Fprintf(w, "  %s  %s\n", label("审计日志"), tone(text+"。"))
		fmt.Fprintf(w, "  %s  %s\n", label(""), s.Dim("→ "+fix))
	}
	if st.Halt != "" {
		fmt.Fprintf(w, "  %s  %s\n", label("业务访问"), s.Bad("全部暂停："+st.Halt+"。"))
	}
	if st.Conflict != "" {
		fmt.Fprintf(w, "  %s  %s\n", label("组网网段"), s.Bad("冲突："+st.Conflict+"。"+ipc.ConflictText+"。"))
		fmt.Fprintf(w, "  %s  %s\n", label(""), s.Dim("→ "+ipc.ConflictFix))
	}
	fmt.Fprintln(w)
	if len(st.Peers) == 0 {
		fmt.Fprintln(w, s.Dim("没有对端：中央策略里没有涉及本机的规则。规则由管理员在后台网站提出、签署后生效。"))
	}
	nameW := 0
	for _, p := range st.Peers {
		if n := cli.Width(nameOf(p.Name, p.IP, p.DeviceID)); n > nameW {
			nameW = n
		}
	}
	for _, p := range st.Peers {
		fmt.Fprintf(w, "%s  %s\n", s.Bold(cli.Pad(nameOf(p.Name, p.IP, p.DeviceID), nameW)), s.Dim(dash(p.IP)))
		if p.Related {
			path := pathText[p.Path]
			switch p.Path {
			case "none":
				path = s.Bad(path)
			case ipc.PathIdle:
				path = s.Dim(path)
			default:
				path = s.OK(path)
			}
			fmt.Fprintf(w, "  %s  %s %s\n", s.Dim("路径"), path, s.Dim(pathSince(p)))
			if p.Path == "none" && p.Reason != "" {
				why := p.Reason
				if r := ipc.RetryText(p); r != "" {
					why += " · " + r
				}
				fmt.Fprintf(w, "  %s  %s\n", s.Dim("原因"), s.Dim(why))
			}
		} else {
			fmt.Fprintf(w, "  %s  %s\n", s.Dim("路径"), s.Dim("仅在成员目录里：与本机之间没有中央规则，不能申请"))
		}
		if p.Online != "" {
			text := map[string]string{"online": s.OK("近期在线"), "stale": s.Warn("状态陈旧"), "unknown": s.Dim("状态未知")}[p.Online]
			fmt.Fprintf(w, "  %s  %s %s\n", s.Dim("在线"), text, s.Dim(onlineNote(p.OnlineAt)))
		}
		// 已获得的授权端口：我能访问它的、它能访问我的
		for _, side := range []struct {
			title string
			rows  []ipc.Row
		}{{"我可访问", st.Outbound}, {"可访问我", st.Inbound}} {
			var items []string
			for i := range side.rows {
				r := &side.rows[i]
				if r.Peer != p.DeviceID || r.Stage == ipc.StageEnded {
					continue
				}
				text := r.StageText
				if r.Stage == ipc.StageAllowed && r.NotBefore != 0 {
					text = "✓ " + span(r, now)
				}
				items = append(items, s.Accent(scope(r.Proto, r.Port))+" "+stageStyle(s, r.Stage, text))
			}
			if len(items) > 0 {
				fmt.Fprintf(w, "  %s  %s\n", s.Dim(side.title), strings.Join(items, s.Dim("；")))
			}
		}
		fmt.Fprintf(w, "  %s  %s\n", s.Dim("指纹"), dash(p.Fingerprint))
		fmt.Fprintf(w, "  %s  %s\n", s.Dim("编号"), s.Dim(p.DeviceID))
		if p.Related {
			fmt.Fprintf(w, "  %s  %s\n", s.Dim("申请"), s.Dim("qiaoctl request --to "+p.IP+" --port <端口>"))
		}
	}
	if st.PendingIn > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, s.Warn(fmt.Sprintf("有 %d 条访问申请待本机处理", st.PendingIn))+s.Dim(" · qiaoctl in --filter pending"))
	}
}

var eventKindText = map[string]string{grants.EvRequestNew: "新的访问申请", grants.EvApplyFailed: "规则未生效", grants.EvProof: "中央状态证明",
	grants.EvSyncFailed: "同步失败", grants.EvPathDown: "持续断线", grants.EvIPCDenied: "越权尝试", grants.EvHalt: "全部暂停",
	grants.EvStorage: "存储故障", grants.EvAudit: "审计日志", grants.EvConflict: "网段冲突", grants.EvIdentityMismatch: "身份不符",
	// 与托盘 EVENT_TEXT 同名（勘误 D4）。
	grants.EvOTPApproved: "凭动态码允许", grants.EvOTPLocked: "动态码已锁定", grants.EvOTPRefused: "动态码未通过"}

// eventTTY 打印一条事件：时间、种类、说明各占一列，已恢复的变暗。
func eventTTY(w io.Writer, s cli.Style, e grants.Event, now time.Time) {
	at := time.Unix(e.Created, 0).Local()
	stamp := at.Format("01-02 15:04:05")
	if y, m, d := now.Local().Date(); at.Year() == y && at.Month() == m && at.Day() == d {
		stamp = "今天  " + at.Format("15:04:05")
	}
	kind := cli.Pad(eventKindText[e.Kind], 12)
	switch {
	case e.Resolved != 0 || e.Kind == grants.EvOTPApproved: // “凭动态码允许”是一条记录，不是待办：与托盘一样用次要色
		kind = s.Dim(kind)
	case e.Kind == grants.EvApplyFailed || e.Kind == grants.EvProof || e.Kind == grants.EvIPCDenied || e.Kind == grants.EvHalt || e.Kind == grants.EvConflict ||
		e.Kind == grants.EvIdentityMismatch:
		kind = s.Bad(kind)
	default:
		kind = s.Warn(kind)
	}
	detail := e.Detail
	if e.Subject != "" {
		detail += s.Dim("（" + e.Subject + "）")
	}
	if e.Count > 1 {
		detail += s.Dim(fmt.Sprintf(" ×%d", e.Count))
	}
	if e.Resolved != 0 {
		detail += s.OK(" 已恢复于 " + clockText(e.Resolved))
	}
	fmt.Fprintf(w, "%s  %s  %s\n", s.Dim(stamp), kind, strings.TrimSpace(detail))
	if e.Kind == grants.EvRequestNew && e.Resolved == 0 && e.Subject != "" {
		fmt.Fprintf(w, "%s  %s\n", cli.Pad("", cli.Width(stamp)), s.Dim("→ 查看并处理：qiaoctl approve --id "+e.Subject))
	}
}

// nextStep 是一次操作成功后在终端上补的一句：接下来会发生什么、去哪里看。
func nextStep(kind, id string) string {
	switch kind {
	case ipc.OpRequest, ipc.OpSubmit:
		return "申请已发出，等对方在自己的设备上同意。进度：qiaoctl out"
	case ipc.OpDraft:
		return "已存为草稿，还没有发出。发出：qiaoctl request --submit " + id
	case ipc.OpApprove:
		return "本机规则生效后对方才连得上。查看：qiaoctl in · 随时阻断：qiaoctl withdraw --id " + id
	case ipc.OpDeny:
		return "已拒绝；对方可以重新申请。"
	case ipc.OpWithdraw:
		return "本机不再放行这条访问。"
	case ipc.OpShorten:
		return "新的截止已在本机生效，到点新旧连接一起停止；对方收到更新的回执后显示同一截止。查看：qiaoctl in"
	case ipc.OpCancel:
		return "申请已撤回；以后再要访问需要重新申请。"
	}
	return ""
}

// defaultApprove 是批准时没有指定时长的取值：对方申请的时长在可批准范围内就用它，
// 否则取可批准的最长一档；上限比最短一档还短时就取上限。可批准范围与托盘相同（allowedDurations）。
func defaultApprove(r *ipc.Row) uint64 {
	opts, _ := allowedDurations(r)
	if len(opts) == 0 {
		return approveLimit(r)
	}
	best := uint64(3600)
	for _, k := range opts {
		sec := durations[k]
		if sec == r.Seconds {
			return sec
		}
		best = sec
	}
	return best
}

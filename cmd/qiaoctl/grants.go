package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/keystore"
)

// 授权相关的命令不持有密钥，也不直接读写状态目录：全部经 qiaod 的本机受限接口（Unix 套接字）。
// 能做什么由 qiaod 按调用者的 OS 账户决定（CL-03、OPS-02）；托盘用的是同一个接口与同一份字段。

var durations = map[string]uint64{"1h": 3600, "8h": 8 * 3600, "24h": 24 * 3600, "permanent": 0}
var durationOrder = []string{"1h", "8h", "24h", "permanent"}

func parseFor(s string) (uint64, error) {
	v, ok := durations[s]
	if !ok {
		return 0, errors.New("--for 须为 1h、8h、24h 或 permanent")
	}
	return v, nil
}

func forText(sec uint64) string {
	switch sec {
	case 0:
		return "永久（直到撤回）"
	case 3600:
		return "1 小时"
	case 8 * 3600:
		return "8 小时"
	case 24 * 3600:
		return "24 小时"
	}
	return control.DurationText(time.Duration(sec) * time.Second)
}

// allowedDurations 给出在中央上限与申请时长之内可批准的选项（UX-06）。
// approveLimit 是这条申请可批准的最长时长（秒，0 = 不限）：对方申请的时长与中央上限里短的那个。
func approveLimit(r *ipc.Row) uint64 {
	if r.HasRule && r.CapSeconds != 0 && (r.Seconds == 0 || r.CapSeconds < r.Seconds) {
		return r.CapSeconds
	}
	return r.Seconds
}

func allowedDurations(r *ipc.Row) (ok []string, note string) {
	limit := approveLimit(r) // 0 = 永久
	if limit != r.Seconds {
		note = "中央策略上限 " + forText(r.CapSeconds)
	} else if r.Seconds != 0 {
		note = "对方申请 " + forText(r.Seconds)
	}
	for _, k := range durationOrder {
		if v := durations[k]; limit == 0 || (v != 0 && v <= limit) {
			ok = append(ok, k)
		}
	}
	if note != "" && len(ok) < len(durationOrder) {
		note = "更长的选项不可选：" + note
	} else {
		note = ""
	}
	return
}

var services = map[uint16]string{22: "SSH", 80: "HTTP", 443: "HTTPS", 3389: "远程桌面", 5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 8080: "HTTP", 11434: "模型服务"}

func target(proto string, port uint16) string {
	if proto == core.ProtoAny {
		return "全部端口（TCP 与 UDP）"
	}
	s := fmt.Sprintf("%s %d", strings.ToUpper(proto), port)
	if n, ok := services[port]; ok && proto == "tcp" {
		return n + " · " + s
	}
	return s
}

func nameOf(name, ip, id string) string {
	switch {
	case name != "" && ip != "":
		return fmt.Sprintf("%s（%s）", name, ip)
	case ip != "":
		return ip
	case name != "":
		return name
	}
	return id
}

// span 同时给出“剩余多久”和“到哪个时间”（本机时区，UX-06）。
func span(r *ipc.Row, now time.Time) string {
	switch {
	case r.NotBefore == 0:
		return "—"
	case r.NotAfter == 0:
		return "永久（直到撤回；仍受证书与中央状态截止约束）"
	}
	end := time.Unix(r.NotAfter, 0)
	if !end.After(now) {
		return "已于 " + end.Local().Format("2006-01-02 15:04:05 MST") + " 到期"
	}
	return fmt.Sprintf("剩余 %s（至 %s）", control.DurationText(end.Sub(now)), end.Local().Format("2006-01-02 15:04:05 MST"))
}

var serviceText = map[string]string{"open": "有服务应答", "refused": "对端主机拒绝连接（该端口没有服务在监听）", "timeout": "无响应（对端未放行、服务挂起或被对端防火墙丢弃）",
	"no_path": "没有可用数据路径", "not_allowed": "本机此刻不放行，未检查", "unsupported": "这种协议不支持连接检查", "checking": "检查中"}

var pathText = map[string]string{"direct": "直连", "relay": "经自有网关中继", "none": "没有可用数据路径", ipc.PathIdle: "尚未连接"}

// clockText 把一个时刻写成本机时区的时间：当天只写时分秒，不是当天带月日（与托盘相同），
// 免得几天前的时刻被读成今天。
func clockText(unix int64) string {
	t, now := time.Unix(unix, 0).Local(), time.Now()
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return t.Format("15:04:05")
	}
	if t.Year() == now.Year() {
		return t.Format("01-02 15:04:05")
	}
	return t.Format("2006-01-02 15:04:05")
}

// onlineNote 是在线状态后面的说明。网关没有这台设备的同步记录时不写时间。
func onlineNote(at int64) string {
	if at <= 0 {
		return "网关没有它的同步记录"
	}
	return "网关记录的最后同步 " + clockText(at)
}

// pathSince 给出路径后面的说明：尚未连接的对端没有“自何时”，写明什么时候会连。
func pathSince(p ipc.Peer) string {
	if p.Path == ipc.PathIdle {
		return "发出申请时建立"
	}
	return "本机观察，自 " + clockText(p.Since)
}

// allPortsWarning 是“全部端口”申请在批准前必须看到的一行（ADR 0016）。
const allPortsWarning = "注意：这是“全部端口”的申请。批准后对方能访问这台电脑的全部 TCP 与 UDP 端口。"

// parsePort 解析 --port：数字，或 * / all 表示全部端口（协议随之为 any）。
func parsePort(proto, port string) (string, int, error) {
	switch port {
	case "*", "all":
		return core.ProtoAny, 0, nil
	case "":
		return proto, 0, nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, usageErr("--port 须为 1～65535 的端口，或 \"*\" 表示全部端口（须加引号）")
	}
	return proto, n, nil
}

// card 打印授权卡片（UX-02）：批准前核对用，CLI 与托盘显示同一组字段。
func card(st *ipc.Status, r *ipc.Row) {
	now := time.Now()
	if sty := cli.StyleFor(os.Stdout); sty.On {
		cardTTY(os.Stdout, sty, st, r, now)
		return
	}
	me := nameOf(st.Self.Name, st.Self.IP, st.Self.DeviceID)
	peer := nameOf(r.PeerName, r.PeerIP, r.Peer)
	if r.Direction == "in" {
		fmt.Printf("%s 申请访问本机 %s 的 %s，申请 %s\n", peer, me, target(r.Proto, r.Port), forText(r.Seconds))
		fmt.Printf("  方向　　　　入站（对方访问本机）\n  来源设备　　%s　编号 %s\n  来源身份指纹 %s\n  本机身份指纹 %s\n", peer, r.Peer, dash(r.PeerFingerprint), st.Self.Fingerprint)
	} else {
		fmt.Printf("本机 %s 申请访问 %s 的 %s，申请 %s\n", me, peer, target(r.Proto, r.Port), forText(r.Seconds))
		fmt.Printf("  方向　　　　出站（本机访问对方）\n  目的设备　　%s　编号 %s\n  目的身份指纹 %s\n  本机身份指纹 %s\n", peer, r.Peer, dash(r.PeerFingerprint), st.Self.Fingerprint)
	}
	if r.Proto == core.ProtoAny && r.Direction == "in" {
		fmt.Println("  " + allPortsWarning)
	}
	if r.Note != "" {
		fmt.Printf("  申请说明　　%s（%s）\n", r.Note, noteSource(r))
	}
	fmt.Printf("  申请编号　　%s　修订 %d\n", r.RequestID, r.Revision)
	if r.Digest != "" {
		fmt.Printf("  申请摘要　　%s\n", r.Digest)
	}
	switch {
	case !r.HasRule:
		fmt.Println("  中央策略　　没有覆盖这次访问的规则（不会放行）")
	case r.CapSeconds == 0:
		fmt.Printf("  中央策略　　规则 %s，不限时长\n", dash(r.RuleID))
	default:
		fmt.Printf("  中央策略　　规则 %s，上限 %s\n", dash(r.RuleID), forText(r.CapSeconds))
	}
	fmt.Printf("  阶段　　　　%s\n", r.StageText)
	if r.NotBefore != 0 {
		fmt.Printf("  有效期　　　%s\n", span(r, now))
	}
	if r.Effective {
		fmt.Println("  本机此刻　　放行")
	} else {
		fmt.Printf("  本机此刻　　不放行：%s\n", dash(r.Reason))
	}
	if r.Stage == ipc.StageWaitMe && r.Expires != 0 {
		fmt.Printf("  待处理截止　%s\n", time.Unix(r.Expires, 0).Local().Format("2006-01-02 15:04:05 MST"))
	}
	for _, p := range st.Peers {
		if p.DeviceID == r.Peer {
			why := ""
			if p.Path == "none" && p.Reason != "" {
				why = "：" + p.Reason
				if r := ipc.RetryText(p); r != "" {
					why += "，" + r
				}
			}
			fmt.Printf("  数据路径　　%s（%s）%s\n", pathText[p.Path], pathSince(p), why)
		}
	}
	if r.Service != nil {
		fmt.Printf("  服务连通　　%s（本机检查于 %s；授权有效不代表服务在运行）\n", serviceText[r.Service.State], clockText(r.Service.At))
	}
	fmt.Printf("  最近更新　　%s\n", time.Unix(r.Updated, 0).Local().Format("2006-01-02 15:04:05 MST"))
}

func match(filter string, r *ipc.Row) bool {
	switch filter {
	case "", "all":
		return true
	case "pending":
		return r.Stage == ipc.StageWaitMe || r.Stage == ipc.StageWaitPeer || r.Stage == ipc.StageQueued || r.Stage == ipc.StageDraft || r.Stage == ipc.StageApplyFailed
	case "allowed":
		return r.Stage == ipc.StageAllowed || r.Stage == ipc.StageSuspended || r.Stage == ipc.StageWaitNotify
	case "ended":
		return r.Stage == ipc.StageEnded
	}
	return false
}

func filterRows(rows []ipc.Row, filter string) ([]ipc.Row, error) {
	switch filter {
	case "", "all", "pending", "allowed", "ended":
	default:
		return nil, usageErr("--filter 须为 all、pending、allowed 或 ended")
	}
	out := []ipc.Row{}
	for i := range rows {
		if match(filter, &rows[i]) {
			out = append(out, rows[i])
		}
	}
	return out, nil
}

func printRows(title string, rows []ipc.Row, arrow string, pending int) {
	if sty := cli.StyleFor(os.Stdout); sty.On {
		head := map[string]string{"→": "目的", "←": "来源"}[arrow]
		rowsTTY(os.Stdout, sty, title, head, rows, time.Now())
		return
	}
	fmt.Printf("%s（待处理 %d）\n", title, pending)
	if len(rows) == 0 {
		fmt.Println("  （无）")
	}
	now := time.Now()
	for i := range rows {
		r := &rows[i]
		fmt.Printf("  %s  %s %s  %s  指纹 %s  %s", r.RequestID, arrow, nameOf(r.PeerName, r.PeerIP, r.Peer), target(r.Proto, r.Port), dash(core.ShortFingerprint(r.PeerFingerprint)), r.StageText)
		if r.NotBefore != 0 && r.Stage != ipc.StageEnded {
			fmt.Printf("  %s", span(r, now))
		} else if r.Stage != ipc.StageEnded {
			fmt.Printf("  申请 %s", forText(r.Seconds))
		}
		if !r.Effective && r.Reason != "" && r.Stage != ipc.StageEnded {
			fmt.Printf("  ← %s", r.Reason)
		}
		if r.Service != nil {
			fmt.Printf("  〔服务：%s〕", serviceText[r.Service.State])
		}
		fmt.Println()
	}
}

// opName 是出错信息里对操作的称呼。
var opName = map[string]string{"deny": "拒绝", "withdraw": "立即阻断", "shorten": "缩短"}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }
func usageErr(s string) error      { return usageError{s} }

// exitFor 把错误归到稳定的退出码上（OPS-02）。
func exitFor(err error) int {
	var u usageError
	if errors.As(err, &u) {
		return cli.ExitUsage
	}
	var e *ipc.Error
	if errors.As(err, &e) {
		switch e.Code {
		case ipc.CodeForbidden:
			return cli.ExitForbidden
		case ipc.CodeConflict:
			return cli.ExitStale
		case ipc.CodeUnavailable:
			return cli.ExitUnavailable
		case ipc.CodeBadRequest:
			return cli.ExitUsage
		}
	}
	return cli.ExitFailed
}

func findRow(rows []ipc.Row, id string) *ipc.Row {
	for i := range rows {
		if rows[i].RequestID == id {
			return &rows[i]
		}
	}
	return nil
}

// parseExpect 解析 --expect “修订:摘要”。摘要可以只给前 16 位以上，由本命令对照当前申请补全。
func parseExpect(s string, r *ipc.Row) error {
	rev, dig, ok := strings.Cut(s, ":")
	n, err := strconv.ParseUint(rev, 10, 64)
	if !ok || err != nil || len(dig) < 16 {
		return usageErr("--expect 须为“修订号:申请摘要”（摘要至少前 16 位），取自 qiaoctl show 或 in --json")
	}
	if n != r.Revision || !strings.HasPrefix(r.Digest, strings.ToLower(dig)) {
		return ipc.Errf(ipc.CodeConflict, "这条申请与 --expect 给出的修订或摘要不符（当前修订 %d）：请重新查看后再操作", r.Revision)
	}
	return nil
}

type approval struct {
	Peer  string `json:"peer"` // 来源设备编号
	Proto string `json:"proto"`
	Port  uint16 `json:"port"`
	For   string `json:"for"`
}

// loadApprovals 读取事先批准的精确范围（OPS-02）。文件须只有属主可写，且属主是 root 或当前账户。
func loadApprovals(path string) ([]approval, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s 可被属主以外的账户改写：请先 chmod go-w", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s 的属主既不是 root 也不是当前账户", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []approval
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("%s 格式不对：须为 [{\"peer\":设备编号,\"proto\":\"tcp\",\"port\":22,\"for\":\"8h\"}]", path)
	}
	for _, a := range list {
		if _, err := parseFor(a.For); err != nil || a.Peer == "" || a.Port == 0 || (a.Proto != "tcp" && a.Proto != "udp") {
			return nil, fmt.Errorf("%s 里有不完整的条目：每条须写明 peer（设备编号）、proto、port、for，不支持通配", path)
		}
	}
	return list, nil
}

// linkText 把一条连接记录写成一行：何时连上、对端、路径、何时结束。
func linkText(l ipc.Link, loc *time.Location) string {
	const layout = "01-02 15:04:05"
	s := fmt.Sprintf("%s  %s  %s  ", time.Unix(l.Up, 0).In(loc).Format(layout), nameOf(l.PeerName, l.PeerIP, l.Peer), pathText[l.Path])
	switch l.Ended {
	case grants.LinkOpen:
		return s + "仍连着"
	case grants.LinkUnknown:
		return s + "结束时间未知（其间本机服务停止或重启）"
	}
	end := "断开"
	if l.Ended == grants.LinkChange {
		end = "路径切换"
	}
	return s + fmt.Sprintf("%s %s，持续 %s", time.Unix(l.Down, 0).In(loc).Format(layout), end, control.DurationText(time.Duration(l.Down-l.Up)*time.Second))
}

func eventText(e grants.Event) string {
	s := fmt.Sprintf("%s  [%s] %s", time.Unix(e.Created, 0).Local().Format("01-02 15:04:05"), eventKindText[e.Kind], e.Detail)
	if e.Subject != "" {
		s += "（" + e.Subject + "）"
	}
	if e.Count > 1 {
		s += fmt.Sprintf("　×%d", e.Count)
	}
	if e.Resolved != 0 {
		s += "　已恢复于 " + clockText(e.Resolved)
	}
	return s
}

func grantCmd(cmd string, fs *flag.FlagSet, parse func(int) []string, cl func() *ipc.Client, asJSON *bool) error {
	ctx := context.Background()
	// 每个命令只登记自己的选项：写了不属于它的选项会报“未知选项”，不会被悄悄忽略。
	// 没登记的保持零值（下面统一按零值判断），所以用变量而不是各处判空指针。
	var id, dur, portArg, to, subm, edit, cancel, direction, peer, expect, fromFile, note string
	proto, filter, limit := "tcp", "all", 50
	var nonInteractive, draft, yes, del, follow, otp bool
	var otpFile string
	withID := func() { fs.StringVar(&id, "id", "", "申请编号") }
	withFor := func(text string) { fs.StringVar(&dur, "for", "", text) }
	withScope := func() {
		fs.StringVar(&proto, "proto", "tcp", "tcp 或 udp")
		fs.StringVar(&portArg, "port", "", "端口；\"*\" 表示全部端口（须加引号）")
	}
	withExpect := func(text string) { fs.StringVar(&expect, "expect", "", text) }
	switch cmd {
	case "request":
		withFor("时长：1h、8h、24h 或 permanent；不给取永久（直到撤回），中央规则另有上限时以上限为准")
		withScope()
		fs.StringVar(&to, "to", "", "目的设备的编号、组网地址或名称")
		fs.BoolVar(&draft, "draft", false, "只建草稿，不发出")
		fs.StringVar(&subm, "submit", "", "提交这条草稿")
		fs.StringVar(&edit, "edit", "", "修改这条申请（已发出的会作为新修订重新提交，原批准作废）")
		fs.StringVar(&cancel, "cancel", "", "撤回这条申请（草稿则取消）")
		fs.StringVar(&filter, "filter", "all", "不带其他选项时列出出口策略：all、pending、allowed 或 ended")
		fs.StringVar(&note, "note", "", "申请说明：写给对方的一句话，至多 200 个字符（可选；--edit 时给空串表示删除）")
		fs.BoolVar(&otp, "otp", false, "附上目的设备的六位动态码（在终端上隐藏输入）：对方已启用凭动态码批准时不必等人点接受；只限具体端口")
		fs.StringVar(&otpFile, "otp-file", "", "同 --otp，但从一个仅属主可读的文件读动态码（脚本用）")
	case "out", "inbox", "in":
		fs.StringVar(&filter, "filter", "all", "all、pending、allowed 或 ended")
	case "show", "check":
		withID()
	case "approve":
		withID()
		withFor("时长：1h、8h、24h 或 permanent；不给时按对方申请的时长，超出中央上限时取可批准的最长一档")
		withExpect("所见申请的“修订号:摘要”；非交互批准必须给")
		fs.BoolVar(&yes, "yes", false, "已核对卡片，不再提问（须同时给 --expect）")
		fs.BoolVar(&nonInteractive, "non-interactive", false, "同 --yes（保留的旧名）")
		fs.StringVar(&fromFile, "from-file", "", "从权限受限的文件导入事先批准的精确范围")
	case "deny", "withdraw":
		withID()
		withExpect("所见申请的“修订号:摘要”（可选；给了就必须相符）")
		fs.BoolVar(&del, "delete", false, "同时从列表里删除")
	case "shorten":
		withID()
		withFor("从现在起再放行多久：1h、8h 或 24h（只能比现在的截止更早）")
		withExpect("所见申请的“修订号:摘要”（可选；给了就必须相符）")
	case "delete":
		withID()
		fs.StringVar(&direction, "direction", "", "in 或 out")
	case "simulate":
		withScope()
		fs.StringVar(&direction, "direction", "out", "out：本机访问对端；in：对端访问本机")
		fs.StringVar(&peer, "peer", "", "对端设备编号、组网地址或名称")
	case "events":
		fs.BoolVar(&follow, "follow", false, "持续等待新事件")
	case "connections":
		fs.StringVar(&peer, "peer", "", "只看这个对端：设备编号、组网地址或名称")
		fs.IntVar(&limit, "limit", 50, "最多显示多少条")
	}
	parse(0)
	seconds := uint64(grants.DefaultSeconds)
	if dur != "" {
		var err error
		if seconds, err = parseFor(dur); err != nil {
			return usageErr(err.Error())
		}
	}
	// 先校验参数，再连本机服务：服务没起来时，写错的参数也报成参数错误（退出码 2），不被“服务未运行”盖住。
	if _, err := filterRows(nil, filter); err != nil {
		return err
	}
	switch cmd {
	case "show", "check", "deny", "withdraw", "shorten", "delete":
		if id == "" {
			return usageErr("需要 --id 申请编号")
		}
	case "approve":
		if id == "" && fromFile == "" {
			return usageErr("需要 --id 申请编号（或 --from-file 文件）")
		}
	}
	switch cmd {
	case "shorten":
		if dur == "" || seconds == 0 {
			return usageErr("缩短须给 --for 1h、8h 或 24h：从现在起再放行多久（只能比现在的截止更早）")
		}
	case "delete":
		if direction != "in" && direction != "out" {
			return usageErr("--direction 须为 in 或 out")
		}
	case "simulate":
		if direction != "in" && direction != "out" {
			return usageErr("--direction 须为 out 或 in")
		}
		if peer == "" || portArg == "" {
			return usageErr("需要 --peer 对端 与 --port 端口（\"*\" 表示全部端口）")
		}
	case "connections":
		if limit < 1 {
			return usageErr("--limit 须为正数")
		}
	}
	if cmd == "request" || cmd == "simulate" {
		if _, _, err := parsePort(proto, portArg); err != nil {
			return err
		}
		if proto != "tcp" && proto != "udp" {
			return usageErr("--proto 须为 tcp 或 udp")
		}
	}
	c := cl()
	done := func(res *ipc.OpResult, err error) error {
		if err != nil {
			return err
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(res)
		} else {
			fmt.Printf("已完成：%s\n", res.RequestID)
		}
		return nil
	}
	// do 执行一次操作；在终端上成功后多说一句“接下来会发生什么”。管道与 --json 的输出不变。
	do := func(op ipc.Op) error {
		res, err := c.Do(ctx, op)
		if err := done(res, err); err != nil {
			return err
		}
		if sty := cli.StyleFor(os.Stdout); sty.On && !*asJSON {
			if h := nextStep(op.Kind, res.RequestID); h != "" {
				fmt.Println(sty.Dim("→ " + h))
			}
		}
		return nil
	}
	wantProto, wantPort := proto, 0
	parsed := false
	scopeArgs := func() error {
		if parsed {
			return nil
		}
		parsed = true
		var err error
		wantProto, wantPort, err = parsePort(proto, portArg)
		return err
	}
	// withOTP 给一次提交附上目的设备的动态码（勘误 D4），提交后等几秒看对方是否已凭它批准。
	// 动态码不从命令行参数读（OPS-01）：终端上隐藏输入，或从仅属主可读的文件读。
	withOTP := func(op ipc.Op) error {
		if !otp && otpFile == "" {
			return do(op)
		}
		if op.Kind == ipc.OpDraft {
			return usageErr("草稿不发出，不能带动态码；提交时再给")
		}
		var code []byte
		var err error
		if otpFile != "" {
			code, err = keystore.ReadSecretFile(otpFile)
		} else {
			code, err = cli.ReadHidden("目的设备的六位动态码（输入时不显示）：")
		}
		if err != nil {
			return err
		}
		op.OTP = strings.TrimSpace(string(code))
		// 记下此刻的事件序号：之后出现的“没有凭动态码通过”才是这一次的。
		var seq int64
		if evs, err := c.Events(ctx, 0, 0); err == nil {
			for _, e := range evs {
				seq = max(seq, e.Seq)
			}
		}
		res, err := c.Do(ctx, op)
		if err := done(res, err); err != nil {
			return err
		}
		// 等结果：对方批准（来源端验到生效回执）、对方没有凭码批准，或码过期前一直没送到（qiaod 留它 60 秒）。
		refused := false
		for deadline := time.Now().Add(70 * time.Second); !refused && time.Now().Before(deadline); {
			time.Sleep(300 * time.Millisecond)
			st, err := c.Status(ctx)
			if err != nil {
				return err
			}
			r := findRow(st.Outbound, res.RequestID)
			if r != nil && r.State == grants.StAllowed {
				if !*asJSON {
					fmt.Println("对方已凭动态码批准，现在可以访问。")
					next := "用完后取消，对方随即去掉这条规则：qiaoctl request --cancel " + res.RequestID
					if sty := cli.StyleFor(os.Stdout); sty.On {
						next = sty.Dim("→ " + next)
					}
					fmt.Println(next)
				}
				return nil
			}
			if r == nil || r.State != grants.StRequested {
				break // 已被拒绝、取消或改动：不再等
			}
			if evs, err := c.Events(ctx, seq, 0); err == nil {
				for _, e := range evs {
					refused = refused || (e.Kind == grants.EvOTPRefused && e.Subject == res.RequestID)
				}
			}
		}
		return ipc.Errf(ipc.CodeFailed, "申请已发出，但没有凭动态码通过。可能的原因：码不对或已过期；这个码刚用过（同一个码只能用一次，等认证器换下一个）；对方没有启用；一直没送到；对方已暂时锁定动态码。申请仍在等对方处理；要再试，先取消这条（qiaoctl request --cancel %s）再带新的动态码申请", res.RequestID)
	}
	switch cmd {
	case "request", "out":
		switch {
		case subm != "":
			return withOTP(ipc.Op{Kind: ipc.OpSubmit, ID: subm})
		case cancel != "":
			return do(ipc.Op{Kind: ipc.OpCancel, ID: cancel})
		case edit != "":
			if err := scopeArgs(); err != nil {
				return err
			}
			op := ipc.Op{Kind: ipc.OpEdit, ID: edit, Proto: wantProto, Port: wantPort, Seconds: seconds}
			given := map[string]bool{}
			fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
			if given["note"] {
				op.Note = &note // 给了才改；没给保留原来的说明
			}
			// 没给的字段保留原值：不然只想改说明的人，会把时长悄悄改成永久、把端口改成默认值。
			if !given["for"] || !given["proto"] || !given["port"] {
				st, err := c.Status(ctx)
				if err != nil {
					return err
				}
				r := findRow(st.Outbound, edit)
				if r == nil {
					return fmt.Errorf("没有这条申请：%s", cli.CleanLine(edit))
				}
				if !given["for"] {
					op.Seconds = r.Seconds
				}
				switch {
				case !given["proto"] && !given["port"]:
					op.Proto, op.Port = r.Proto, int(r.Port)
				case !given["proto"] && wantProto != core.ProtoAny && r.Proto != core.ProtoAny:
					op.Proto = r.Proto // 只改端口：协议照旧
				case !given["port"] && r.Proto != core.ProtoAny:
					op.Port = int(r.Port) // 只改协议：端口照旧
				}
			}
			return withOTP(op)
		case to != "":
			if err := scopeArgs(); err != nil {
				return err
			}
			kind := ipc.OpRequest
			if draft {
				kind = ipc.OpDraft
			}
			op := ipc.Op{Kind: kind, Peer: to, Proto: wantProto, Port: wantPort, Seconds: seconds}
			if note != "" {
				op.Note = &note
			}
			return withOTP(op)
		}
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		rows, err := filterRows(st.Outbound, filter)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(rows)
		}
		printRows("出口策略 · 我可访问谁", rows, "→", st.PendingOut)
	case "inbox", "in":
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		rows, err := filterRows(st.Inbound, filter)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(rows)
		}
		printRows("入口策略 · 谁可访问我", rows, "←", st.PendingIn)
	case "show":
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		r := findRow(st.Inbound, id)
		if r == nil {
			r = findRow(st.Outbound, id)
		}
		if r == nil {
			return ipc.Errf(ipc.CodeNotFound, "没有这条记录：%s", id)
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(r)
		}
		card(st, r)
	case "approve":
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		if fromFile != "" {
			list, err := loadApprovals(fromFile)
			if err != nil {
				return err
			}
			n := 0
			for i := range st.Inbound {
				r := &st.Inbound[i]
				if r.Stage != ipc.StageWaitMe {
					continue
				}
				for _, a := range list {
					if a.Peer != r.Peer || a.Proto != r.Proto || a.Port != r.Port {
						continue
					}
					if _, err := c.Do(ctx, ipc.Op{Kind: ipc.OpApprove, ID: r.RequestID, Seconds: durations[a.For], ExpectRevision: r.Revision, ExpectDigest: r.Digest}); err != nil {
						return fmt.Errorf("批准 %s 失败：%w", r.RequestID, err)
					}
					n++
					if !*asJSON {
						fmt.Printf("已批准：%s　%s → 本机 %s，%s\n", r.RequestID, nameOf(r.PeerName, r.PeerIP, r.Peer), target(r.Proto, r.Port), forText(durations[a.For]))
					}
					break
				}
			}
			if *asJSON {
				return json.NewEncoder(os.Stdout).Encode(map[string]int{"approved": n})
			}
			fmt.Printf("共批准 %d 条；文件里没有列出的申请未动。\n", n)
			return nil
		}
		r := findRow(st.Inbound, id)
		if r == nil {
			return ipc.Errf(ipc.CodeNotFound, "入口策略里没有这条申请：%s（qiaoctl in 查看）", id)
		}
		if dur == "" {
			// 没有指定时按对方申请的时长批准（在中央上限之内；超出时取可批准的最长一档），
			// 与托盘卡片的默认选项一致（UX-06、ADR 0015）。要缩短用 --for。
			seconds = defaultApprove(r)
		}
		interactive := !nonInteractive && !yes && expect == "" && cli.IsTTY(os.Stdin)
		switch {
		case expect != "":
			if err := parseExpect(expect, r); err != nil {
				return err
			}
		case !interactive:
			return usageErr("非交互批准须给 --expect 修订号:摘要（取自 qiaoctl show --id " + id + "），以确认批准的就是你核对过的那一份")
		}
		if interactive {
			card(st, r)
			opts, note := allowedDurations(r)
			if len(opts) == 0 {
				// 上限比最短一档（1 小时）还短：只能按上限批准。
				opts = []string{forText(approveLimit(r))}
			}
			fmt.Printf("  可批准时长　%s", strings.Join(opts, "、"))
			if note != "" {
				fmt.Printf("（%s）", note)
			}
			fmt.Printf("\n将批准 %s。核对来源名称、地址与指纹无误后输入 yes：", forText(seconds))
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.TrimSpace(line) != "yes" {
				return errors.New("未批准")
			}
		}
		return do(ipc.Op{Kind: ipc.OpApprove, ID: id, Seconds: seconds, ExpectRevision: r.Revision, ExpectDigest: r.Digest})
	case "deny", "withdraw", "shorten":
		op := ipc.Op{Kind: cmd, ID: id}
		if cmd == "shorten" {
			op.Seconds = seconds
		}
		if expect != "" {
			st, err := c.Status(ctx)
			if err != nil {
				return err
			}
			r := findRow(st.Inbound, id)
			if r == nil {
				return ipc.Errf(ipc.CodeNotFound, "入口策略里没有这条申请：%s（qiaoctl in 查看）", id)
			}
			if err := parseExpect(expect, r); err != nil {
				return err
			}
			op.ExpectRevision, op.ExpectDigest = r.Revision, r.Digest
		}
		res, err := c.Do(ctx, op)
		if err := done(res, err); err != nil {
			return err
		}
		if sty := cli.StyleFor(os.Stdout); sty.On && !*asJSON {
			fmt.Println(sty.Dim("→ " + nextStep(cmd, id)))
		}
		if del {
			// 主操作已经生效；删除只是把记录从列表里拿掉，失败了单独说，不让人以为没阻断成。
			if _, err := c.Do(ctx, ipc.Op{Kind: ipc.OpDelete, ID: id, Direction: "in"}); err != nil {
				return fmt.Errorf("%s 已完成并生效，但没能从列表删除这条记录（稍后用 qiaoctl delete --id %s --direction in）：%w", opName[cmd], id, err)
			}
		}
		return nil
	case "delete":
		return do(ipc.Op{Kind: ipc.OpDelete, ID: id, Direction: direction})
	case "check":
		res, err := c.Check(ctx, id)
		if err != nil {
			return err
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(res)
		} else {
			fmt.Printf("服务连通：%s（本机检查于 %s）。这只说明服务此刻是否应答，不改变授权。\n", serviceText[res.State], clockText(res.At))
		}
		if res.State != "open" {
			os.Exit(cli.ExitFailed)
		}
	case "events":
		var after int64
		for first := true; ; first = false {
			wait := 30 * time.Second
			if first {
				wait = 0
			}
			evs, err := c.Events(ctx, after, wait)
			if err != nil {
				return err
			}
			if *asJSON && !follow {
				if evs == nil {
					evs = []grants.Event{} // 没有事件时输出 []，不输出 null
				}
				return json.NewEncoder(os.Stdout).Encode(evs)
			}
			for _, e := range evs {
				after = max(after, e.Seq)
				if sty := cli.StyleFor(os.Stdout); *asJSON {
					json.NewEncoder(os.Stdout).Encode(e)
				} else if sty.On {
					eventTTY(os.Stdout, sty, e, time.Now())
				} else {
					fmt.Println(eventText(e))
				}
			}
			if !follow {
				if len(evs) == 0 {
					fmt.Println("没有事件。")
				} else if sty := cli.StyleFor(os.Stdout); sty.On && !*asJSON {
					fmt.Println(sty.Dim("持续查看新事件：qiaoctl events --follow"))
				}
				return nil
			}
		}
	case "connections":
		ls, err := c.Links(ctx, peer, limit)
		if err != nil {
			return err
		}
		if *asJSON {
			if ls == nil {
				ls = []ipc.Link{} // 没有记录时输出 []，不输出 null
			}
			return json.NewEncoder(os.Stdout).Encode(ls)
		}
		if len(ls) == 0 {
			fmt.Println("没有连接记录。")
			return nil
		}
		for _, l := range ls {
			fmt.Println(linkText(l, time.Local))
		}
		fmt.Println("以上是本机的观察，只保存在本机；只记隧道的建立与断开，不记访问了哪个端口。时间精确到路径检查的间隔。")
	case "rules":
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			// 生效策略摘要（POL-06）：版本与证明、与本机有关的中央规则、两个方向的授权及各自的生效理由。
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"updated_at": st.UpdatedAt, "policy_version": st.PolicyVersion,
				"proof_sequence": st.ProofSequence, "proof_valid_until": st.ProofValidUntil,
				"proof_problem": st.ProofProblem, "unfinished": st.Unfinished, "halt": st.Halt, "central_rules": st.CentralRules,
				"outbound": st.Outbound, "inbound": st.Inbound})
		}
		fmt.Printf("策略版本 %d；", st.PolicyVersion)
		if st.ProofValidUntil == 0 || st.ProofProblem != "" {
			fmt.Printf("中央状态证明不可用（%s）：业务访问全部暂停。\n", st.ProofProblem)
		} else {
			fmt.Printf("中央状态证明有效至 %s。\n", time.Unix(st.ProofValidUntil, 0).Local().Format("2006-01-02 15:04:05 MST"))
		}
		if st.Halt != "" {
			fmt.Printf("业务访问全部暂停：%s。\n", st.Halt)
		}
		if st.Conflict != "" {
			fmt.Printf("组网网段冲突：%s。%s。处理：%s\n", st.Conflict, ipc.ConflictText, ipc.ConflictFix)
		}
		if text, fix := ipc.AuditText(st); text != "" {
			fmt.Printf("%s。处理：%s\n", text, fix)
		}
		if st.Unfinished != "" {
			fmt.Printf("未完成：%s（相关范围保持阻断）\n", st.Unfinished)
		}
		printRows("出口策略 · 我可访问谁", st.Outbound, "→", st.PendingOut)
		printRows("入口策略 · 谁可访问我", st.Inbound, "←", st.PendingIn)
		printCentralRules(st)
		fmt.Println("“✓ 已允许”表示本机此刻放行。只显示与本机有关的规则；服务是否在运行另见 qiaoctl check。")
	case "simulate":
		// 与真实判定用的是同一份结果：qiaod 对每一行调用同一个判定函数（X05）。
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		if err := scopeArgs(); err != nil {
			return err
		}
		res, err := simulate(st, direction, peer, wantProto, wantPort)
		if err != nil {
			return err
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(res)
		} else {
			printSim(res)
		}
		if !res.Allowed {
			os.Exit(cli.ExitFailed)
		}
	}
	return nil
}

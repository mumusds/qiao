package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/doctor"
	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/ipc"
)

const (
	fpA = "SHA256:9da5-fcd2-7adf-3c5c-9320-23a8-3d0e-9f71-718a-0c1e-55ab-90d3-1f6e-7c22-ab01-4e9d"
	fpB = "SHA256:8746-3cc3-bde0-4de0-e96a-4b9f-cc8e-8031-88e1-27f0-6a3d-b5c4-0e17-92dd-5f3a-c6b8"
)

func sample() (*ipc.Status, []ipc.Row) {
	st := &ipc.Status{Self: ipc.Self{DeviceID: "dev-b", Name: "推理服务器", IP: "10.77.0.3", Fingerprint: fpB},
		Peers: []ipc.Peer{{DeviceID: "dev-a", Related: true, Path: "direct", Since: 1}}}
	rows := []ipc.Row{
		{Row: grants.Row{RequestID: "req-5a1f", Revision: 2, Peer: "dev-a", Proto: "udp", Port: 5353, Seconds: 8 * 3600, RuleID: "r1", Digest: strings.Repeat("ab", 32)},
			Direction: "in", PeerName: "开发笔记本", PeerIP: "10.77.0.2", PeerFingerprint: fpA, Stage: ipc.StageWaitMe, StageText: "待本机处理", HasRule: true, Reason: "尚未批准"},
		{Row: grants.Row{RequestID: "req-41c0", Revision: 1, Peer: "dev-c", Proto: "tcp", Port: 443, NotBefore: 10},
			Direction: "in", PeerName: "构建机 02", PeerIP: "10.77.0.6", Stage: ipc.StageAllowed, StageText: "✓ 已允许", HasRule: true, Effective: true},
		{Row: grants.Row{RequestID: "req-9d02", Peer: "dev-c", Proto: "tcp", Port: 445, Seconds: 3600},
			Direction: "in", PeerName: "构建机 02", PeerIP: "10.77.0.6", Stage: ipc.StageApplyFailed, StageText: "已同意 · 待生效（本机执行未完成）", HasRule: true, Reason: "规则未能下发"},
	}
	return st, rows
}

func strip(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestRowsTTYAlignedAndComplete(t *testing.T) {
	_, rows := sample()
	for _, on := range []bool{true, false} {
		var buf bytes.Buffer
		rowsTTY(&buf, cli.Style{On: on}, "别人访问我", "来源", rows, time.Unix(100, 0))
		out := strip(buf.String())
		if on == false && out != buf.String() {
			t.Fatal("未启用颜色时不应输出控制序列")
		}
		for _, want := range []string{"待处理 2 · 已允许 1 · 已结束 0", "req-5a1f", "开发笔记本", "udp/5353", "待本机处理", "永久", "└ 规则未能下发", "已同意 · 待生效"} {
			if !strings.Contains(out, want) {
				t.Errorf("缺少 %q：\n%s", want, out)
			}
		}
		// 各行的“范围”列起始位置相同（中文按两列计）。
		col := -1
		for _, line := range strings.Split(out, "\n") {
			for _, sc := range []string{"udp/5353", "tcp/443", "tcp/445"} {
				if i := strings.Index(line, sc); i >= 0 {
					if w := cli.Width(line[:i]); col == -1 {
						col = w
					} else if w != col {
						t.Errorf("列没有对齐：%d 与 %d\n%s", w, col, out)
					}
				}
			}
		}
	}
}

func TestCardTTYShowsFullFingerprints(t *testing.T) {
	st, rows := sample()
	var buf bytes.Buffer
	cardTTY(&buf, cli.Style{On: true}, st, &rows[0], time.Unix(100, 0))
	out := strip(buf.String())
	for _, want := range []string{"访问申请 req-5a1f · 修订 2", fpA, fpB, "推理服务器（本机）", "udp/5353", "入站（对方访问本机）", "申请 8 小时", "上限 不限", "本机此刻不放行：尚未批准", strings.Repeat("ab", 32), "直连"} {
		if !strings.Contains(out, want) {
			t.Errorf("缺少 %q：\n%s", want, out)
		}
	}
	buf.Reset()
	cardTTY(&buf, cli.Style{}, st, &rows[1], time.Unix(100, 0))
	if !strings.Contains(buf.String(), "HTTPS · tcp/443") {
		t.Errorf("常见端口应写出服务名，与托盘卡片一致：\n%s", buf.String())
	}
	rows[0].HasRule = false
	buf.Reset()
	cardTTY(&buf, cli.Style{}, st, &rows[0], time.Unix(100, 0))
	if !strings.Contains(buf.String(), "不会放行") {
		t.Error("没有规则时卡片应明说不会放行")
	}
}

func TestDoctorTTY(t *testing.T) {
	r := &doctor.Report{Checks: []doctor.Check{{ID: "enrollment", Status: doctor.Pass, Detail: "身份有效"},
		{ID: "data-path", Status: doctor.Fail, Detail: "直连与中继都不通", Fix: "确认对端在线"}, {ID: "x", Status: doctor.Skip, Detail: "未检查"}}}
	var buf bytes.Buffer
	doctorTTY(&buf, cli.Style{On: true}, r)
	out := strip(buf.String())
	for _, want := range []string{"✓ enrollment", "✗ data-path", "→ 确认对端在线", "– x", "1 项未通过"} {
		if !strings.Contains(out, want) {
			t.Errorf("缺少 %q：\n%s", want, out)
		}
	}
}

func TestWidth(t *testing.T) {
	if cli.Width("开发ab·✓") != 8 || cli.Pad("中", 4) != "中  " {
		t.Fatal("宽度计算不对")
	}
}

func TestPeersTTY(t *testing.T) {
	st, _ := sample()
	st.Gateway, st.PolicyVersion, st.ProofValidUntil, st.PendingIn = "connected", 5, 999, 1
	st.Peers = []ipc.Peer{{DeviceID: "dev-a", Name: "开发笔记本", IP: "10.77.0.2", Fingerprint: fpA, Related: true, Path: "direct", Since: 1, Online: "stale", OnlineAt: 2},
		{DeviceID: "dev-d", Name: "财务终端", IP: "10.77.0.4", Fingerprint: "SHA256:dddd"}}
	var buf bytes.Buffer
	peersTTY(&buf, cli.Style{On: true}, st, time.Unix(100, 0))
	out := strip(buf.String())
	for _, want := range []string{"推理服务器", fpB, "已连接 本机观察", "策略版本 5", "开发笔记本", fpA, "直连 本机观察", "状态陈旧 网关记录的最后同步", "不能申请", "dev-d", "有 1 条访问申请待本机处理"} {
		if !strings.Contains(out, want) {
			t.Errorf("缺少 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, "离线") {
		t.Error("没有证据不应写“离线”")
	}
	st.ProofProblem = "已过期"
	buf.Reset()
	peersTTY(&buf, cli.Style{}, st, time.Unix(100, 0))
	if !strings.Contains(buf.String(), "业务访问全部暂停") {
		t.Error("证明不可用时应写明后果")
	}
}

// 健康项（NET-01，故障表 L385～391）：中继健康与各对端路径分开；控制面离线写明安全截止；签名器停机写明剩余；
// 只通 HTTPS 时明说没有可用数据路径；不可达的对端给出原因与重试间隔。
func TestPeersTTYHealth(t *testing.T) {
	st, _ := sample()
	now := time.Unix(10_000, 0)
	st.Gateway, st.Relay, st.Control, st.LastSyncOK = "connected", ipc.RelayAvailable, ipc.ControlOnline, 9_990
	st.ProofValidUntil, st.ProofIssuedAt, st.Signer = 10_480, 9_580, ipc.SignerLate
	st.Peers = []ipc.Peer{{DeviceID: "dev-a", Name: "开发笔记本", IP: "10.77.0.2", Fingerprint: fpA, Related: true, Path: "none", Since: 9_000,
		Reason: "直连与经网关中继都没有建立（对端可能不在线）", Retry: 8}}
	var buf bytes.Buffer
	peersTTY(&buf, cli.Style{On: true}, st, now)
	out := strip(buf.String())
	for _, want := range []string{"已连接 本机观察 · 可经网关中继", "控制面    在线", "有效至", "签名器可能停机：证明已 7 分钟没有续签，8 分钟后业务访问全部暂停",
		"原因  直连与经网关中继都没有建立（对端可能不在线） · 每 8 秒自动重试"} {
		if !strings.Contains(out, want) {
			t.Errorf("缺少 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, "没有可用数据路径：到网关") {
		t.Error("网关隧道已连接时不应诊断为只通 HTTPS")
	}

	st.Control, st.Signer, st.LastSyncOK = ipc.ControlOffline, ipc.Unknown, 9_900
	st.Gateway, st.Relay = "unreachable", ipc.RelayUnreachable
	buf.Reset()
	peersTTY(&buf, cli.Style{On: true}, st, now)
	out = strip(buf.String())
	for _, want := range []string{"不通 本机观察 · 无法中继", "离线 本机观察 · 最后同步", "已建连接可用到安全截止", "剩余 8 分钟"} {
		if !strings.Contains(out, want) {
			t.Errorf("控制面离线：缺少 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, "签名器可能停机") || strings.Contains(out, "首版不能只靠 HTTPS") {
		t.Error("控制面离线时无从判断签名器，也不是只通 HTTPS")
	}

	st.Control, st.NoDataPath = ipc.ControlOnline, true
	buf.Reset()
	peersTTY(&buf, cli.Style{On: true}, st, now)
	out = strip(buf.String())
	for _, want := range []string{ipc.NoDataPathText, "→ " + ipc.NoDataPathFix} {
		if !strings.Contains(out, want) {
			t.Errorf("只通 HTTPS：缺少 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, "已连接") {
		t.Error("只通 HTTPS 时任何地方都不应写“已连接”")
	}

	// 存储故障与审计队列（T12；AUD-04、规格 L322）：各一行加一行处置，只在异常时出现。
	st.NoDataPath, st.Gateway, st.Relay = false, "connected", ipc.RelayAvailable
	st.Storage = ipc.StorageGateway
	buf.Reset()
	peersTTY(&buf, cli.Style{On: true}, st, now)
	out = strip(buf.String())
	for _, want := range []string{"控制面    在线", ipc.StorageGatewayText, "已建连接可用到安全截止", "→ " + ipc.StorageGatewayFix} {
		if !strings.Contains(out, want) {
			t.Errorf("网关存储故障：缺少 %q：\n%s", want, out)
		}
	}
	st.Storage = ipc.StorageLocal
	st.Audit = grants.AuditStatus{Backlog: true, Unsent: 3}
	buf.Reset()
	peersTTY(&buf, cli.Style{On: true}, st, now)
	out = strip(buf.String())
	for _, want := range []string{"本机库", ipc.StorageLocalText, "→ " + ipc.StorageLocalFix, "审计日志", "中央积压：3 批审计日志没有传到网关", "→ 网关恢复接收后自动补传"} {
		if !strings.Contains(out, want) {
			t.Errorf("本机库与审计：缺少 %q：\n%s", want, out)
		}
	}
	// 网关拒收比中央积压更具体：显示原因与处置（M1-E1 遗留）。
	st.Audit.Rejected = "第 3 批：签发时间在将来（请检查设备时钟）"
	buf.Reset()
	peersTTY(&buf, cli.Style{On: true}, st, now)
	out = strip(buf.String())
	for _, want := range []string{"网关拒收本机的审计日志（第 3 批：签发时间在将来", "→ 请网关管理员在网站“审计”页查看拒收诊断"} {
		if !strings.Contains(out, want) {
			t.Errorf("网关拒收：缺少 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, "中央积压") {
		t.Errorf("网关拒收时不再另显示中央积压：\n%s", out)
	}
	st.Storage, st.Audit = "", grants.AuditStatus{}
	buf.Reset()
	peersTTY(&buf, cli.Style{On: true}, st, now)
	if out = strip(buf.String()); strings.Contains(out, "本机库") || strings.Contains(out, "审计日志") || strings.Contains(out, "存储故障") || strings.Contains(out, "组网网段") {
		t.Errorf("正常时不应出现存储、审计与网段冲突行：\n%s", out)
	}

	// 运行中的组网网段冲突（规格 L220）：冲突的接口与前缀一行，处置一行。
	st.Conflict = "组网网段 10.77.0.0/24 与接口 qc0 上的接口地址 10.77.0.128/25 重叠"
	buf.Reset()
	peersTTY(&buf, cli.Style{On: true}, st, now)
	out = strip(buf.String())
	for _, want := range []string{"组网网段  冲突：" + st.Conflict + "。" + ipc.ConflictText, "→ " + ipc.ConflictFix} {
		if !strings.Contains(out, want) {
			t.Errorf("网段冲突：缺少 %q：\n%s", want, out)
		}
	}
}

func TestEventTTYAndNextStep(t *testing.T) {
	var buf bytes.Buffer
	now := time.Unix(1000, 0)
	eventTTY(&buf, cli.Style{On: true}, grants.Event{Kind: grants.EvRequestNew, Subject: "req-1", Detail: "开发笔记本 申请 tcp/22", Created: 990}, now)
	eventTTY(&buf, cli.Style{On: true}, grants.Event{Kind: grants.EvPathDown, Subject: "dev-c", Detail: "持续不通", Created: 900, Count: 3, Resolved: 950}, now)
	for _, k := range []string{grants.EvOTPApproved, grants.EvOTPLocked, grants.EvOTPRefused} {
		eventTTY(&buf, cli.Style{On: true}, grants.Event{Kind: k, Subject: "req-2", Detail: "x", Created: 990}, now)
	}
	out := strip(buf.String())
	for _, want := range []string{"今天", "新的访问申请", "qiaoctl approve --id req-1", "持续断线", "×3", "已恢复于", "凭动态码允许", "动态码已锁定", "动态码未通过"} {
		if !strings.Contains(out, want) {
			t.Errorf("缺少 %q：\n%s", want, out)
		}
	}
	if strings.Count(out, "qiaoctl approve") != 1 {
		t.Error("只有未处理的申请才给出处理命令")
	}
	for _, k := range []string{ipc.OpRequest, ipc.OpDraft, ipc.OpApprove, ipc.OpDeny, ipc.OpWithdraw, ipc.OpShorten, ipc.OpCancel, ipc.OpSubmit} {
		if nextStep(k, "req-1") == "" {
			t.Errorf("%s 没有下一步提示", k)
		}
	}
	if nextStep(ipc.OpDelete, "x") != "" {
		t.Error("删除不需要下一步提示")
	}
}

func TestDefaultApproveFollowsRequestWithinCap(t *testing.T) {
	for _, c := range []struct {
		name            string
		asked, cap, out uint64
	}{{"申请永久无上限", 0, 0, 0}, {"申请永久上限8小时", 0, 8 * 3600, 8 * 3600}, {"申请1小时", 3600, 0, 3600}, {"申请24小时上限8小时", 24 * 3600, 8 * 3600, 8 * 3600},
		{"上限30分钟（比最短一档还短）", 0, 1800, 1800}, {"申请10分钟", 600, 0, 600}} {
		r := &ipc.Row{Row: grants.Row{Seconds: c.asked}, HasRule: true, CapSeconds: c.cap}
		if got := defaultApprove(r); got != c.out {
			t.Errorf("%s：%d，应为 %d", c.name, got, c.out)
		}
	}
}

// 勘误 D1、D2：连接记录写成读得懂的一行；没有记到结束时间的照实说明，不编造。
func TestLinkText(t *testing.T) {
	mk := func(path, ended string, down int64) ipc.Link {
		return ipc.Link{Link: grants.Link{Peer: "dev-b", Path: path, Up: 1_800_000_000, Down: down, Ended: ended}, PeerName: "乙", PeerIP: "10.77.0.3"}
	}
	for want, l := range map[string]ipc.Link{
		"乙（10.77.0.3）  直连  仍连着":        mk("direct", grants.LinkOpen, 0),
		"经自有网关中继  结束时间未知（其间本机服务停止或重启）": mk("relay", grants.LinkUnknown, 0),
		"断开，持续 1 小时 1 分钟 5 秒":          mk("direct", grants.LinkDown, 1_800_003_665),
		"路径切换，持续 30 秒":                 mk("direct", grants.LinkChange, 1_800_000_030),
	} {
		if got := linkText(l, time.UTC); !strings.Contains(got, want) {
			t.Errorf("%q 里应有 %q", got, want)
		}
	}
	if got := linkText(ipc.Link{Link: grants.Link{Peer: "dev-x", Path: "direct", Up: 1}}, time.UTC); !strings.Contains(got, "dev-x") {
		t.Errorf("不在册的对端应显示编号：%q", got)
	}
}

// TestAuditText：本机授权日志每条一行、按显示宽度对齐；签名状态、只列最新、已删除的早期批次、被改动的批次都写明。
func TestAuditText(t *testing.T) {
	st, _ := sample()
	st.Peers = append(st.Peers, ipc.Peer{DeviceID: "dev-c", Name: "构建机 02", IP: "10.77.0.6"})
	log := &grants.AuditLog{Matched: 9, Batches: 2, FirstBatch: 4, Unsealed: 1, Bad: []uint64{6}, Entries: []grants.AuditEntry{
		{Seq: 7, At: 1_800_000_000, Kind: core.AuditGrantApproved, Direction: "in", RequestID: "req-41c0", Peer: "dev-c", Proto: "tcp", Port: 443, NotAfter: 1_800_028_800, Batch: 5, Acked: true},
		{Seq: 8, At: 1_800_000_060, Kind: core.AuditRequestSent, Direction: "out", RequestID: "req-5a1f", Peer: "dev-zz", Proto: "udp", Port: 5353, Seconds: 3600, Batch: 5},
		{Seq: 9, At: 1_800_000_120, Kind: core.AuditGrantWithdrawn, Direction: "in", RequestID: "req-41c0", Peer: "dev-c", Proto: "tcp", Port: 443},
	}}
	var buf bytes.Buffer
	auditText(&buf, cli.Style{}, log, st, time.UTC)
	out := buf.String()
	lines := strings.Split(out, "\n")
	col := func(l string) int { return cli.Width(l[:strings.Index(l, "req-")]) }
	if !strings.HasPrefix(lines[0], "时间") || col(lines[1]) != col(lines[2]) || col(lines[2]) != col(lines[3]) {
		t.Fatalf("没有对齐：\n%s", out)
	}
	for _, want := range []string{"01-15 08:00:00  入口  批准", "构建机 02（10.77.0.6）", "tcp/443", "至 01-15 16:00", "第 5 批 · 网关已收",
		"出口  发出申请", "dev-zz", "申请 1 小时", "待签", "共 9 条符合条件，只列出最新的 3 条", "更早的第 1～3 批", "第 6 批验签或首尾核对不过",
		"有 1 条还没有签名", "连接日志另见 qiaoctl connections"} {
		if !strings.Contains(out, want) {
			t.Errorf("缺少 %q：\n%s", want, out)
		}
	}
	buf.Reset()
	auditText(&buf, cli.Style{}, &grants.AuditLog{Entries: []grants.AuditEntry{}}, nil, time.UTC)
	if !strings.HasPrefix(buf.String(), "没有符合条件的授权事件。") {
		t.Fatal(buf.String())
	}
}

func TestParseWhen(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local)
	for in, want := range map[string]int64{
		"":                     0,
		"30m":                  now.Add(-30 * time.Minute).Unix(),
		"7d":                   now.Add(-7 * 24 * time.Hour).Unix(),
		"2026-12-09":           time.Date(2026, 12, 9, 0, 0, 0, 0, time.Local).Unix(),
		"2026-12-09 15:04":     time.Date(2026, 12, 9, 15, 4, 0, 0, time.Local).Unix(),
		"2026-12-09T15:04:05Z": time.Date(2026, 12, 9, 15, 4, 5, 0, time.UTC).Unix(),
	} {
		if got, err := parseWhen("--since", in, now); err != nil || got != want {
			t.Errorf("%q：%d %v", in, got, err)
		}
	}
	for _, bad := range []string{"1x", "-2h", "0d", "yesterday"} {
		if _, err := parseWhen("--since", bad, now); err == nil {
			t.Errorf("%q 应报错", bad)
		}
	}
}

// status 的阶段文字：激活以到网关的握手为准；问不到 qiaod 时不说“待激活”也不说“可用”（规格 L335 的状态名）。
func TestEnrolledText(t *testing.T) {
	for _, c := range []struct {
		live *ipc.Status
		err  error
		want string
	}{
		{&ipc.Status{Gateway: "connected"}, nil, "已激活，可用"},
		{&ipc.Status{Gateway: "unreachable"}, nil, "已注册待激活"},
		{nil, errors.New("x"), "无法确认是否已激活"},
	} {
		if got := enrolledText(c.live, c.err); !strings.Contains(got, c.want) {
			t.Errorf("%+v：得到 %q，应含 %q", c.live, got, c.want)
		}
	}
}

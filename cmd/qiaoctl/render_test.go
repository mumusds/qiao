package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/cli"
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

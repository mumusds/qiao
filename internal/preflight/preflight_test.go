package preflight

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParseOverlayAccepts(t *testing.T) {
	for in, devices := range map[string]int{"10.77.0.0/24": 253, "10.66.8.0/24": 253, " 192.168.50.0/24 ": 253, "172.16.0.0/16": 65533, "10.1.2.0/26": 61 + 0} {
		p, err := ParseOverlay(in)
		if in == "10.1.2.0/26" { // 61 台，低于下限
			if err == nil {
				t.Errorf("%s: 容量不足却被接受", in)
			}
			continue
		}
		if err != nil || UsableDevices(p) != devices {
			t.Errorf("%s: %v %v，可用 %d", in, p, err, UsableDevices(p))
		}
	}
}

// T29：单机 IP、主机位非零、非私有、容量不足、非法输入，都要指出具体问题并给出可选值。
func TestParseOverlayProblems(t *testing.T) {
	cases := []struct{ in, problem, suggest string }{
		{"10.77.0.30", "单个主机地址", "10.77.0.0/24"},
		{"10.77.0.30/24", "主机位不为零", "10.77.0.0/24"},
		{"8.8.8.0/24", "RFC 1918", DefaultOverlay},
		{"100.64.0.0/24", "RFC 1918", DefaultOverlay},
		{"172.32.0.0/16", "RFC 1918", DefaultOverlay},
		{"10.77.0.0/29", "容量不足", "10.77.0.0/24"},
		{"10.77.0.0/33", "无法解析", DefaultOverlay},
		{"fd00::/64", "IPv4", DefaultOverlay},
		{"hello", "不是 CIDR", DefaultOverlay},
		{"0.0.0.0/0", "RFC 1918", DefaultOverlay},
	}
	for _, c := range cases {
		_, err := ParseOverlay(c.in)
		var op *OverlayProblem
		if !errors.As(err, &op) || !errors.Is(err, ErrOverlay) {
			t.Errorf("%s: 得到 %v", c.in, err)
			continue
		}
		if !strings.Contains(op.Problem, c.problem) || op.Suggestion != c.suggest || op.Devices < MinDevices {
			t.Errorf("%s: 问题=%q 建议=%q(%d)，预期含 %q、建议 %q", c.in, op.Problem, op.Suggestion, op.Devices, c.problem, c.suggest)
		}
	}
}

func TestAssignable(t *testing.T) {
	p := netip.MustParsePrefix("10.77.0.0/24")
	for ip, want := range map[string]bool{"10.77.0.0": false, "10.77.0.1": false, "10.77.0.2": true, "10.77.0.254": true, "10.77.0.255": false, "10.77.1.5": false} {
		if got := Assignable(p, netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	if GatewayAddr(p).String() != "10.77.0.1" || Broadcast(netip.MustParsePrefix("192.168.4.0/22")).String() != "192.168.7.255" {
		t.Error("网关或广播地址计算有误")
	}
}

func TestFindConflicts(t *testing.T) {
	overlay := netip.MustParsePrefix("10.77.0.0/24")
	nets := []LocalNet{
		{netip.MustParsePrefix("192.168.1.0/24"), "eth0", "接口地址"},
		{netip.MustParsePrefix("0.0.0.0/0"), "eth0", "路由"},         // 默认路由不算
		{netip.MustParsePrefix("10.77.0.0/24"), "qiao0", "接口地址"},   // 自己的隧道口不算
		{netip.MustParsePrefix("10.77.0.0/16"), "docker0", "接口地址"}, // 容器网更大的段包含它
		{netip.MustParsePrefix("10.77.0.128/25"), "wg0", "路由"},     // 其他 VPN 的更小段落在它里面
		{netip.MustParsePrefix("10.77.0.128/25"), "wg0", "路由"},     // 重复项只报一次
		{netip.MustParsePrefix("10.78.0.0/24"), "wlan0", "接口地址"},   // 相邻但不重叠
	}
	got := FindConflicts(overlay, nets, "qiao0")
	if len(got) != 2 {
		t.Fatalf("得到 %d 条: %v", len(got), got)
	}
	text := got[0].String() + got[1].String()
	for _, want := range []string{"docker0", "10.77.0.0/16", "wg0", "10.77.0.128/25"} {
		if !strings.Contains(text, want) {
			t.Errorf("冲突说明缺少 %q: %s", want, text)
		}
	}
}

func TestParseProcRoute(t *testing.T) {
	in := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" +
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
	nets, err := parseProcRoute(strings.NewReader(in))
	if err != nil || len(nets) != 3 {
		t.Fatalf("%v %v", nets, err)
	}
	if nets[1].Prefix.String() != "192.168.0.0/24" || nets[2].Prefix.String() != "172.17.0.0/16" || nets[2].Iface != "docker0" || nets[0].Prefix.Bits() != 0 {
		t.Errorf("解析结果 %v", nets)
	}
	if _, err := LocalNets(); err != nil {
		t.Errorf("读取本机网络: %v", err)
	}
}

package preflight

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// DefaultOverlay 是安装向导给出的默认候选网段（OPS-05）。使用默认值同样要过预检。
const DefaultOverlay = "10.77.0.0/24"

// MinDevices 是网段至少要容纳的设备数（规格规模：50 个在线端点，另加网关与余量）。
const MinDevices = 62

var rfc1918 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// ErrOverlay 是网段不合规的统一错误；具体问题与建议在 OverlayProblem 里。
var ErrOverlay = errors.New("preflight: 组网网段不合规")

// OverlayProblem 说明输入哪里不对、可以怎么改。界面直接展示 Error() 的文字。
type OverlayProblem struct {
	Input      string
	Problem    string
	Suggestion string // 可直接采用的网段；没有合适建议时为空
	Devices    int    // Suggestion（或输入本身）可容纳的设备数
}

func (p *OverlayProblem) Error() string {
	msg := fmt.Sprintf("组网网段 %q 不可用：%s", p.Input, p.Problem)
	if p.Suggestion != "" {
		msg += fmt.Sprintf("。可改用 %s（可容纳 %d 台设备）", p.Suggestion, p.Devices)
	}
	return msg
}
func (p *OverlayProblem) Unwrap() error { return ErrOverlay }

// UsableDevices 返回网段可分配给设备的地址数：去掉网络地址、广播地址和网关保留的首个地址。
func UsableDevices(p netip.Prefix) int {
	host := 32 - p.Bits()
	if host < 2 || host > 24 {
		return 0
	}
	return 1<<host - 3
}

// ParseOverlay 校验用户输入的组网 IPv4 网段。
func ParseOverlay(in string) (netip.Prefix, error) {
	in = strings.TrimSpace(in)
	bad := func(problem string, suggest netip.Prefix) (netip.Prefix, error) {
		op := &OverlayProblem{Input: in, Problem: problem}
		if suggest.IsValid() && UsableDevices(suggest) >= MinDevices && inRFC1918(suggest) {
			op.Suggestion, op.Devices = suggest.String(), UsableDevices(suggest)
		} else {
			d := netip.MustParsePrefix(DefaultOverlay)
			op.Suggestion, op.Devices = d.String(), UsableDevices(d)
		}
		return netip.Prefix{}, op
	}
	if !strings.Contains(in, "/") {
		if a, err := netip.ParseAddr(in); err == nil && a.Is4() {
			return bad("这是单个主机地址，缺少前缀长度；这里要填的是整个网段", netip.PrefixFrom(a, 24).Masked())
		}
		return bad("不是 CIDR 形式的 IPv4 网段（例如 10.66.8.0/24）", netip.Prefix{})
	}
	p, err := netip.ParsePrefix(in)
	if err != nil {
		return bad("无法解析为 CIDR", netip.Prefix{})
	}
	if !p.Addr().Is4() {
		return bad("首版只支持 IPv4 组网网段", netip.Prefix{})
	}
	if p != p.Masked() {
		return bad(fmt.Sprintf("主机位不为零（%s 是该网段里的一个地址，不是网段本身）", p.Addr()), p.Masked())
	}
	if !inRFC1918(p) {
		return bad("不在 RFC 1918 私有地址范围内（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16）", netip.Prefix{})
	}
	if p.Bits() < 8 {
		return bad("网段过大", netip.Prefix{})
	}
	if n := UsableDevices(p); n < MinDevices {
		wider := netip.PrefixFrom(p.Addr(), 24).Masked()
		return bad(fmt.Sprintf("容量不足：只能容纳 %d 台设备，至少需要 %d 台", n, MinDevices), wider)
	}
	return p, nil
}

func inRFC1918(p netip.Prefix) bool {
	for _, r := range rfc1918 {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// GatewayAddr 返回网段里保留给网关的地址（首个主机地址）。
func GatewayAddr(p netip.Prefix) netip.Addr { return p.Masked().Addr().Next() }

// Broadcast 返回网段的广播地址。
func Broadcast(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	for i := 0; i < 32-p.Bits(); i++ {
		a[3-i/8] |= 1 << (i % 8)
	}
	return netip.AddrFrom4(a)
}

// Assignable 判断 ip 能否分配给普通设备。
func Assignable(p netip.Prefix, ip netip.Addr) bool {
	return ip.Is4() && p.Contains(ip) && ip != p.Masked().Addr() && ip != Broadcast(p) && ip != GatewayAddr(p)
}

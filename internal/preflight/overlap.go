package preflight

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"github.com/mumusds/qiao/internal/hostnet"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// LocalNet 是本机已有的一条 IPv4 网络：接口上的地址前缀，或路由表里的一条路由。
type LocalNet struct {
	Prefix netip.Prefix
	Iface  string
	Source string // "接口地址" 或 "路由"
}

// Conflict 是组网网段与本机某条已有网络的重叠（CL-02、OPS-05、T29）。
type Conflict struct {
	Overlay netip.Prefix
	With    LocalNet
}

func (c Conflict) String() string {
	return fmt.Sprintf("组网网段 %s 与接口 %s 上的%s %s 重叠", c.Overlay, c.With.Iface, c.With.Source, c.With.Prefix)
}

// FindConflicts 返回 overlay 与 nets 的全部重叠。名为 ownTun 的接口是本组网自己的隧道口，不算冲突。
// 默认路由（0.0.0.0/0）覆盖一切，不算冲突。
func FindConflicts(overlay netip.Prefix, nets []LocalNet, ownTun string) []Conflict {
	var out []Conflict
	seen := map[string]bool{}
	for _, n := range nets {
		if n.Iface == ownTun || n.Prefix.Bits() == 0 || !n.Prefix.Addr().Is4() {
			continue
		}
		if !n.Prefix.Overlaps(overlay) {
			continue
		}
		k := n.Iface + "|" + n.Prefix.String()
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, Conflict{Overlay: overlay, With: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// LocalNets 读取本机当前的 IPv4 接口地址、主路由表（/proc/net/route）与其余路由表里的单播路由
// （策略路由，经 hostnet 的只读 netlink 转储）。不需要特权。
// 容器网桥、LAN、VPC 的网段以接口地址或主表路由出现；只把路由放进别的路由表的 VPN 由第三项覆盖。
// 其余路由表读不出时不算失败：前两项照常返回。
func LocalNets() ([]LocalNet, error) {
	var out []LocalNet
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			p, err := netip.ParsePrefix(ipn.String())
			if err != nil || !p.Addr().Is4() || p.Addr().IsLoopback() {
				continue
			}
			out = append(out, LocalNet{Prefix: p.Masked(), Iface: ifc.Name, Source: "接口地址"})
		}
	}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return out, nil // 非 Linux 或受限环境：只用接口地址
	}
	defer f.Close()
	routes, err := parseProcRoute(f)
	if err != nil {
		return nil, err
	}
	out = append(out, routes...)
	if more, err := hostnet.PolicyRoutesV4(); err == nil {
		for _, r := range more {
			out = append(out, LocalNet{Prefix: r.Prefix, Iface: r.Iface, Source: fmt.Sprintf("路由（表 %d）", r.Table)})
		}
	}
	return out, nil
}

// parseProcRoute 解析 /proc/net/route。目的地址与掩码是小端十六进制。
func parseProcRoute(r io.Reader) ([]LocalNet, error) {
	var out []LocalNet
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		dst, err1 := hex.DecodeString(f[1])
		mask, err2 := hex.DecodeString(f[7])
		if err1 != nil || err2 != nil || len(dst) != 4 || len(mask) != 4 {
			return nil, fmt.Errorf("preflight: 无法解析路由行 %q", sc.Text())
		}
		addr := netip.AddrFrom4([4]byte{dst[3], dst[2], dst[1], dst[0]})
		ones, _ := net.IPMask([]byte{mask[3], mask[2], mask[1], mask[0]}).Size()
		out = append(out, LocalNet{Prefix: netip.PrefixFrom(addr, ones).Masked(), Iface: f[0], Source: "路由"})
	}
	return out, sc.Err()
}

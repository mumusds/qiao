package main

import (
	"net/netip"
	"testing"

	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/tunnel"
)

// TestNetConflict：运行中出现组网网段冲突（规格 L220、CL-02）。网络没变不重查；冲突出现时只去掉冲突范围内对端的规则，
// 范围外的对端照常；冲突消失后恢复；本组网自己的隧道口不算冲突。
func TestNetConflict(t *testing.T) {
	overlay := netip.MustParsePrefix("10.77.0.0/24")
	ln := func(iface, p string) preflight.LocalNet {
		return preflight.LocalNet{Prefix: netip.MustParsePrefix(p), Iface: iface, Source: "接口地址"}
	}
	base := []preflight.LocalNet{ln("eth0", "192.0.2.0/24"), ln("qiao0", "10.77.0.0/24")}
	d := &daemon{o: options{tun: "qiao0"}, overlay: overlay, netKey: netsKey(base)}

	if changed, _ := d.noteNets([]preflight.LocalNet{base[1], base[0]}); changed {
		t.Fatal("顺序不同、内容相同的网络被当成变化")
	}
	// 换网：地址变了，但没有冲突
	moved := []preflight.LocalNet{ln("eth0", "172.16.4.0/24"), base[1]}
	if changed, conflict := d.noteNets(moved); !changed || conflict || len(d.conflicts) != 0 {
		t.Fatalf("换网：changed=%v conflict=%v conflicts=%v", changed, conflict, d.conflicts)
	}
	// 出现一个占了组网段后半的接口
	bad := append(append([]preflight.LocalNet{}, moved...), ln("qc0", "10.77.0.128/25"))
	if changed, conflict := d.noteNets(bad); !changed || !conflict || len(d.conflicts) != 1 {
		t.Fatalf("冲突出现：changed=%v conflict=%v conflicts=%v", changed, conflict, d.conflicts)
	}
	if got := conflictText(d.conflicts); got != "组网网段 10.77.0.0/24 与接口 qc0 上的接口地址 10.77.0.128/25 重叠" {
		t.Fatalf("冲突说明：%q", got)
	}
	in, out := netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("10.77.0.200")
	rs := d.dropConflicted([]tunnel.Rule{{Peer: in, Proto: "tcp", Port: 22}, {Peer: out, Proto: "tcp", Port: 22}})
	if len(rs) != 1 || rs[0].Peer != in {
		t.Fatalf("冲突时应只去掉冲突范围内对端的规则：%v", rs)
	}
	if !d.inConflict(out) || d.inConflict(in) {
		t.Fatal("inConflict 判断错")
	}
	// 冲突消失
	if changed, conflict := d.noteNets(moved); !changed || !conflict || len(d.conflicts) != 0 {
		t.Fatalf("冲突消失：changed=%v conflict=%v conflicts=%v", changed, conflict, d.conflicts)
	}
	if rs := d.dropConflicted([]tunnel.Rule{{Peer: out}}); len(rs) != 1 {
		t.Fatal("冲突消失后规则应恢复")
	}
	// 比组网段还大的网络（如 10.0.0.0/8 的 VPN 路由）：全部对端都在冲突范围内
	if _, conflict := d.noteNets(append(append([]preflight.LocalNet{}, moved...), ln("vpn0", "10.0.0.0/8"))); !conflict {
		t.Fatal("覆盖组网段的路由应算冲突")
	}
	if rs := d.dropConflicted([]tunnel.Rule{{Peer: in}, {Peer: out}}); len(rs) != 0 {
		t.Fatalf("覆盖组网段时应去掉全部规则：%v", rs)
	}
}

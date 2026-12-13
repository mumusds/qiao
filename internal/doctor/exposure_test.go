package doctor

import (
	"context"
	"github.com/mumusds/qiao/internal/ipc"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0
   2: 0A004D0A:10E1 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0 100 0 0 10 0
   3: 0A004D0A:C001 1400A8C0:0016 01 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 0
   4: 0500A8C0:2382 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0 100 0 0 10 0
`

const procTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 6 1 0 100 0 0 10 0
   1: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 7 1 0 100 0 0 10 0
`

func TestParseProcNet(t *testing.T) {
	ls, err := parseProcNet(strings.NewReader(procTCP), false)
	if err != nil || len(ls) != 4 {
		t.Fatalf("%+v %v", ls, err)
	}
	want := []string{"0.0.0.0:22", "127.0.0.1:8080", "10.77.0.10:4321", "192.168.0.5:9090"}
	for i, l := range ls {
		if got := netip.AddrPortFrom(l.Addr, l.Port).String(); got != want[i] {
			t.Errorf("第 %d 条：%s，应为 %s", i, got, want[i])
		}
	}
	l6, err := parseProcNet(strings.NewReader(procTCP6), true)
	if err != nil || len(l6) != 2 || !l6[0].Addr.IsUnspecified() || l6[0].Port != 443 || !l6[1].Addr.IsLoopback() || l6[1].Port != 80 {
		t.Fatalf("%+v %v", l6, err)
	}
	if _, err := parseProcNet(strings.NewReader("hdr\n 0: zz:0016 0:0 0A\n"), false); err == nil {
		t.Error("坏地址应报错，而不是当作没有监听")
	}
}

func TestExposureFindings(t *testing.T) {
	ls, _ := parseProcNet(strings.NewReader(procTCP), false)
	l6, _ := parseProcNet(strings.NewReader(procTCP6), true)
	ls = append(ls, l6...)
	self := netip.MustParseAddr("10.77.0.10")
	// 22 声明仅组网可达却监听在所有接口；9090 声明仅组网可达却监听在局域网地址；443 已批准、通配 IPv6。
	fail, warn, info := exposureFindings(ls, self, map[uint16]bool{22: true, 9090: true, 4321: true, 8080: true}, map[uint16]bool{443: true}, 4243)
	if len(fail) != 2 || !strings.Contains(strings.Join(fail, "|"), "TCP 22 监听在所有接口") || !strings.Contains(strings.Join(fail, "|"), "TCP 9090 监听在192.168.0.5") {
		t.Errorf("fail = %v", fail)
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "TCP 443 监听在所有接口（含 IPv6）") {
		t.Errorf("warn = %v", warn)
	}
	if len(info) != 0 {
		t.Errorf("info = %v", info)
	}
	// 只监听组网地址或回环的服务不算暴露；没有声明时通配监听只是提示。
	fail, warn, info = exposureFindings(ls, self, nil, nil, 4243)
	if len(fail) != 0 || len(warn) != 0 || strings.Join(info, ",") != "22,443" {
		t.Errorf("无声明：%v %v %v", fail, warn, info)
	}
}

func TestProbeMeshOnly(t *testing.T) {
	// 9100 只有地址转换、没有监听（手写的端口转发、不占住宿主端口的容器发布）：只有试连看得出来。
	open := map[netip.AddrPort]bool{netip.MustParseAddrPort("192.0.2.20:9100"): true, netip.MustParseAddrPort("[2001:db8::20]:9100"): true}
	var mu sync.Mutex
	var tried []string
	dial := func(_ context.Context, ap netip.AddrPort) bool {
		mu.Lock()
		tried = append(tried, ap.String())
		mu.Unlock()
		return open[ap]
	}
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("2001:db8::20"), netip.MustParseAddr("172.17.0.1")}
	got := probeMeshOnly(context.Background(), addrs, []uint16{9100, 22}, dial)
	want := []string{"TCP 9100 经 192.0.2.20 连得上（本机自测）", "TCP 9100 经 2001:db8::20 连得上（本机自测）"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %v", got)
	}
	if len(tried) != 6 {
		t.Errorf("每个端口在每个地址上都应试连：%v", tried)
	}
	if got := probeMeshOnly(context.Background(), addrs, nil, dial); len(got) != 0 {
		t.Errorf("没有声明时不试连：%v", got)
	}
}

func TestProbeAddrsSkipsLoopbackAndOverlay(t *testing.T) {
	// 回环接口与组网段的地址不在其中；不论本机有哪些接口，结果里都不该出现它们。
	overlay := netip.MustParsePrefix("10.77.0.0/24")
	for _, a := range probeAddrs("qiao0", overlay) {
		if a.IsLoopback() || a.IsLinkLocalUnicast() || overlay.Contains(a) {
			t.Errorf("不该试连 %s", a)
		}
	}
}

func TestDialProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	ap := netip.MustParseAddrPort(ln.Addr().String())
	if !dialProbe(context.Background(), ap) {
		t.Error("有监听时应连得上")
	}
	ln.Close()
	if dialProbe(context.Background(), ap) {
		t.Error("监听关掉后不应连得上")
	}
}

// 授权里的 UDP 端口不把同号的 TCP 监听标成“已批准的入口端口”；“全部端口”的授权覆盖每个 TCP 监听。
func TestGrantedPorts(t *testing.T) {
	ls, _ := parseProcNet(strings.NewReader(procTCP), false)
	row := func(proto string, port uint16) ipc.Row {
		return ipc.Row{Stage: ipc.StageAllowed, Proto: proto, Port: port}
	}
	if g := grantedPorts(&ipc.Status{Inbound: []ipc.Row{row("udp", 22)}}, ls); g[22] {
		t.Error("UDP 22 的授权被算到 TCP 22 上")
	}
	if g := grantedPorts(&ipc.Status{Inbound: []ipc.Row{row("tcp", 22)}}, ls); !g[22] || g[8080] {
		t.Errorf("TCP 22：%v", g)
	}
	if g := grantedPorts(&ipc.Status{Inbound: []ipc.Row{row("any", 0)}}, ls); !g[22] || !g[8080] {
		t.Errorf("全部端口：%v", g)
	}
	if g := grantedPorts(&ipc.Status{Inbound: []ipc.Row{{Stage: ipc.StageEnded, Proto: "tcp", Port: 22}}}, ls); g[22] {
		t.Error("已结束的授权不算")
	}
}

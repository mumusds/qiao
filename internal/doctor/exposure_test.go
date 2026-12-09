package doctor

import (
	"net/netip"
	"strings"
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

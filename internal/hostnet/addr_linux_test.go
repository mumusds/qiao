package hostnet

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestConfigureTUNRejectsBadInput(t *testing.T) {
	ov := netip.MustParsePrefix("10.77.0.0/24")
	if err := ConfigureTUN("bad name", netip.MustParseAddr("10.77.0.2"), ov, 0); !errors.Is(err, ErrBadIfName) {
		t.Errorf("接口名: %v", err)
	}
	if err := ConfigureTUN("qiao0", netip.MustParseAddr("10.78.0.2"), ov, 0); !errors.Is(err, ErrBadAddr) {
		t.Errorf("网段外地址: %v", err)
	}
	if err := ConfigureTUN("qiao0", netip.MustParseAddr("10.77.0.2"), ov, 100); err == nil {
		t.Error("过小的 MTU 被接受")
	}
}

// 需要 root 与 /dev/net/tun；条件不具备时跳过。
func TestConfigureTUNAddsOnlyOverlayRoute(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root")
	}
	const name = "qiaotest0"
	before, _ := os.ReadFile("/proc/net/route")
	f, err := OpenTUN(name)
	if err != nil {
		t.Skipf("无法创建 TUN: %v", err)
	}
	defer f.Close()
	ov := netip.MustParsePrefix("10.213.7.0/24")
	for i := 0; i < 2; i++ { // 重复调用结果相同
		if err := ConfigureTUN(name, netip.MustParseAddr("10.213.7.9"), ov, 0); err != nil {
			t.Fatal(err)
		}
	}
	ifc, err := net.InterfaceByName(name)
	if err != nil || ifc.MTU != DefaultMTU || ifc.Flags&net.FlagUp == 0 {
		t.Fatalf("接口状态: %+v %v", ifc, err)
	}
	if q, err := os.ReadFile("/sys/class/net/" + name + "/tx_queue_len"); err != nil || strings.TrimSpace(string(q)) != strconv.Itoa(TxQueueLen) {
		t.Fatalf("发送队列长度: %q %v，应为上游默认 %d", q, err, TxQueueLen)
	}
	addrs, _ := ifc.Addrs()
	if len(addrs) != 1 || addrs[0].String() != "10.213.7.9/24" {
		t.Fatalf("接口地址: %v", addrs)
	}
	after, _ := os.ReadFile("/proc/net/route")
	var added []string
	for _, l := range strings.Split(string(after), "\n") {
		if l != "" && !strings.Contains(string(before), l) {
			added = append(added, l)
		}
	}
	// 0007D50A 是 10.213.7.0 的小端十六进制；掩码 00FFFFFF 即 /24。
	if len(added) != 1 || !strings.HasPrefix(added[0], name+"\t0007D50A\t00000000") || !strings.Contains(added[0], "00FFFFFF") {
		t.Fatalf("新增路由应只有组网网段一条，实际: %q", added)
	}
}

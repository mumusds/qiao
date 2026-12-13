package hostnet

import (
	"net/netip"
	"os"
	"os/exec"
	"testing"
)

// 主表与 local 表不在结果里；放进别的路由表的路由读得到（需 root 与 ip 命令，否则只验证能读）。
func TestPolicyRoutesV4(t *testing.T) {
	rs, err := PolicyRoutesV4()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Table == 254 || r.Table == 255 {
			t.Fatalf("不该列出主表或 local 表: %+v", r)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("需 root 才能加路由")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("没有 ip 命令")
	}
	want := netip.MustParsePrefix("198.18.77.0/24")
	if out, err := exec.Command("ip", "route", "add", want.String(), "dev", "lo", "table", "7777").CombinedOutput(); err != nil {
		t.Skipf("加不了路由: %v %s", err, out)
	}
	defer exec.Command("ip", "route", "del", want.String(), "dev", "lo", "table", "7777").Run()
	rs, err = PolicyRoutesV4()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Prefix == want && r.Table == 7777 && r.Iface == "lo" {
			return
		}
	}
	t.Fatalf("没读到表 7777 里的路由: %+v", rs)
}

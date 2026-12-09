package doctor

import (
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/ipc"
)

// 成员目录里的条目（与本机没有规则）不建立数据路径，不能被算成“没有可用数据路径”（ADR 0008）。
// 有规则的对端没有路径时仍然报告失败。
func TestDataPathIgnoresDirectoryEntries(t *testing.T) {
	st := &ipc.Status{Gateway: "connected", Peers: []ipc.Peer{
		{DeviceID: "b", IP: "10.77.0.3", Related: true, Path: "direct"},
		{DeviceID: "c", IP: "10.77.0.4", Related: false},
	}}
	r := &Report{}
	r.checkDataPath(st)
	if c := r.Checks[0]; c.Status != Pass || !strings.Contains(c.Detail, "有规则的对端 1 个") {
		t.Fatalf("目录条目不应影响结果: %+v", c)
	}
	st.Peers[0].Path = "none"
	r = &Report{}
	r.checkDataPath(st)
	if c := r.Checks[0]; c.Status != Fail || !strings.Contains(c.Detail, "10.77.0.3") || strings.Contains(c.Detail, "10.77.0.4") {
		t.Fatalf("有规则的对端无路径应失败，且只点名它: %+v", c)
	}
}

package doctor

import (
	"strings"
	"testing"
	"time"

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

// 只通 HTTPS、网关没有开启中继、签名器停机、控制面离线：各给出明确诊断（NET-01，故障表 L385～391）。
func TestHealthDiagnoses(t *testing.T) {
	now := time.Unix(10_000, 0)
	check := func(st *ipc.Status, f func(*Report, *ipc.Status), status Status, want ...string) {
		t.Helper()
		r := &Report{}
		f(r, st)
		c := r.Checks[0]
		if c.Status != status {
			t.Errorf("结果 %s，应为 %s：%+v", c.Status, status, c)
		}
		for _, w := range want {
			if !strings.Contains(c.Detail+c.Fix, w) {
				t.Errorf("缺少 %q：%+v", w, c)
			}
		}
	}
	dataPath := func(r *Report, st *ipc.Status) { r.checkDataPath(st) }
	proof := func(r *Report, st *ipc.Status) { r.checkProof(st, now) }

	check(&ipc.Status{Gateway: "unreachable", Relay: ipc.RelayUnreachable, Control: ipc.ControlOnline, NoDataPath: true,
		Peers: []ipc.Peer{{IP: "10.77.0.3", Related: true, Path: "none", Reason: "直连没有建立；到网关隧道不通，无法中继"}}},
		dataPath, Fail, "首版不能只靠 HTTPS 组网", "UDP 出站")
	check(&ipc.Status{Gateway: "connected", Relay: ipc.RelayOff, Control: ipc.ControlOnline,
		Peers: []ipc.Peer{{IP: "10.77.0.3", Related: true, Path: "none", Reason: "直连没有建立；网关没有开启中继"}}},
		dataPath, Fail, "10.77.0.3（直连没有建立；网关没有开启中继）", "开启 relay")
	check(&ipc.Status{Gateway: "connected", Relay: ipc.RelayOff, Peers: []ipc.Peer{{IP: "10.77.0.3", Related: true, Path: "direct"}}},
		dataPath, Pass, "网关没有开启中继")

	check(&ipc.Status{ProofValidUntil: 10_480, ProofIssuedAt: 9_580, Signer: ipc.SignerLate, Control: ipc.ControlOnline},
		proof, Fail, "签名器可能停机", "8 分钟后业务访问全部暂停", "qiao-admin signer")
	check(&ipc.Status{ProofValidUntil: 10_480, ProofIssuedAt: 9_580, Signer: ipc.Unknown, Control: ipc.ControlOffline},
		proof, Pass, "控制面离线", "已建连接可用到安全截止", "剩余 8 分钟")
}

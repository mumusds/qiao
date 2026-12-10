package main

import (
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/ipc"
)

func TestBackoff(t *testing.T) {
	for _, c := range []struct {
		base, max time.Duration
		want      []time.Duration
	}{
		{5 * time.Second, 8 * time.Second, []time.Duration{5, 8, 8, 8}},
		{time.Second, 8 * time.Second, []time.Duration{1, 2, 4, 8, 8}},
		{10 * time.Second, 8 * time.Second, []time.Duration{8, 8}},
	} {
		var every time.Duration
		for i, w := range c.want {
			every = backoff(every, c.base, c.max)
			if every != w*time.Second {
				t.Fatalf("base %s max %s 第 %d 次：%s，应为 %ds", c.base, c.max, i+1, every, w)
			}
		}
	}
}

// TestHealth 核对控制面、中继、签名器三项健康与“没有可用数据路径”的判定（NET-01，故障表 L385～391）。
func TestHealth(t *testing.T) {
	now := time.Unix(10_000, 0)
	const life = 900 // 证明寿命 15 分钟
	cases := []struct {
		name      string
		fails     int
		lastOK    int64
		gateway   string
		relayOff  bool
		issued    int64
		direct    bool
		control   string
		relay     string
		signer    string
		noDataPth bool
	}{
		{"刚启动还没同步过", 1, 0, "connected", false, 0, false, ipc.Unknown, ipc.RelayAvailable, ipc.Unknown, false},
		{"一切正常", 0, 9_990, "connected", false, 9_800, false, ipc.ControlOnline, ipc.RelayAvailable, ipc.SignerOK, false},
		{"网关没开中继", 0, 9_990, "connected", true, 9_800, true, ipc.ControlOnline, ipc.RelayOff, ipc.SignerOK, false},
		{"签名器错过续签", 0, 9_990, "connected", false, 10_000 - life/2 - 1, false, ipc.ControlOnline, ipc.RelayAvailable, ipc.SignerLate, false},
		{"签名器刚到一半", 0, 9_990, "connected", false, 10_000 - life/2, false, ipc.ControlOnline, ipc.RelayAvailable, ipc.SignerOK, false},
		{"控制面离线：签名器无从判断", 3, 9_000, "connected", false, 8_000, true, ipc.ControlOffline, ipc.RelayAvailable, ipc.Unknown, false},
		{"只通 HTTPS", 0, 9_990, "unreachable", false, 9_800, false, ipc.ControlOnline, ipc.RelayUnreachable, ipc.SignerOK, true},
		{"网关隧道不通但还有直连", 0, 9_990, "unreachable", false, 9_800, true, ipc.ControlOnline, ipc.RelayUnreachable, ipc.SignerOK, false},
		{"全断：报控制面离线，不报只通 HTTPS", 5, 9_000, "unreachable", false, 9_800, false, ipc.ControlOffline, ipc.RelayUnreachable, ipc.Unknown, false},
	}
	for _, c := range cases {
		d := &daemon{syncFails: c.fails, proofIssued: c.issued}
		if c.issued > 0 {
			d.proofExpires = c.issued + life
		}
		d.relayOff.Store(c.relayOff)
		st := ipc.Status{LastSyncOK: c.lastOK, Gateway: c.gateway}
		d.health(&st, now, c.direct)
		if st.Control != c.control || st.Relay != c.relay || st.Signer != c.signer || st.NoDataPath != c.noDataPth {
			t.Errorf("%s：control %s relay %s signer %s noDataPath %v；应为 %s %s %s %v", c.name,
				st.Control, st.Relay, st.Signer, st.NoDataPath, c.control, c.relay, c.signer, c.noDataPth)
		}
	}
}

// 存储故障与中央积压（T12；规格 L322）：同步失败是网关或本机存储造成的，控制面仍算在线，不报“控制面离线”，
// 也不对签名器下结论；同步正常而审计上传连续 3 轮没被收下才算中央积压。
func TestHealthStorageAndBacklog(t *testing.T) {
	now := time.Unix(10_000, 0)
	cases := []struct {
		name         string
		fails        int
		why          string
		auditFails   int32
		storage, ctl string
		signer       string
		backlog      bool
	}{
		{"网关存储故障", 1, ipc.StorageGateway, 0, ipc.StorageGateway, ipc.ControlOnline, ipc.Unknown, false},
		{"网关存储故障持续多轮：不说成控制面离线", 5, ipc.StorageGateway, 0, ipc.StorageGateway, ipc.ControlOnline, ipc.Unknown, false},
		{"本机库写不进", 1, ipc.StorageLocal, 0, ipc.StorageLocal, ipc.ControlOnline, ipc.Unknown, false},
		{"真断开：控制面离线，不是存储故障", 3, "", 0, "", ipc.ControlOffline, ipc.Unknown, false},
		{"同步正常、审计连续 3 轮没被收下：中央积压", 0, "", 3, "", ipc.ControlOnline, ipc.SignerOK, true},
		{"审计只失败 2 轮", 0, "", 2, "", ipc.ControlOnline, ipc.SignerOK, false},
		{"同步也失败：不算中央积压", 1, "", 5, "", ipc.Unknown, ipc.Unknown, false},
	}
	for _, c := range cases {
		d := &daemon{syncFails: c.fails, syncWhy: c.why, proofIssued: 9_800, proofExpires: 9_800 + 900}
		d.auditFails.Store(c.auditFails)
		st := ipc.Status{LastSyncOK: 9_990, Gateway: "connected"}
		if c.fails > 0 && c.why == "" && c.ctl == ipc.Unknown {
			st.LastSyncOK = 0
		}
		d.health(&st, now, true)
		if st.Storage != c.storage || st.Control != c.ctl || st.Signer != c.signer || st.Audit.Backlog != c.backlog {
			t.Errorf("%s：storage %q control %s signer %s backlog %v；应为 %q %s %s %v", c.name,
				st.Storage, st.Control, st.Signer, st.Audit.Backlog, c.storage, c.ctl, c.signer, c.backlog)
		}
	}
}

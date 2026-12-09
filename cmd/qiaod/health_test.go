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

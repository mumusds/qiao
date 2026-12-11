package nebula

import (
	"net/netip"
	"testing"

	"github.com/mumusds/qiao/third_party/nebula/config"
	"github.com/mumusds/qiao/third_party/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// qiao 自写：灯塔应答里对端报告的中继，只留 qiao.relay_allow 名单里的；没有名单时与上游相同。
func TestQiaoRelayAllow(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	base := "listen:\n  port: 4242\nrelay:\n  use_relays: true\n"
	require.NoError(t, c.LoadString(base))
	lh, err := NewLightHouseFromConfig(t.Context(), l, c, testCertState(netip.MustParsePrefix("10.128.0.1/24")), nil, nil)
	require.NoError(t, err)

	gw, other := netip.MustParseAddr("10.128.0.100"), netip.MustParseAddr("10.128.0.9")
	lh.lighthouses.Store(&[]netip.Addr{gw})
	lhh := lh.NewRequestHandler()

	// 网关应答“B 的中继是 gw 与 other”（other 是 B 自己报的，比如 B 被攻破了）
	reply := func(target netip.Addr) {
		n := &NebulaMeta{
			Type: NebulaMeta_HostQueryReply,
			Details: &NebulaMetaDetails{
				VpnAddr:       netAddrToProtoAddr(target),
				RelayVpnAddrs: []*Addr{netAddrToProtoAddr(gw), netAddrToProtoAddr(other)},
			},
		}
		lhh.handleHostQueryReply(n, []netip.Addr{gw})
	}

	relaysOf := func(target netip.Addr) []netip.Addr { // 与握手时一样，先整理再取
		rl := lh.QueryCache([]netip.Addr{target})
		rl.Rebuild(nil)
		return rl.CopyRelays()
	}

	// 没有名单：与上游相同，两个都用。
	b1 := netip.MustParseAddr("10.128.0.2")
	reply(b1)
	assert.ElementsMatch(t, []netip.Addr{gw, other}, relaysOf(b1), "没有 qiao.relay_allow 时行为与上游相同")

	// 有名单：只留名单里的网关。
	require.NoError(t, c.ReloadConfigString(base+"qiao:\n  relay_allow: [10.128.0.100]\n").Err)
	b2 := netip.MustParseAddr("10.128.0.3")
	reply(b2)
	assert.Equal(t, []netip.Addr{gw}, relaysOf(b2), "名单外的中继不进 RemoteList，也就不会去握手、请它中继")

	// 名单里写错的项丢掉：名单只会变小。
	require.NoError(t, c.ReloadConfigString(base+"qiao:\n  relay_allow: [nope]\n").Err)
	b3 := netip.MustParseAddr("10.128.0.4")
	reply(b3)
	assert.Empty(t, relaysOf(b3), "名单里只有写错的项时，一个中继也不留")

	// 去掉配置键：回到上游行为。
	require.NoError(t, c.ReloadConfigString(base).Err)
	b4 := netip.MustParseAddr("10.128.0.5")
	reply(b4)
	assert.ElementsMatch(t, []netip.Addr{gw, other}, relaysOf(b4))
}

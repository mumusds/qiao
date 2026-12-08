package nebula

import (
	"net/netip"
	"testing"

	"github.com/mumusds/qiao/third_party/nebula/config"
	"github.com/mumusds/qiao/third_party/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// qiao 自写：灯塔只应答获准的“查询者—被查者”组合，被拒时不发任何消息（含打洞通知）。
func TestQiaoLighthouseQueryFilter(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	c.Settings["lighthouse"] = map[string]any{"am_lighthouse": true}
	c.Settings["listen"] = map[string]any{"port": 4242}
	cs := testCertState(netip.MustParsePrefix("10.128.0.1/24"))
	lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
	require.NoError(t, err)
	lh.ifce = &mockEncWriter{}
	lhh := lh.NewRequestHandler()

	a, b, x := netip.MustParseAddr("10.128.0.2"), netip.MustParseAddr("10.128.0.3"), netip.MustParseAddr("10.128.0.4")
	aUDP, bUDP, xUDP := netip.MustParseAddrPort("192.0.2.2:4242"), netip.MustParseAddrPort("192.0.2.3:4242"), netip.MustParseAddrPort("192.0.2.4:4242")
	newLHHostUpdate(aUDP, a, []netip.AddrPort{aUDP}, lhh)
	newLHHostUpdate(bUDP, b, []netip.AddrPort{bUDP}, lhh)

	// 未设置过滤：与上游相同，谁问都答。
	r := sendLHHostRequest(xUDP, x, b, lhh, nil)
	require.NotNil(t, r.lastReply.msg, "未设置过滤时应当应答")

	var asked [][2]netip.Addr
	f := LighthouseQueryFilter(func(q, target netip.Addr) bool {
		asked = append(asked, [2]netip.Addr{q, target})
		return q == a && target == b
	})
	lh.qiaoQueryFilter.Store(&f)

	reply := newLHHostRequest(aUDP, a, b, lhh) // 只看查询应答，不看随后的打洞通知
	require.NotNil(t, reply.msg, "获准的组合应当应答")
	assertIp4InArray(t, reply.msg.Details.V4AddrPorts, bUDP)

	r = sendLHHostRequest(xUDP, x, b, lhh, nil)
	assert.Nil(t, r.lastReply.msg, "未获准的查询者不应收到任何消息")
	r = sendLHHostRequest(bUDP, b, a, lhh, nil)
	assert.Nil(t, r.lastReply.msg, "许可是有方向的，由过滤函数决定")
	assert.Equal(t, [][2]netip.Addr{{a, b}, {x, b}, {b, a}}, asked)

	// 没有地址的查询者一律拒绝。
	assert.False(t, lh.qiaoQueryAllowed(nil, b))

	lh.qiaoQueryFilter.Store(nil)
	r = sendLHHostRequest(xUDP, x, b, lhh, nil)
	assert.NotNil(t, r.lastReply.msg, "取消过滤后恢复上游行为")
}

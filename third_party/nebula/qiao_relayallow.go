package nebula

import (
	"net/netip"
	"slices"

	"github.com/mumusds/qiao/third_party/nebula/config"
)

// 本文件是 qiao 自写的，不来自上游。
//
// 端点只经自有网关中继（规格“直连探测与出站审计”：直连失败时只向经可信配置登记的自有网关发起中继请求；
// 发布阻断项“回退到非自有中继”）。
//
// 上游里，A 去连 B 时用哪些中继，是 B 自己向灯塔报告、再经灯塔应答传给 A 的：handleHostQueryReply 把应答里的
// 中继写进 RemoteList，受保护的 handshake_manager.go 与 relay_manager.go 从那里读出，先与中继握手，再请它转发。
// 一个被攻破的成员因此可以把别的成员报成自己的中继，让 A 去和那台设备握手、请它中继。
// 这里在灯塔应答写进 RemoteList 之前加一道检查：配置了 qiao.relay_allow 时只留名单里的地址。
// 没有这个配置键时与上游行为相同。握手、认证与中继本身的建立都不改。

// qiaoReloadRelayAllow 读 qiao.relay_allow。没有这个键时不过滤；有这个键时只留名单里的地址。
// 写错的项丢掉并记一条警告：名单只会因此变小，不会因此放开。
func (lh *LightHouse) qiaoReloadRelayAllow(c *config.C) {
	if !c.IsSet("qiao.relay_allow") {
		lh.qiaoRelayAllow.Store(nil)
		return
	}
	allow := []netip.Addr{}
	for _, v := range c.GetStringSlice("qiao.relay_allow", nil) {
		a, err := netip.ParseAddr(v)
		if err != nil {
			lh.l.Warn("qiao: relay_allow entry ignored", "relay", v, "error", err)
			continue
		}
		allow = append(allow, a)
	}
	lh.qiaoRelayAllow.Store(&allow)
}

// qiaoFilterRelays 只留名单里的中继地址；没有名单时原样返回。被丢掉的地址记一条警告（只在查询应答时发生，频率低）。
func (lh *LightHouse) qiaoFilterRelays(target netip.Addr, relays []netip.Addr) []netip.Addr {
	allow := lh.qiaoRelayAllow.Load()
	if allow == nil {
		return relays
	}
	out := make([]netip.Addr, 0, len(relays))
	for _, r := range relays {
		if slices.Contains(*allow, r) {
			out = append(out, r)
		} else {
			lh.l.Warn("qiao: relay not in relay_allow ignored", "vpnAddr", target, "relay", r)
		}
	}
	return out
}

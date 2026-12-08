package nebula

import "net/netip"

// 本文件是 qiao 自写的，不来自上游。它给灯塔的查询应答加一道检查。
//
// 上游的灯塔向任何已认证成员应答任何地址的查询，并随后通知被查者向查询者打洞，
// 等于把全网的地址拓扑交给每个成员。规格 GW-02 要求“网关仅提供必要的对端候选地址”。
// 这里只加检查、不改应答内容：过滤函数说不允许，就既不应答也不发打洞通知。

// LighthouseQueryFilter 判定 querier 是否可以得知 target 的候选地址。
// 它在数据面的收包路径上被调用，必须快且不阻塞。
type LighthouseQueryFilter func(querier, target netip.Addr) bool

// SetLighthouseQueryFilter 设置灯塔查询过滤函数。传 nil 恢复上游行为。
func (c *Control) SetLighthouseQueryFilter(f LighthouseQueryFilter) {
	if f == nil {
		c.f.lightHouse.qiaoQueryFilter.Store(nil)
		return
	}
	c.f.lightHouse.qiaoQueryFilter.Store(&f)
}

// qiaoQueryAllowed 在查询者的全部地址都获准时才返回真。没有地址的查询者一律拒绝。
func (lh *LightHouse) qiaoQueryAllowed(from []netip.Addr, target netip.Addr) bool {
	fp := lh.qiaoQueryFilter.Load()
	if fp == nil {
		return true
	}
	if len(from) == 0 {
		return false
	}
	for _, q := range from {
		if !(*fp)(q, target) {
			return false
		}
	}
	return true
}

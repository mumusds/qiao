package nebula

import "net/netip"

// 本文件是 qiao 自写的，不来自上游。
//
// 上游的失效检测只检查“有发出、没收到”的会话；空闲会话不检查，路径断了也要等到下一次有业务流量才发现。
// 规格要求显示当前路径并在路径不可用时给出诊断（NET-01、T32），所以这里提供一个入口，
// 让调用方把某条已有会话标记为“有发出”。上游的检查随后照常进行：对端有回应就保持，
// 没有回应就发它自己的认证测试包，再没有回应就按它自己的规则删除会话。
// 这里不发任何包、不建会话、不改判定条件，也不触碰握手与密钥。

// QiaoRequestLivenessCheck 请上游在下一个检查周期核对到 vpnAddr 的会话是否还活着。
// 没有会话时什么也不做，返回假。
func (c *Control) QiaoRequestLivenessCheck(vpnAddr netip.Addr) bool {
	h := c.f.hostMap.QueryVpnAddr(vpnAddr)
	if h == nil {
		return false
	}
	c.f.connectionManager.OutNoRebind(h)
	return true
}

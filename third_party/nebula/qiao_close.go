package nebula

import "github.com/mumusds/qiao/third_party/nebula/header"

// 本文件是 qiao 自写的，不来自上游。
//
// 上游的 Control.CloseTunnel 按组网地址找会话，只找得到主会话。同一个地址可以并存几条会话（双方同时发起、
// 重新握手），调用方核对出某一条非主会话的证书不符时，需要只拆这一条、不动别的（ID-03、POL-07）。
// 这里按本地索引找到那条会话，做与 CloseTunnel 相同的两步：通知对端，再用上游自己的 closeTunnel 拆除。
// 只拆不建，不改握手、密钥与任何判定条件。

// QiaoCloseIndex 拆掉本地索引为 localIndex 的那条已建立会话并通知对端。没有这条会话时返回假。
func (c *Control) QiaoCloseIndex(localIndex uint32) bool {
	h := c.f.hostMap.QueryIndex(localIndex)
	if h == nil {
		return false
	}
	c.f.send(header.CloseTunnel, 0, h.ConnectionState, h, []byte{}, make([]byte, 12, 12), make([]byte, mtu))
	c.f.closeTunnel(h)
	return true
}

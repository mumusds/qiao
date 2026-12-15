package nebula

// qiaoPacketStoreLen 在握手管理器的读锁下读 hh.packetStore 的长度（ADR 0029）。
//
// packetStore 由 StartHandshake 的回调在握手管理器的写锁下追加（cachePacket）。continueHandshake
// 在握手完成、调用 Complete 之前为一条日志读它的长度，那时只持有 hh 自己的锁，与追加竞争。
// 这里补上读锁；加锁顺序（先 hh、后握手管理器的读锁）与 continueHandshake 开头核对 indexes 的那一处相同。
func (hm *HandshakeManager) qiaoPacketStoreLen(hh *HandshakeHostInfo) int {
	hm.RLock()
	defer hm.RUnlock()
	return len(hh.packetStore)
}

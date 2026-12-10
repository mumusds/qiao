package nebula

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mumusds/qiao/third_party/nebula/config"
	"github.com/mumusds/qiao/third_party/nebula/overlay/batch"
)

// 本文件是 qiao 自写的，不来自上游。
//
// 中继按节点限速（GW-02“中继按已认证节点和会话设置速率”；ADR 0010；补充与勘误 C9）。
//
// 网关转发中继包的地方在受保护的 outside.go：先用发送方会话的密钥验过这个包（VerifyRelay），
// 再在原缓冲区里为目的方重新加密，然后 rxc.relayBatch.Commit 排进发送批。这里把 relayBatch
// 换成一个包装类型，只覆盖 Commit：按发出这个包的节点（外层头里的中继索引，已随包认证）
// 查它的字节令牌桶，超额就不排进去，即丢弃并计数。outside.go 一字不改。
//
// 认证与重新加密发生在丢弃之前，所以这里限的是转发出去的带宽，不是网关花在这些包上的 CPU。
// 建立中继的请求本身不经过这里（在受保护的 relay_manager.go 里），不受限。
// 速率为 0（配置里没有 qiao.relay_rate_bytes）时不做任何限制，与上游行为相同。

const (
	qiaoRelayBurst = 100 * time.Millisecond // 桶深：按速率折算这么久的量
	qiaoRelayIdle  = time.Minute            // 节点这么久没有中继包，就从表里清掉
)

type qiaoRelayLimit struct {
	rate  atomic.Int64 // 每个节点每秒可转发的字节数；0 = 不限
	mu    sync.Mutex
	nodes map[netip.Addr]*qiaoRelayBucket
	swept time.Time
}

type qiaoRelayBucket struct {
	tokens  float64
	at      time.Time
	dropped uint64 // 自上次被取走以来丢弃的包数
}

// qiaoReloadRelayLimit 读 qiao.relay_rate_bytes。启动时在开始收包之前就读，不留空窗。
func (f *Interface) qiaoReloadRelayLimit(c *config.C) {
	f.qiaoRelayLimit.rate.Store(int64(c.GetInt("qiao.relay_rate_bytes", 0)))
}

// allow 报告 addr 这个节点此刻能否再转发 n 字节；不能时记一次丢弃。
func (l *qiaoRelayLimit) allow(addr netip.Addr, n int, now time.Time) bool {
	rate := l.rate.Load()
	if rate <= 0 {
		return true
	}
	burst := float64(rate) * qiaoRelayBurst.Seconds()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.nodes == nil {
		l.nodes = map[netip.Addr]*qiaoRelayBucket{}
	}
	if now.Sub(l.swept) > qiaoRelayIdle {
		for a, b := range l.nodes {
			if now.Sub(b.at) > qiaoRelayIdle && b.dropped == 0 {
				delete(l.nodes, a)
			}
		}
		l.swept = now
	}
	b := l.nodes[addr]
	if b == nil {
		b = &qiaoRelayBucket{tokens: burst, at: now}
		l.nodes[addr] = b
	}
	if d := now.Sub(b.at); d > 0 {
		b.tokens = min(burst, b.tokens+d.Seconds()*float64(rate))
	}
	b.at = now
	if b.tokens < float64(n) {
		b.dropped++
		return false
	}
	b.tokens -= float64(n)
	return true
}

// drops 取出并清零各节点自上次调用以来丢弃的包数，只列有丢弃的节点。
func (l *qiaoRelayLimit) drops() map[netip.Addr]uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[netip.Addr]uint64{}
	for a, b := range l.nodes {
		if b.dropped > 0 {
			out[a] = b.dropped
			b.dropped = 0
		}
	}
	return out
}

// qiaoSendBatch 是 flushSendBatch 需要的那部分发送批：上游的 *batch.SendBatch 与下面的包装类型都满足。
type qiaoSendBatch interface {
	Len() int
	Flush() (int, error)
}

// qiaoRelayBatch 包装每个收包协程自己的中继发送批（不跨协程共享）。
type qiaoRelayBatch struct {
	*batch.SendBatch
	f     *Interface
	rxc   *rxContext
	cache map[uint32]netip.Addr // 中继索引 → 发送方节点；每次发出（Flush）后清空
}

func (f *Interface) qiaoNewRelayBatch(sb *batch.SendBatch, rxc *rxContext) *qiaoRelayBatch {
	return &qiaoRelayBatch{SendBatch: sb, f: f, rxc: rxc, cache: map[uint32]netip.Addr{}}
}

// Commit 只在 outside.go 转发中继包时调用；此时 rxc.h 仍是刚验过的外层头。
func (b *qiaoRelayBatch) Commit(pkt []byte, dst netip.AddrPort) {
	if b.f.qiaoRelayLimit.rate.Load() > 0 {
		idx := b.rxc.h.RemoteIndex
		addr, ok := b.cache[idx]
		if !ok {
			hi := b.f.hostMap.QueryRelayIndex(idx)
			if hi == nil || len(hi.vpnAddrs) == 0 {
				return // 查不到发送方（会话刚被拆除）：不转发
			}
			addr = hi.vpnAddrs[0]
			b.cache[idx] = addr
		}
		if !b.f.qiaoRelayLimit.allow(addr, len(pkt), time.Now()) {
			return
		}
	}
	b.SendBatch.Commit(pkt, dst)
}

func (b *qiaoRelayBatch) Flush() (int, error) {
	clear(b.cache)
	return b.SendBatch.Flush()
}

// QiaoRelayDrops 取出并清零各节点自上次调用以来因中继限速被丢弃的包数（按节点的组网地址）。
func (c *Control) QiaoRelayDrops() map[netip.Addr]uint64 {
	return c.f.qiaoRelayLimit.drops()
}

package nebula

import (
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"

	"github.com/mumusds/qiao/third_party/nebula/cert"
	"github.com/mumusds/qiao/third_party/nebula/header"
	"github.com/mumusds/qiao/third_party/nebula/metrics"
	"github.com/mumusds/qiao/third_party/nebula/test"
	"github.com/mumusds/qiao/third_party/nebula/udp"
)

// qiao：握手进行中，一个协程经 StartHandshake 的回调往 packetStore 里缓存待发的包（数据包路径的情形），
// 另一个协程读它的长度（continueHandshake 记日志的情形）。读的一方不持握手管理器的锁时竞争检测必报；
// 改用 qiaoPacketStoreLen 之后不报（patches/lock/，ADR 0029）。
func TestQiaoPacketStoreLenConcurrentCache(t *testing.T) {
	l := test.NewLoggerWithOutputAndLevel(io.Discard, slog.LevelError)
	peer := netip.MustParseAddr("100.64.99.4")
	hm := NewHandshakeManager(l, newHostMap(l), newTestLighthouse(), &udp.NoopConn{}, defaultHandshakeConfig)
	hm.f = &Interface{handshakeManager: hm, pki: &PKI{}, l: l}
	hm.f.pki.cs.Store(&CertState{initiatingVersion: cert.Version1, privateKey: []byte{}, v1Cert: &dummyCert{version: cert.Version1}})

	var hh *HandshakeHostInfo
	hm.StartHandshake(peer, func(h *HandshakeHostInfo) { hh = h })
	if hh == nil {
		t.Fatal("没有拿到进行中的握手")
	}
	m := &cachedPacketMetrics{sent: metrics.NewCounter(), dropped: metrics.NewCounter()}
	noop := func(header.MessageType, header.MessageSubType, *HostInfo, []byte, []byte, []byte) {}

	const rounds = 2000
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			hm.StartHandshake(peer, func(h *HandshakeHostInfo) {
				if len(h.packetStore) >= maxCachedPackets {
					h.packetStore = nil // 持着握手管理器的写锁；清空后继续追加，让写一直发生
				}
				h.cachePacket(l, header.Message, 0, []byte{1}, noop, m)
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			if n := hm.qiaoPacketStoreLen(hh); n < 0 || n > maxCachedPackets {
				t.Errorf("长度 %d 越界", n)
				return
			}
		}
	}()
	wg.Wait()
}

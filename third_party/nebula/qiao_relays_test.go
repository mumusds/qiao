package nebula

import (
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/mumusds/qiao/third_party/nebula/test"
)

// qiao：StartRelays 读中继列表与另一协程换中继集合并发（握手协程与连接管理协程的情形）。
// relay_manager.go 回移上游主线的 CopyRelays 之前，竞争检测必报；之后不报（patches/backport/）。
func TestQiaoStartRelaysConcurrentRebuild(t *testing.T) {
	target := netip.MustParseAddr("100.64.99.4")
	other := netip.MustParseAddr("100.64.99.5")
	owner := netip.MustParseAddr("100.64.99.1")

	// 中继要么是目标自身，要么在本机地址表里：循环体都会跳过，不碰握手（照上游 TestStartRelaysLogDedupe）。
	table := new(bart.Lite)
	table.Insert(netip.PrefixFrom(other, other.BitLen()))
	f := &Interface{myVpnAddrsTable: table}
	l := test.NewLoggerWithOutputAndLevel(io.Discard, slog.LevelError)
	rm := &relayManager{l: l, hostmap: newHostMap(l)}
	rm.useRelays.Store(true)

	rl := NewRemoteList([]netip.Addr{target}, nil)
	set := func(rs ...netip.Addr) {
		rl.Lock()
		rl.unlockedSetRelay(owner, rs)
		rl.Unlock()
		rl.Rebuild(nil)
	}
	set(target)
	hh := &HandshakeHostInfo{hostinfo: &HostInfo{vpnAddrs: []netip.Addr{target}, localIndexId: 1, remotes: rl}}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			rm.StartRelays(f, target, hh, nil)
		}
	})
	for i := 0; i < 2000; i++ {
		if i%2 == 0 {
			set(target, other)
		} else {
			set(target)
		}
	}
	close(stop)
	wg.Wait()

	if got := rl.CopyRelays(); len(got) != 1 || got[0] != target {
		t.Fatalf("relays = %v，预期只有 %s", got, target)
	}
}

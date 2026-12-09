package nebula

import (
	"net/netip"
	"sync"
	"testing"
)

// 中继集合不变时 Rebuild 不写 relays：与 StartRelays 那样不加锁的读并发时，竞争检测不报（见 qiao_relays.go）。
func TestQiaoRelaysNotRewrittenWhenUnchanged(t *testing.T) {
	rl := NewRemoteList([]netip.Addr{netip.MustParseAddr("10.77.0.3")}, nil)
	gw, other := netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.9")
	owner := netip.MustParseAddr("10.77.0.1")
	rl.Lock()
	rl.unlockedSetRelay(owner, []netip.Addr{gw, gw})
	rl.Unlock()
	rl.Rebuild(nil)
	if len(rl.relays) != 1 || rl.relays[0] != gw {
		t.Fatalf("relays = %v，预期只有 %s", rl.relays, gw)
	}
	first := &rl.relays[0]

	// 模拟 StartRelays：不加锁读 relays。同时反复 Rebuild（含缓存变了但集合没变的情形）。
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			rs := rl.relays
			for _, a := range rs {
				_ = a.IsValid()
			}
		}
	})
	for i := 0; i < 200; i++ {
		if i%50 == 0 {
			rl.Lock()
			rl.unlockedSetRelay(owner, []netip.Addr{gw})
			rl.Unlock()
		}
		rl.ForEach(nil, func(netip.AddrPort, bool) {})
	}
	close(stop)
	wg.Wait()
	if &rl.relays[0] != first {
		t.Fatal("集合没变，relays 却被换掉了")
	}

	// 集合真变了：换成新切片，去重并排好序。
	rl.Lock()
	rl.unlockedSetRelay(owner, []netip.Addr{other, gw, other})
	rl.Unlock()
	rl.Rebuild(nil)
	if len(rl.relays) != 2 || rl.relays[0] != gw || rl.relays[1] != other || !qiaoSortedUnique(rl.relays) {
		t.Fatalf("relays = %v", rl.relays)
	}
	if !qiaoSortedUnique(nil) || qiaoSortedUnique([]netip.Addr{gw, gw}) || qiaoSortedUnique([]netip.Addr{other, gw}) {
		t.Fatal("qiaoSortedUnique 判错")
	}
}

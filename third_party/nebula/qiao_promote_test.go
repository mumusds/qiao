package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/mumusds/qiao/third_party/nebula/config"
	"github.com/mumusds/qiao/third_party/nebula/test"
)

func TestQiaoPromote(t *testing.T) {
	a := netip.MustParseAddr("10.77.0.3")
	t0 := time.Unix(1_800_000_000, 0)
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

	var off qiaoPromote
	off.directLost(a, t0)
	for i := 0; i < 3; i++ {
		if !off.allow(a, t0) {
			t.Fatal("未配置时应与上游相同：不限制")
		}
	}

	var p qiaoPromote
	p.cooldown.Store(int64(30 * time.Second))
	p.interval.Store(int64(5 * time.Second))
	p.max.Store(int64(20 * time.Second))

	// 一开始就只走中继：立即可以探测一次，之后 5、10、20、20 秒。
	want := []struct {
		s  float64
		ok bool
	}{{0, true}, {1, false}, {4.9, false}, {5, true}, {14.9, false}, {15, true}, {34.9, false}, {35, true}, {54.9, false}, {55, true}}
	for _, w := range want {
		if got := p.allow(a, at(w.s)); got != w.ok {
			t.Fatalf("第 %.1f 秒：allow = %v，预期 %v", w.s, got, w.ok)
		}
	}

	// 回到直连：忘掉记录。再失去直连：冷却 30 秒，之后从 5 秒重新开始翻倍。
	p.direct(a)
	if p.n.Load() != 0 {
		t.Fatal("回到直连后应忘掉记录")
	}
	p.directLost(a, at(100))
	for _, w := range []struct {
		s  float64
		ok bool
	}{{100, false}, {129.9, false}, {130, true}, {134.9, false}, {135, true}, {145, true}} {
		if got := p.allow(a, at(w.s)); got != w.ok {
			t.Fatalf("冷却：第 %.1f 秒 allow = %v，预期 %v", w.s, got, w.ok)
		}
	}
	// 各对端分开计。
	if !p.allow(netip.MustParseAddr("10.77.0.4"), at(130)) {
		t.Fatal("另一个对端不受影响")
	}

	// 配置键。
	l := test.NewLogger()
	c := config.NewC(l)
	if err := c.LoadString(`qiao: {promote_cooldown: 7s, promote_interval: 2s, promote_interval_max: 9s}`); err != nil {
		t.Fatal(err)
	}
	f := &Interface{}
	f.qiaoReloadPromote(c)
	if f.qiaoPromote.cooldown.Load() != int64(7*time.Second) || f.qiaoPromote.interval.Load() != int64(2*time.Second) || f.qiaoPromote.max.Load() != int64(9*time.Second) {
		t.Fatal("没有读到 qiao.promote_* 配置")
	}
}

// 候选地址为空时 TryPromoteBest 不消耗探测名额（rc.8 回归里 failover 第 8 步偶发：冷却后的前三轮名额
// 在候选为空时被用掉，第一批测试包推迟到约 65 秒）。
func TestQiaoPromoteNoAddrsKeepsSlot(t *testing.T) {
	peer := netip.MustParseAddr("10.77.0.3")
	ifce := &Interface{}
	ifce.tryPromoteEvery.Store(1)
	ifce.reQueryEvery.Store(1 << 30)
	ifce.qiaoPromote.cooldown.Store(int64(30 * time.Second))
	ifce.qiaoPromote.interval.Store(int64(5 * time.Second))
	ifce.qiaoPromote.max.Store(int64(20 * time.Second))

	rl := NewRemoteList([]netip.Addr{peer}, nil)
	if rl.qiaoHasAddrs(nil) {
		t.Fatal("新建的地址表不应有候选")
	}
	h := &HostInfo{vpnAddrs: []netip.Addr{peer}, remotes: rl} // remote 无效：会话经中继
	for i := 0; i < 5; i++ {
		h.TryPromoteBest(nil, ifce)
	}
	ifce.qiaoPromote.mu.Lock()
	_, spent := ifce.qiaoPromote.peers[peer]
	ifce.qiaoPromote.mu.Unlock()
	if spent {
		t.Fatal("候选为空时不应向 qiaoPromote 要名额")
	}
	if !ifce.qiaoPromote.allow(peer, time.Now()) {
		t.Fatal("候选为空期间名额被消耗了")
	}

	rl.LearnRemote(peer, netip.MustParseAddrPort("192.0.2.9:4242"))
	if !rl.qiaoHasAddrs(nil) {
		t.Fatal("学到地址后应有候选")
	}
	if (*RemoteList)(nil).qiaoHasAddrs(nil) {
		t.Fatal("空指针不应有候选")
	}
}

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

// due 只看时刻，不排下一次：没有候选地址可发的那几轮不该把退避往后推。
func TestQiaoPromoteDue(t *testing.T) {
	a := netip.MustParseAddr("10.77.0.3")
	t0 := time.Unix(1_800_000_000, 0)
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

	var off qiaoPromote
	if !off.due(a, t0) {
		t.Fatal("未配置时 due 应为真")
	}

	var p qiaoPromote
	p.cooldown.Store(int64(30 * time.Second))
	p.interval.Store(int64(5 * time.Second))
	p.max.Store(int64(20 * time.Second))
	p.directLost(a, t0)
	if p.due(a, at(29.9)) {
		t.Fatal("冷却期内 due 应为假")
	}
	// 冷却过后反复问 due，不消耗轮次：第一次真正探测仍从起始间隔开始。
	for _, s := range []float64{30, 37, 52} {
		if !p.due(a, at(s)) {
			t.Fatalf("第 %.0f 秒：冷却已过，due 应为真", s)
		}
	}
	if !p.allow(a, at(60)) {
		t.Fatal("第 60 秒有了候选地址：应允许探测")
	}
	if p.allow(a, at(64.9)) || !p.allow(a, at(65)) {
		t.Fatal("第一次探测之后的间隔应是起始间隔 5 秒，没有被之前空转的几轮推后")
	}
}

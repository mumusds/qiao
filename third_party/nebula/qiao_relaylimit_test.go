package nebula

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/mumusds/qiao/third_party/nebula/config"
	"github.com/mumusds/qiao/third_party/nebula/test"
	"github.com/mumusds/qiao/third_party/nebula/udp"
)

// 令牌桶：按节点分开、按字节计、桶深 100 毫秒的量、随时间补充；不配置时不限。
func TestQiaoRelayLimitBucket(t *testing.T) {
	a, b := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")
	t0 := time.Unix(1_800_000_000, 0)

	var off qiaoRelayLimit
	for range 1000 {
		if !off.allow(a, 1500, t0) {
			t.Fatal("未配置时应与上游相同：不限制")
		}
	}

	var l qiaoRelayLimit
	l.rate.Store(10_000) // 每秒 1 万字节，桶深 1000 字节
	if !l.allow(a, 1000, t0) || l.allow(a, 1, t0) {
		t.Fatal("桶深应为 100 毫秒的量（1000 字节）")
	}
	if !l.allow(b, 1000, t0) {
		t.Fatal("另一个节点不受影响")
	}
	if l.allow(a, 600, t0.Add(50*time.Millisecond)) || !l.allow(a, 500, t0.Add(50*time.Millisecond)) {
		t.Fatal("50 毫秒应补回 500 字节")
	}
	if !l.allow(a, 1000, t0.Add(10*time.Second)) || l.allow(a, 1, t0.Add(10*time.Second)) {
		t.Fatal("补充不应超过桶深")
	}
	if d := l.drops(); d[a] != 3 || d[b] != 0 || len(d) != 1 {
		t.Fatalf("丢弃计数 %v", d)
	}
	if d := l.drops(); len(d) != 0 {
		t.Fatalf("取出后应清零：%v", d)
	}
	// 一分钟没有中继包且没有待取的丢弃计数的节点被清掉。
	l.allow(a, 1, t0.Add(2*time.Minute))
	if _, ok := l.nodes[b]; ok || len(l.nodes) != 1 {
		t.Fatalf("空闲节点没有被清掉：%v", l.nodes)
	}

	// 配置键。
	c := config.NewC(test.NewLogger())
	if err := c.LoadString(`qiao: {relay_rate_bytes: 12500000}`); err != nil {
		t.Fatal(err)
	}
	f := &Interface{}
	f.qiaoReloadRelayLimit(c)
	if f.qiaoRelayLimit.rate.Load() != 12_500_000 {
		t.Fatal("没有读到 qiao.relay_rate_bytes")
	}
}

// 转发路径：超出发送方额度的中继包在排进发送批之前被丢弃，记在发送方名下；额度内的原样转发。
func TestQiaoRelayLimitForwarding(t *testing.T) {
	p := newRelayBatchPath(t, noise.CipherChaChaPoly)
	var wire [][]byte
	for i := range 16 {
		wire = append(wire, p.wrap(t, bytes.Repeat([]byte{byte(i)}, 64)))
	}
	size := len(wire[0]) // 外层包与转发出去的包一样长
	// 桶深恰好够 3 个包（每秒 30 个包的量）；测试在几十毫秒内跑完，最多再补出 1 个。
	p.f.qiaoRelayLimit.rate.Store(int64(size*3) * 10)
	p.conn.read = func(r udp.EncReader, flush func()) {
		for _, w := range wire {
			r(p.source.GetRemote(), w)
		}
		flush()
	}
	p.f.listenOut(0)
	got := len(p.conn.packets())
	if got < 3 || got > 4 {
		t.Fatalf("转发了 %d 个包，应为 3 个（慢机器上最多 4 个）", got)
	}
	d := p.f.qiaoRelayLimit.drops()
	if d[p.source.vpnAddrs[0]] != uint64(16-got) || len(d) != 1 {
		t.Fatalf("丢弃计数 %v，应记在发送方 %s 名下 %d 个", d, p.source.vpnAddrs[0], 16-got)
	}
}

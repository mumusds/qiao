package peerctl

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func start(t *testing.T, h Handler) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Serve(ctx, ln, h); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln
}

func dial(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRoundTrip(t *testing.T) {
	ln := start(t, func(_ context.Context, from netip.Addr, kind int, raw []byte) (int, []byte, int) {
		if from != netip.MustParseAddr("127.0.0.1") {
			t.Errorf("from = %v", from)
		}
		if kind == 9 {
			return StatusReject, nil, 0
		}
		return StatusOK, append([]byte("re:"), raw...), kind + 1
	})
	st, reply, rk, err := Send(dial(t, ln), 1, []byte("hello"))
	if err != nil || st != StatusOK || rk != 2 || !bytes.Equal(reply, []byte("re:hello")) {
		t.Fatalf("st=%d rk=%d reply=%q err=%v", st, rk, reply, err)
	}
	st, reply, _, err = Send(dial(t, ln), 9, []byte("x"))
	if err != nil || st != StatusReject || reply != nil {
		t.Fatalf("st=%d reply=%q err=%v", st, reply, err)
	}
}

func TestLimits(t *testing.T) {
	called := false
	ln := start(t, func(context.Context, netip.Addr, int, []byte) (int, []byte, int) {
		called = true
		return StatusOK, nil, 0
	})
	if _, _, _, err := Send(dial(t, ln), 1, make([]byte, MaxObject+1)); err != ErrTooLarge {
		t.Fatalf("本端应拒绝超长对象: %v", err)
	}
	if _, _, _, err := Send(dial(t, ln), 1, nil); err != ErrTooLarge {
		t.Fatalf("本端应拒绝空对象: %v", err)
	}
	// 绕过 Send 直接声明一个超长帧：服务端不读正文、不调用处理函数，直接断开。
	c := dial(t, ln)
	hdr := []byte{1}
	hdr = binary.BigEndian.AppendUint32(hdr, MaxObject+1)
	c.Write(hdr)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _ := c.Read(make([]byte, 8)); n != 0 {
		t.Fatal("超长帧不应得到应答")
	}
	c.Close()
	if called {
		t.Fatal("超长帧不应到达处理函数")
	}
}

// 按对端限并发与频率：一个地址占不满全部名额，别的地址照常进；令牌用完后要等补充。
func TestPeerLimiter(t *testing.T) {
	l := &peerLimiter{peers: map[netip.Addr]*peerState{}}
	a, b := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")
	now := time.Unix(1700000000, 0)
	for i := 0; i < MaxPerPeer; i++ {
		if !l.enter(a, now) {
			t.Fatalf("第 %d 条应能进", i+1)
		}
	}
	if l.enter(a, now) {
		t.Fatal("同一对端超过并发上限仍能进")
	}
	if !l.enter(b, now) {
		t.Fatal("别的对端被连累")
	}
	l.leave(a)
	l.leave(a)
	l.leave(b)
	// 频率：一口气用完令牌。
	n := 0
	for l.enter(a, now) {
		l.leave(a)
		n++
		if n > 2*PeerBurst {
			break
		}
	}
	if n != PeerBurst-MaxPerPeer {
		t.Fatalf("令牌桶放行 %d 条，应为 %d", n, PeerBurst-MaxPerPeer)
	}
	if !l.enter(b, now) {
		t.Fatal("a 的令牌用完不该影响 b")
	}
	if l.enter(a, now.Add(PeerRefill/2)) {
		t.Fatal("令牌没补上就放行了")
	}
	if !l.enter(a, now.Add(2*PeerRefill)) {
		t.Fatal("令牌补上后应放行")
	}
}

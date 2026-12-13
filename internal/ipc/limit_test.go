package ipc

import (
	"context"
	"io"
	"log/slog"
	"testing"
)

// OPS-02：一个账户占不满全部连接名额；root 另算，别的账户挤不掉它。
func TestLimitListenerPerUID(t *testing.T) {
	l := &limitListener{per: map[uint32]int{}}
	for i := 0; i < maxConnsPerUID; i++ {
		if !l.take(1000, true) {
			t.Fatalf("账户内第 %d 条被拒", i)
		}
	}
	if l.take(1000, true) {
		t.Fatal("同一账户超过上限仍被接受")
	}
	if !l.take(1001, true) {
		t.Fatal("别的账户应不受影响")
	}
	// 许多账户（或取不到凭据的连接）把总名额占满：root 仍连得上。
	for l.take(0, false) {
	}
	if l.total != maxConns {
		t.Fatalf("总数 = %d，应为 %d", l.total, maxConns)
	}
	if l.take(2000, true) {
		t.Fatal("总名额已满仍接受非 root 账户")
	}
	if !l.take(0, true) {
		t.Fatal("总名额已满时 root 应仍可连接")
	}
	l.give(0, true)
	l.give(1000, true)
	if !l.take(2000, true) {
		t.Fatal("释放后应可再接受")
	}
}

type denyCount struct {
	Backend
	n int
}

func (d *denyCount) Denied(context.Context, Caller, string, string) { d.n++ }

// OPS-04：同一账户反复的同一种越权调用只留一次痕，不能拿来刷本机库。
func TestDenyThrottled(t *testing.T) {
	b := &denyCount{}
	s := &Server{Backend: b, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for i := 0; i < 50; i++ {
		s.deny(context.Background(), Caller{UID: 1000}, "approve", "")
	}
	s.deny(context.Background(), Caller{UID: 1000}, "withdraw", "")
	s.deny(context.Background(), Caller{UID: 1001}, "approve", "")
	if b.n != 3 {
		t.Fatalf("留痕 %d 次，应为 3（两个账户、两种操作）", b.n)
	}
}

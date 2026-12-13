package ratelimit

import (
	"strconv"
	"testing"
	"time"
)

// 窗口内最多 N 次；窗口滑过后恢复；不同的键互不影响；Peek 不计数。
func TestSlidingWindow(t *testing.T) {
	l, lim, now := New(), Limit{N: 3, Window: time.Minute}, time.Unix(1_800_000_000, 0)
	for i := 0; i < 3; i++ {
		if !l.Allow("a", lim, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("第 %d 次应放行", i+1)
		}
	}
	if l.Allow("a", lim, now.Add(10*time.Second)) || l.Peek("a", lim, now.Add(10*time.Second)) {
		t.Error("第 4 次应被拒")
	}
	if !l.Peek("b", lim, now) || !l.Allow("b", lim, now) {
		t.Error("别的键不应受影响")
	}
	for i := 0; i < 5; i++ {
		l.Peek("c", lim, now)
	}
	if !l.Allow("c", lim, now) {
		t.Error("Peek 不应计数")
	}
	// 第一次落在窗口外之后，恢复一次额度。
	if !l.Allow("a", lim, now.Add(60500*time.Millisecond)) {
		t.Error("窗口滑过后应恢复")
	}
	if l.Allow("a", lim, now.Add(60500*time.Millisecond)) {
		t.Error("只恢复一次额度")
	}
}

// 清理按各键自己的窗口：短窗口的调用不得清掉长窗口的计数；过期的键不论总数多少都会被清掉。
func TestSweepUsesEachKeysWindow(t *testing.T) {
	l := New()
	t0 := time.Unix(1_800_000_000, 0)
	long, short := Limit{N: 2, Window: 15 * time.Minute}, Limit{N: 1000, Window: time.Minute}
	l.Allow("verify/s/a", long, t0)
	l.Allow("verify/s/a", long, t0)
	for i := 0; i < 60_000; i++ {
		l.Allow("k"+strconv.Itoa(i), short, t0)
	}
	// 5 分钟后一次短窗口的调用触发清理：长窗口的键仍在、仍然满额；短窗口的键都已过期被清掉。
	t1 := t0.Add(5 * time.Minute)
	l.Allow("send/g", short, t1)
	if l.Allow("verify/s/a", long, t1) {
		t.Fatal("长窗口的计数被短窗口的清理清零了")
	}
	l.mu.Lock()
	n := len(l.hits)
	l.mu.Unlock()
	if n != 2 {
		t.Errorf("清理后剩 %d 个键，应只剩 2 个", n)
	}
	if !l.Allow("verify/s/a", long, t0.Add(16*time.Minute)) {
		t.Error("窗口过去后仍被拒")
	}
}

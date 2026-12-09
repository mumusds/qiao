package ratelimit

import (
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

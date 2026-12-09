package auth

import (
	"sync"
	"time"
)

// Limit 是“窗口内最多 N 次”。
type Limit struct {
	N      int
	Window time.Duration
}

// limiter 是内存里的滑动窗口计数器（WEB-02：跨挑战按账号、来源和全局配额限速）。
// 进程重启后计数清零；单个挑战的失败次数另存于库中，不受影响。
type limiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newLimiter() *limiter { return &limiter{hits: map[string][]time.Time{}} }

// allow 在窗口内未达上限时记一次并返回真；已达上限返回假且不记。
func (l *limiter) allow(key string, lim Limit, now time.Time) bool {
	if lim.N <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-lim.Window)
	old := l.hits[key]
	kept := old[:0]
	for _, t := range old {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= lim.N {
		l.hits[key] = kept
		return false
	}
	l.hits[key] = append(kept, now)
	if len(l.hits) > 50_000 { // 键太多时丢掉已空的
		for k, v := range l.hits {
			if len(v) == 0 || !v[len(v)-1].After(cut) {
				delete(l.hits, k)
			}
		}
	}
	return true
}

// peek 报告是否还有余量，不记数。
func (l *limiter) peek(key string, lim Limit, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	cut := now.Add(-lim.Window)
	for _, t := range l.hits[key] {
		if t.After(cut) {
			n++
		}
	}
	return n < lim.N
}

// Package ratelimit 是内存里的滑动窗口限速器，登录与入网接口共用。
package ratelimit

import (
	"sync"
	"time"
)

// Limit 是“窗口内最多 N 次”。
type Limit struct {
	N      int
	Window time.Duration
}

// Limiter 是按键计数的滑动窗口限速器。计数只在内存里，进程重启后清零。
type Limiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

// New 建立限速器。
func New() *Limiter { return &Limiter{hits: map[string][]time.Time{}} }

// Allow 在窗口内未达上限时记一次并返回真；已达上限返回假且不记。
func (l *Limiter) Allow(key string, lim Limit, now time.Time) bool {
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

// Peek 报告是否还有余量，不记数。
func (l *Limiter) Peek(key string, lim Limit, now time.Time) bool {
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

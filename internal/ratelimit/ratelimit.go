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

// sweepEvery 是清理过期键的间隔。清理按各键自己的窗口判断，与触发清理的那次调用用什么窗口无关。
const sweepEvery = time.Minute

type entry struct {
	hits   []time.Time
	window time.Duration // 这个键最近一次调用所用的窗口：过了它，记录才算过期
}

// Limiter 是按键计数的滑动窗口限速器。计数只在内存里，进程重启后清零。
// 同一个键应始终用同一个 Limit；不同的键可以用不同的窗口。
type Limiter struct {
	mu    sync.Mutex
	hits  map[string]*entry
	swept time.Time
}

// New 建立限速器。
func New() *Limiter { return &Limiter{hits: map[string]*entry{}} }

// Allow 在窗口内未达上限时记一次并返回真；已达上限返回假且不记。
func (l *Limiter) Allow(key string, lim Limit, now time.Time) bool {
	if lim.N <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
	e := l.hits[key]
	if e == nil {
		e = &entry{}
		l.hits[key] = e
	}
	if lim.Window > e.window {
		e.window = lim.Window
	}
	cut := now.Add(-lim.Window)
	kept := e.hits[:0]
	for _, t := range e.hits {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	e.hits = kept
	if len(kept) >= lim.N {
		return false
	}
	e.hits = append(kept, now)
	return true
}

// sweep 每隔 sweepEvery 丢掉已过期的键：最后一次命中早于该键自己的窗口。键再多，摊到每次调用上也只是常数。
func (l *Limiter) sweep(now time.Time) {
	if d := now.Sub(l.swept); d >= 0 && d < sweepEvery {
		return
	}
	l.swept = now
	for k, e := range l.hits {
		if len(e.hits) == 0 || !e.hits[len(e.hits)-1].After(now.Add(-e.window)) {
			delete(l.hits, k)
		}
	}
}

// Peek 报告是否还有余量，不记数。
func (l *Limiter) Peek(key string, lim Limit, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.hits[key]
	if e == nil {
		return lim.N > 0
	}
	n := 0
	cut := now.Add(-lim.Window)
	for _, t := range e.hits {
		if t.After(cut) {
			n++
		}
	}
	return n < lim.N
}

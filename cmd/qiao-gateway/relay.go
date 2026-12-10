package main

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/mumusds/qiao/internal/gateway/web"
)

// 中继限速的观察（GW-02）：每 relayPoll 取一次各节点被丢弃的包数，每个节点至多每 relayLogGap 写一行日志，
// 最近 relayKeep 内受过影响的节点列在网站总览上。
const (
	relayPoll   = 10 * time.Second
	relayLogGap = time.Minute
	relayKeep   = 10 * time.Minute
)

type relayWatch struct {
	mu   sync.Mutex
	hits map[netip.Addr]*relayHit
}

type relayHit struct {
	drops   uint64    // 记住期间累计丢弃的包数
	pending uint64    // 上次写日志之后新丢弃的
	last    time.Time // 最后一次丢弃
	logged  time.Time // 最后一次写日志
}

func newRelayWatch() *relayWatch { return &relayWatch{hits: map[netip.Addr]*relayHit{}} }

func (w *relayWatch) run(ctx context.Context, drops func() map[netip.Addr]uint64, log *slog.Logger) {
	t := time.NewTicker(relayPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.add(drops(), time.Now(), log)
		}
	}
}

func (w *relayWatch) add(d map[netip.Addr]uint64, now time.Time, log *slog.Logger) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for a, n := range d {
		h := w.hits[a]
		if h == nil {
			h = &relayHit{}
			w.hits[a] = h
		}
		h.drops += n
		h.pending += n
		h.last = now
		if now.Sub(h.logged) >= relayLogGap {
			log.Warn("中继限速：丢弃超出每节点上限的中继流量", "ip", a, "packets", h.pending)
			h.logged, h.pending = now, 0
		}
	}
	for a, h := range w.hits {
		if now.Sub(h.last) > relayKeep {
			delete(w.hits, a)
		}
	}
}

// list 按地址顺序列出最近受影响的节点。
func (w *relayWatch) list() []web.RelayHit {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]web.RelayHit, 0, len(w.hits))
	for a, h := range w.hits {
		out = append(out, web.RelayHit{IP: a, Drops: h.drops, Last: h.last.Unix()})
	}
	slices.SortFunc(out, func(x, y web.RelayHit) int { return x.IP.Compare(y.IP) })
	return out
}

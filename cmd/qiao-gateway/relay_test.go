package main

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// 中继限速的观察（GW-02）：按节点累计，日志每节点每分钟至多一行，10 分钟没有新丢弃就不再列出。
func TestRelayWatch(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	w := newRelayWatch()
	a, b := netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("10.77.0.2")
	t0 := time.Unix(1_800_000_000, 0)
	w.add(map[netip.Addr]uint64{a: 5, b: 1}, t0, log)
	w.add(map[netip.Addr]uint64{a: 7}, t0.Add(10*time.Second), log)
	if n := strings.Count(buf.String(), "中继限速"); n != 2 {
		t.Errorf("一分钟内每节点一行，实际 %d 行：\n%s", n, buf.String())
	}
	w.add(map[netip.Addr]uint64{a: 1}, t0.Add(61*time.Second), log)
	if !strings.Contains(buf.String(), "ip=10.77.0.3 packets=8") {
		t.Errorf("过了一分钟应把这期间累计的 8 个写一行：\n%s", buf.String())
	}
	got := w.list()
	if len(got) != 2 || got[0].IP != b || got[1].IP != a || got[1].Drops != 13 || got[0].Drops != 1 {
		t.Fatalf("列表 %+v", got)
	}
	w.add(nil, t0.Add(11*time.Minute), log)
	if got := w.list(); len(got) != 1 || got[0].IP != a {
		t.Errorf("10 分钟没有新丢弃的节点应不再列出：%+v", got)
	}
	if strings.Contains(buf.String(), "10.77.0.2 packets=0") {
		t.Error("没有新丢弃时不写日志")
	}
}

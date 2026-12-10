package tunnel

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

// 上游 Info 级的握手、漫游、中继行不进守护进程的日志；警告及以上照常进（勘误 D1、D2）。
func TestUpstreamLoggerDropsInfo(t *testing.T) {
	var buf bytes.Buffer
	l := upstreamLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	l.Info("Handshake message received", "from", "192.0.2.20:4242")
	l.With("vpnAddrs", "10.77.0.3").Debug("Host roamed", "newAddr", "198.51.100.7:4242")
	l.WithGroup("relay").Info("handleCreateRelayRequest", "relayFrom", "10.77.0.2")
	if l.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("Info 级仍判为启用，上游会照常拼装这些记录")
	}
	if buf.Len() != 0 {
		t.Fatalf("Info 及以下的记录进了日志：%q", buf.String())
	}
	l.With("vpnAddrs", "10.77.0.3").Warn("Failed to send handshake")
	l.Error("证书不符")
	got := buf.String()
	for _, want := range []string{"Failed to send handshake", "vpnAddrs=10.77.0.3", "证书不符"} {
		if !strings.Contains(got, want) {
			t.Errorf("警告及以上应照常记下，缺少 %q：%q", want, got)
		}
	}
}

// 写进上游配置的级别与实际执行的是同一个值。
func TestUpstreamLogLevelInConfig(t *testing.T) {
	raw, err := render(renderInput{gateway: true, ca: "CA", cert: "CERT", key: "KEY", listen: netip.MustParseAddrPort("0.0.0.0:4242"), mtu: 1300})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, `"level":"`+upstreamLogLevel+`"`) {
		t.Fatalf("配置里的 logging.level 不是 %q：\n%s", upstreamLogLevel, raw)
	}
}

package nebula

import (
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"

	"github.com/mumusds/qiao/third_party/nebula/cert"
	"github.com/mumusds/qiao/third_party/nebula/config"
	"github.com/mumusds/qiao/third_party/nebula/test"
	"github.com/stretchr/testify/require"
)

// qiao：规则热重载（reloadFirewall 换上新防火墙）与数据包路径读防火墙并发。
// 读端用 inside.go 里真实的 rejectInside、rejectOutside（动作是 drop 时只读一个字段就返回）。
// f.firewall 改为原子指针之前，竞争检测必报；之后不报（patches/atomic/，ADR 0025）。
func TestQiaoFirewallReloadConcurrentRead(t *testing.T) {
	l := test.NewLoggerWithOutputAndLevel(io.Discard, slog.LevelError)
	pki := &PKI{}
	pki.cs.Store(&CertState{v2Cert: &dummyCert{version: cert.Version2, networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}}, initiatingVersion: cert.Version2})
	rules := func(port string) string {
		return "firewall:\n  outbound:\n    - port: any\n      proto: any\n      host: any\n  inbound:\n    - port: " + port + "\n      proto: tcp\n      host: any\n"
	}
	cfg := config.NewC(l)
	require.NoError(t, cfg.LoadString(rules("22")))
	fw, err := NewFirewallFromConfig(l, pki.getCertState(), cfg)
	require.NoError(t, err)
	f := &Interface{pki: pki, l: l}
	f.firewall.Store(fw)
	cfg.RegisterReloadCallback(f.reloadFirewall)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				f.rejectInside(nil, nil, 0)
				f.rejectOutside(nil, nil, nil, nil, nil, 0)
			}
		}()
	}
	for i := range 200 {
		port := "22"
		if i%2 == 0 {
			port = "80"
		}
		res := cfg.ReloadConfigString(rules(port))
		require.NoError(t, res.Err)
		require.False(t, res.Failed)
	}
	close(stop)
	wg.Wait()
	require.NotSame(t, fw, f.firewall.Load(), "规则换过之后应是新的防火墙")
}

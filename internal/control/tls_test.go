package control

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/keystore"
)

// 控制通路 TLS 只用 X25519MLKEM768（ADR 0023）：两边都显式设定；只给经典组的一方握手失败；
// GODEBUG=tlsmlkem=0 只改 Go 的默认列表，降不了本客户端与本服务。
func TestControlTLSHybridOnly(t *testing.T) {
	cert, pin, err := keystore.EnsureServerTLS(t.TempDir(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(Health{NetworkID: "n1", Time: 1})
	})
	start := func(cfg *tls.Config) *httptest.Server {
		s := httptest.NewUnstartedServer(handler)
		s.TLS = cfg
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	srv := start(ServerTLS(cert))

	// 1. 本客户端对本服务：TLS 1.3 · X25519MLKEM768。
	health := func(url string) (*Health, error) {
		c, err := NewClient(url, pin)
		if err != nil {
			t.Fatal(err)
		}
		return c.Health(context.Background())
	}
	h, err := health(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if h.NetworkID != "n1" || h.TLSVersion != tls.VersionTLS13 || h.TLSGroup != tls.X25519MLKEM768 {
		t.Fatalf("协商结果 %s · %s", tls.VersionName(h.TLSVersion), h.TLSGroup)
	}

	// 2. 只给经典组的客户端连本服务：握手失败。
	classic := func(url string) error {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, //nolint:gosec // 测试只看密钥交换
			MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}}}
		resp, err := c.Get(url)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if classic(srv.URL) == nil {
		t.Fatal("只给经典组的客户端连上了控制服务")
	}

	// 3. 本客户端连只给经典组的服务、只到 TLS 1.2 的服务：握手失败，不会退到 X25519；报成协商失败而不是网络不通（X02）。
	old := start(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	tls12 := start(&tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12})
	for name, u := range map[string]string{"只给经典组": old.URL, "只到 TLS 1.2": tls12.URL} {
		_, err := health(u)
		if !errors.Is(err, ErrNegotiate) || strings.Contains(err.Error(), "无法连接") {
			t.Fatalf("%s的服务：%v", name, err)
		}
		t.Logf("%s的服务：%v", name, err)
	}
	// 对照：端口上没有服务是网络不通，不是协商失败；钉选不符仍是 ErrPin。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "https://" + ln.Addr().String()
	ln.Close()
	if _, err := health(closed); err == nil || errors.Is(err, ErrNegotiate) {
		t.Fatalf("没有服务的端口：%v", err)
	}
	other, _, err := keystore.EnsureServerTLS(t.TempDir(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := health(start(ServerTLS(other)).URL); !errors.Is(err, ErrPin) {
		t.Fatalf("钉选不符：%v", err)
	}

	// 4. Go 默认配置的客户端（不设 CurvePreferences）默认提供混合组，能连上本服务（文档审阅第 3 节第 32 行）。
	def := func() *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}}} //nolint:gosec // 同上
	}
	resp, err := def().Get(srv.URL)
	if err != nil {
		t.Fatalf("Go 默认配置的客户端连不上只用混合组的服务：%v", err)
	}
	if resp.TLS == nil || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("Go 默认配置的客户端协商结果 %v", resp.TLS)
	}
	resp.Body.Close()

	// 5. GODEBUG=tlsmlkem=0：Go 默认配置的客户端不再提供混合组，连不上本服务；本客户端照旧协商混合组。
	t.Setenv("GODEBUG", "tlsmlkem=0")
	if resp, err := def().Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("tlsmlkem=0 的默认客户端连上了控制服务")
	}
	if h, err := health(srv.URL); err != nil || h.TLSGroup != tls.X25519MLKEM768 {
		t.Fatalf("tlsmlkem=0 时本客户端：%v，%v", err, h.TLSGroup)
	}
}

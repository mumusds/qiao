package doctor

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/keystore"
)

func TestUnenrolledDirFails(t *testing.T) {
	r := Run(context.Background(), Options{Dir: t.TempDir(), Tun: "qiao0"})
	if r.OK || len(r.Checks) != 1 || r.Checks[0].ID != "enrollment" || r.Checks[0].Status != Fail {
		t.Fatalf("%+v", r)
	}
}

func TestSkippedCheckIsNotOK(t *testing.T) {
	r := &Report{}
	r.add("a", Pass, "", "")
	r.add("b", Skip, "", "")
	if r.finish().OK {
		t.Error("有未检查的项时不应报告为正常")
	}
}

// X02：网关（或中间设备）只给经典组时，诊断是“TLS 协商失败”，不是“网络不通”，处置不叫人改用经典组。
func TestGatewayDowngradeDiagnosis(t *testing.T) {
	cert, pin, err := keystore.EnsureServerTLS(t.TempDir(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	s.StartTLS()
	defer s.Close()
	r := &Report{}
	r.checkGateway(context.Background(), s.URL, pin, "n1", 3*time.Second)
	c := r.Checks[0]
	if c.ID != "gateway" || c.Status != Fail || !strings.Contains(c.Detail, "TLS 协商失败") || !strings.Contains(c.Detail, "X25519MLKEM768") ||
		strings.Contains(c.Detail, "不可达") || !strings.Contains(c.Fix, "改写 TLS") {
		t.Fatalf("%+v", c)
	}
}

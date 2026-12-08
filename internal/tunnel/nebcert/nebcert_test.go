package nebcert

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/mumusds/qiao/third_party/nebula/cert"
)

var (
	t0  = time.Now().Add(-time.Hour).Truncate(time.Second) // 上游 AddCA 按当前时间检查根证书有效期
	net = netip.MustParsePrefix("10.77.0.0/24")
)

func testCA(t *testing.T) (cert.Certificate, SignFunc, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil }
	ca, err := NewCA("net-test-1", net, pub, t0, t0.Add(365*24*time.Hour), sign)
	if err != nil {
		t.Fatal(err)
	}
	return ca, sign, priv
}

func req(ip string) Request {
	return Request{DeviceID: "dev-a", VirtualIP: netip.MustParseAddr(ip), TunnelPublicKey: make([]byte, 32),
		NotBefore: t0, NotAfter: t0.Add(24 * time.Hour)}
}

func TestIssueConformingCert(t *testing.T) {
	ca, sign, _ := testCA(t)
	c, err := Issue(ca, sign, req("10.77.0.10"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Name() != "dev-a" || len(c.Networks()) != 1 || c.Networks()[0].String() != "10.77.0.10/24" {
		t.Errorf("证书内容不符: name=%q networks=%v", c.Name(), c.Networks())
	}
	if !c.CheckSignature(ca.PublicKey()) {
		t.Error("根证书公钥验不过签发的证书")
	}
	// 用上游的 CA 池做一次完整校验，确认上游握手会接受它。
	pool := cert.NewCAPool()
	if err := pool.AddCA(ca); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.VerifyCertificate(t0.Add(time.Hour), c); err != nil {
		t.Errorf("上游校验未通过: %v", err)
	}
	if _, err := pool.VerifyCertificate(t0.Add(25*time.Hour), c); err == nil {
		t.Error("过期证书通过了上游校验")
	}
}

func TestIssueRejections(t *testing.T) {
	ca, sign, _ := testCA(t)
	cases := map[string]func(*Request){
		"地址不在网段内":     func(r *Request) { r.VirtualIP = netip.MustParseAddr("10.78.0.10") },
		"网络号":         func(r *Request) { r.VirtualIP = netip.MustParseAddr("10.77.0.0") },
		"广播地址":        func(r *Request) { r.VirtualIP = netip.MustParseAddr("10.77.0.255") },
		"IPv6 地址":     func(r *Request) { r.VirtualIP = netip.MustParseAddr("fd00::1") },
		"空 device_id": func(r *Request) { r.DeviceID = "" },
		"公钥长度不对":      func(r *Request) { r.TunnelPublicKey = make([]byte, 31) },
		"有效期倒置":       func(r *Request) { r.NotAfter = r.NotBefore },
		"有效期超过上限":     func(r *Request) { r.NotAfter = r.NotBefore.Add(MaxDeviceCertLifetime + time.Second) },
		"超出根证书有效期": func(r *Request) {
			r.NotBefore = t0.Add(364 * 24 * time.Hour)
			r.NotAfter = t0.Add(366 * 24 * time.Hour)
		},
	}
	for name, mut := range cases {
		r := req("10.77.0.10")
		mut(&r)
		if _, err := Issue(ca, sign, r); err == nil {
			t.Errorf("%s: 未被拒绝", name)
		}
	}
}

// 即使有人绕过 Issue、直接用签发密钥签出多地址或带不安全网络的证书，Conforms 也要拒绝。
func TestConformsRejectsOutOfProfileCerts(t *testing.T) {
	ca, sign, _ := testCA(t)
	base := func() *cert.TBSCertificate {
		return &cert.TBSCertificate{Version: cert.Version2, Curve: cert.Curve_CURVE25519, Name: "dev-x",
			Networks:  []netip.Prefix{netip.MustParsePrefix("10.77.0.20/24")},
			NotBefore: t0, NotAfter: t0.Add(time.Hour), PublicKey: make([]byte, 32)}
	}
	cases := map[string]func(*cert.TBSCertificate){
		"两个地址": func(c *cert.TBSCertificate) { c.Networks = append(c.Networks, netip.MustParsePrefix("10.77.0.21/24")) },
		"不安全网络": func(c *cert.TBSCertificate) {
			c.UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix("10.77.0.128/25")}
		},
		"带分组": func(c *cert.TBSCertificate) { c.Groups = []string{"admin"} },
		"空名称": func(c *cert.TBSCertificate) { c.Name = "" },
	}
	for name, mut := range cases {
		tbs := base()
		mut(tbs)
		c, err := tbs.SignWith(ca, cert.Curve_CURVE25519, cert.SignerLambda(sign))
		if err != nil {
			t.Logf("%s: 上游签发阶段已拒绝（%v）", name, err)
			continue
		}
		if err := Conforms(c); !errors.Is(err, ErrNonConforming) {
			t.Errorf("%s: Conforms 得到 %v", name, err)
		}
	}
	if err := Conforms(ca); !errors.Is(err, ErrNonConforming) {
		t.Errorf("根证书被当作设备证书接受: %v", err)
	}
}

func TestBroadcast(t *testing.T) {
	for p, want := range map[string]string{"10.77.0.0/24": "10.77.0.255", "10.0.0.0/8": "10.255.255.255", "192.168.4.0/22": "192.168.7.255", "10.1.2.4/30": "10.1.2.7"} {
		if got := broadcast(netip.MustParsePrefix(p)); got.String() != want {
			t.Errorf("%s: %s，应为 %s", p, got, want)
		}
	}
}

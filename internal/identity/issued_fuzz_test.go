package identity

import (
	"net/netip"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
)

// issuedFixture 是一个最小的网络：信任根（三把角色密钥、隧道根证书），以及签发端给 dev-a 的绑定与证书。
type issuedFixture struct {
	trust         *core.TrustBundle
	want          DeviceKeys
	binding, cert []byte
	other         []byte // 同一网络里给 dev-b 的证书：真实签发，但不是 dev-a 的
	foreign       []byte // 另一个网络的根签给 dev-a 的证书
	now           time.Time
}

func newIssuedFixture(tb testing.TB) *issuedFixture {
	tb.Helper()
	key := func(p core.Purpose) *keystore.Key {
		k, err := keystore.Generate(p)
		if err != nil {
			tb.Fatal(err)
		}
		return k
	}
	overlay := netip.MustParsePrefix("10.77.0.0/24")
	now := time.Now().Truncate(time.Second)
	start := now.Add(-time.Hour)
	mkCA := func(issuer *keystore.Key, name string) (pem []byte, issue func(id, ip string, tunnel []byte) ([]byte, string)) {
		ca, err := nebcert.NewCA(name, overlay, issuer.Public(), start, start.Add(365*24*time.Hour), issuer.Sign)
		if err != nil {
			tb.Fatal(err)
		}
		if pem, err = ca.MarshalPEM(); err != nil {
			tb.Fatal(err)
		}
		return pem, func(id, ip string, tunnel []byte) ([]byte, string) {
			c, err := nebcert.Issue(ca, issuer.Sign, nebcert.Request{DeviceID: id, VirtualIP: netip.MustParseAddr(ip),
				TunnelPublicKey: tunnel, NotBefore: start, NotAfter: start.Add(48 * time.Hour)})
			if err != nil {
				tb.Fatal(err)
			}
			p, err := c.MarshalPEM()
			if err != nil {
				tb.Fatal(err)
			}
			fp, err := c.Fingerprint()
			if err != nil {
				tb.Fatal(err)
			}
			return p, fp
		}
	}
	issuer := key(core.PurposeIdentityIssue)
	caPEM, issue := mkCA(issuer, "net-fuzz-1")
	trust := &core.TrustBundle{NetworkID: "net-fuzz-1", Generation: 1, Overlay: overlay.String(), IssuerKey: issuer.Public(),
		PolicyKey: key(core.PurposePolicy).Public(), FreshnessKey: key(core.PurposeFreshness).Public(), CACertPEM: string(caPEM)}
	if err := trust.Validate(); err != nil {
		tb.Fatal(err)
	}
	tunnel := make([]byte, 32)
	tunnel[0] = 9
	f := &issuedFixture{trust: trust, now: now,
		want: DeviceKeys{Tunnel: tunnel, Auth: key(core.PurposeDeviceAuth).Public(), Audit: key(core.PurposeDeviceAudit).Public()}}
	var fp string
	f.cert, fp = issue("dev-a", "10.77.0.5", tunnel)
	f.other, _ = issue("dev-b", "10.77.0.6", make([]byte, 32))
	_, foreignIssue := mkCA(key(core.PurposeIdentityIssue), "net-fuzz-2")
	f.foreign, _ = foreignIssue("dev-a", "10.77.0.5", tunnel)
	b := core.DeviceBinding{NetworkID: trust.NetworkID, DeviceID: "dev-a", VirtualIP: "10.77.0.5", TunnelPublicKey: tunnel,
		AuthPublicKey: f.want.Auth, AuditPublicKey: f.want.Audit, CertFingerprint: fp, BindingVersion: 1, NameVersion: 1,
		NotBefore: start.Unix(), NotAfter: start.Add(48 * time.Hour).Unix()}
	raw, err := core.Sign(issuer, b)
	if err != nil {
		tb.Fatal(err)
	}
	f.binding = raw
	return f
}

func TestIssuedFixture(t *testing.T) {
	f := newIssuedFixture(t)
	if _, _, err := VerifyIssued(f.trust, f.binding, f.cert, f.want, f.now); err != nil {
		t.Fatalf("真实的绑定与证书没有通过：%v", err)
	}
	for what, c := range map[string][]byte{"同网络里别的设备的证书": f.other, "另一个网络的根签的证书": f.foreign} {
		if _, _, err := VerifyIssued(f.trust, f.binding, c, f.want, f.now); err == nil {
			t.Errorf("%s被接受", what)
		}
	}
}

// FuzzVerifyIssued：设备绑定与隧道证书解析（dev/08 第 1 节“模糊测试”）。任意的绑定字节与证书文本都不得
// 让校验崩溃；通过校验的只能是签发端给这台设备的那一份——绑定逐字节相同、证书指纹相同（ID-01、GW-01）。
// 证书 PEM 的排版（空白、头部）可以不同，指纹相同就是同一张证书。
func FuzzVerifyIssued(f *testing.F) {
	fx := newIssuedFixture(f)
	f.Add(fx.binding, fx.cert)
	f.Add(fx.binding, fx.other)
	f.Add(fx.binding, fx.foreign)
	f.Add(fx.binding[:len(fx.binding)-1], fx.cert)
	f.Add(fx.binding, fx.cert[:len(fx.cert)/2])
	f.Add([]byte{}, []byte{})
	f.Add(fx.binding, append([]byte("\n\n"), fx.cert...))
	var good core.DeviceBinding
	if err := core.Verify(fx.binding, fx.trust.NetworkID, fx.trust.Resolver(), &good); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, binding, cert []byte) {
		_, info, err := VerifyIssued(fx.trust, binding, cert, fx.want, fx.now)
		if err != nil {
			return
		}
		if string(binding) != string(fx.binding) {
			t.Fatalf("接受了不同于签发结果的绑定 %x", binding)
		}
		if info.Fingerprint != good.CertFingerprint || info.DeviceID != "dev-a" {
			t.Fatalf("接受了另一张证书：%+v", info)
		}
	})
}

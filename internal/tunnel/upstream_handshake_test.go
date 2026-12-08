package tunnel

// M0-A：对上游 Nebula 握手边界的预期测试。
//
// 这些测试只使用上游公开的 handshake、cert 包，不含 qiao 的业务实现。它们固定两件事：
//  1. 拒绝不受信证书的职责在调用方提供的 CertVerifier；验证失败时握手状态机不产出会话密钥。
//  2. 调用方可以在 CA 校验之外叠加设备绑定检查（指纹、虚拟地址），不需要改动握手消息或密钥派生。
//
// 需求：REUSE-01、CRY-01、CRY-02、ID-01。验收：T02、T04、X01。

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/mumusds/qiao/third_party/nebula/cert"
	ct "github.com/mumusds/qiao/third_party/nebula/cert_test"
	"github.com/mumusds/qiao/third_party/nebula/handshake"
	"github.com/mumusds/qiao/third_party/nebula/header"
	"github.com/mumusds/qiao/third_party/nebula/noiseutil"
)

type testPeer struct {
	cert cert.Certificate
	cred *handshake.Credential
}

func (p *testPeer) getCredential(v cert.Version) *handshake.Credential {
	if v != cert.Version2 {
		return nil
	}
	return p.cred
}

type testCA struct {
	cert cert.Certificate
	key  []byte
}

func newTestCA(t *testing.T, notBefore, notAfter time.Time) testCA {
	t.Helper()
	c, _, key, _ := ct.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, notBefore, notAfter, nil, nil, nil)
	return testCA{cert: c, key: key}
}

// newTestPeer 签发一张 v2 主机证书并构造握手凭据，套件为首版候选 Curve25519 + AES-256-GCM + SHA-256。
func newTestPeer(t *testing.T, ca testCA, name, network string, notBefore, notAfter time.Time) *testPeer {
	t.Helper()
	c, _, rawPriv, _ := ct.NewTestCert(
		cert.Version2, cert.Curve_CURVE25519, ca.cert, ca.key,
		name, notBefore, notAfter, []netip.Prefix{netip.MustParsePrefix(network)}, nil, nil,
	)
	priv, _, _, err := cert.UnmarshalPrivateKeyFromPEM(rawPriv)
	if err != nil {
		t.Fatalf("解析测试私钥: %v", err)
	}
	hsBytes, err := c.MarshalForHandshakes()
	if err != nil {
		t.Fatalf("编码握手证书: %v", err)
	}
	suite := noise.NewCipherSuite(noise.DH25519, noiseutil.CipherAESGCM, noise.HashSHA256)
	return &testPeer{cert: c, cred: handshake.NewCredential(c, hsBytes, priv, suite)}
}

func caVerifier(pool *cert.CAPool, now time.Time) handshake.CertVerifier {
	return func(c cert.Certificate) (*cert.CachedCertificate, error) {
		return pool.VerifyCertificate(now, c)
	}
}

var errBindingMismatch = errors.New("设备绑定不符")

// bindingVerifier 在 CA 校验通过后，再要求证书指纹与虚拟地址等于预期的设备绑定。
// 它示意 qiao 将在 CertVerifier 这一层叠加 DeviceBinding 检查（ID-01、CRY-02）。
func bindingVerifier(pool *cert.CAPool, now time.Time, wantFingerprint string, wantAddr netip.Addr) handshake.CertVerifier {
	return func(c cert.Certificate) (*cert.CachedCertificate, error) {
		verified, err := pool.VerifyCertificate(now, c)
		if err != nil {
			return nil, err
		}
		if verified.Fingerprint != wantFingerprint {
			return nil, errBindingMismatch
		}
		nets := c.Networks()
		if len(nets) != 1 || nets[0].Addr() != wantAddr {
			return nil, errBindingMismatch
		}
		return verified, nil
	}
}

func newMachine(t *testing.T, p *testPeer, v handshake.CertVerifier, initiator bool, index uint32) *handshake.Machine {
	t.Helper()
	m, err := handshake.NewMachine(
		cert.Version2, p.getCredential, v,
		func() (uint32, error) { return index, nil },
		initiator, header.HandshakeIXPSK0,
	)
	if err != nil {
		t.Fatalf("创建握手状态机: %v", err)
	}
	return m
}

func fingerprint(t *testing.T, c cert.Certificate) string {
	t.Helper()
	fp, err := c.Fingerprint()
	if err != nil {
		t.Fatalf("计算指纹: %v", err)
	}
	return fp
}

type fixture struct {
	now      time.Time
	trusted  testCA
	pool     *cert.CAPool
	a, b     *testPeer
	before   time.Time
	after    time.Time
	otherCA  testCA
	otherBox *cert.CAPool
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	now := time.Now()
	before, after := now.Add(-time.Hour), now.Add(time.Hour)
	trusted := newTestCA(t, before, after)
	other := newTestCA(t, before, after)
	pool := cert.NewCAPool()
	if err := pool.AddCA(trusted.cert); err != nil {
		t.Fatalf("加入受信 CA: %v", err)
	}
	otherPool := cert.NewCAPool()
	if err := otherPool.AddCA(other.cert); err != nil {
		t.Fatalf("加入另一 CA: %v", err)
	}
	return fixture{
		now: now, trusted: trusted, pool: pool, before: before, after: after,
		a:       newTestPeer(t, trusted, "a", "10.77.0.10/24", before, after),
		b:       newTestPeer(t, trusted, "b", "10.77.0.20/24", before, after),
		otherCA: other, otherBox: otherPool,
	}
}

// 对照：双方证书受信时握手完成，两端各得到一对方向独立的会话密钥，并拿到对方已验证的证书。
func TestUpstreamHandshake_TrustedPeersComplete(t *testing.T) {
	f := newFixture(t)
	v := caVerifier(f.pool, f.now)
	a, b := newMachine(t, f.a, v, true, 1001), newMachine(t, f.b, v, false, 2002)

	msg1, err := a.Initiate(nil)
	if err != nil {
		t.Fatalf("A 发起: %v", err)
	}
	msg2, bRes, err := b.ProcessPacket(nil, msg1)
	if err != nil || bRes == nil || len(msg2) == 0 {
		t.Fatalf("B 处理首包: res=%v err=%v", bRes, err)
	}
	_, aRes, err := a.ProcessPacket(nil, msg2)
	if err != nil || aRes == nil {
		t.Fatalf("A 处理应答: res=%v err=%v", aRes, err)
	}

	for name, r := range map[string]*handshake.Result{"A": aRes, "B": bRes} {
		if r.EKey == nil || r.DKey == nil {
			t.Errorf("%s 缺少会话密钥", name)
		}
	}
	if got, want := bRes.RemoteCert.Fingerprint, fingerprint(t, f.a.cert); got != want {
		t.Errorf("B 看到的对端指纹 = %s，应为 A 的 %s", got, want)
	}
	if got, want := aRes.RemoteCert.Fingerprint, fingerprint(t, f.b.cert); got != want {
		t.Errorf("A 看到的对端指纹 = %s，应为 B 的 %s", got, want)
	}
	if aRes.RemoteIndex != 2002 || bRes.RemoteIndex != 1001 {
		t.Errorf("会话索引交接有误: A.remote=%d B.remote=%d", aRes.RemoteIndex, bRes.RemoteIndex)
	}
}

// B 端拒绝错误身份。每个子用例里 B 都不得产出 Result（即没有会话密钥），也不得产出应答包，
// 且状态机进入不可恢复状态。
func TestUpstreamHandshake_ResponderRejectsWrongIdentity(t *testing.T) {
	f := newFixture(t)
	aFingerprint := fingerprint(t, f.a.cert)
	aAddr := netip.MustParseAddr("10.77.0.10")

	cases := []struct {
		name      string
		initiator func(t *testing.T) *testPeer
		verifier  handshake.CertVerifier
		wantErr   error
	}{
		{
			name: "证书由不受信的签发者签发",
			initiator: func(t *testing.T) *testPeer {
				return newTestPeer(t, f.otherCA, "a", "10.77.0.10/24", f.before, f.after)
			},
			verifier: caVerifier(f.pool, f.now),
			wantErr:  cert.ErrCaNotFound,
		},
		{
			name: "证书已过期",
			initiator: func(t *testing.T) *testPeer {
				return newTestPeer(t, f.trusted, "a", "10.77.0.10/24", f.before, f.now.Add(-time.Minute))
			},
			verifier: caVerifier(f.pool, f.now),
			wantErr:  cert.ErrExpired,
		},
		{
			name: "同名新设备：受信签发但指纹不是已登记的 A",
			initiator: func(t *testing.T) *testPeer {
				return newTestPeer(t, f.trusted, "a", "10.77.0.10/24", f.before, f.after)
			},
			verifier: bindingVerifier(f.pool, f.now, aFingerprint, aAddr),
			wantErr:  errBindingMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newMachine(t, tc.initiator(t), caVerifier(f.pool, f.now), true, 1001)
			b := newMachine(t, f.b, tc.verifier, false, 2002)

			msg1, err := a.Initiate(nil)
			if err != nil {
				t.Fatalf("A 发起: %v", err)
			}
			resp, res, err := b.ProcessPacket(nil, msg1)
			if err == nil {
				t.Fatal("B 接受了错误身份")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("拒绝原因 = %v，应包含 %v", err, tc.wantErr)
			}
			if res != nil {
				t.Error("B 在验证失败后仍产出了握手结果（会话密钥）")
			}
			if resp != nil {
				t.Error("B 在验证失败后仍产出了应答包")
			}
			if !b.Failed() {
				t.Error("B 的状态机应进入不可恢复状态")
			}
		})
	}
}

// 设备绑定检查对已登记的 A 放行：说明叠加检查不影响合规设备（T04 的“合规设备不受影响”）。
func TestUpstreamHandshake_BindingVerifierAcceptsRegisteredDevice(t *testing.T) {
	f := newFixture(t)
	v := bindingVerifier(f.pool, f.now, fingerprint(t, f.a.cert), netip.MustParseAddr("10.77.0.10"))
	a, b := newMachine(t, f.a, caVerifier(f.pool, f.now), true, 1001), newMachine(t, f.b, v, false, 2002)

	msg1, err := a.Initiate(nil)
	if err != nil {
		t.Fatalf("A 发起: %v", err)
	}
	if _, res, err := b.ProcessPacket(nil, msg1); err != nil || res == nil {
		t.Fatalf("B 应接受已登记的 A: res=%v err=%v", res, err)
	}
}

// 发起方同样拒绝：B 的证书不受信时，A 不产出会话密钥。握手是双向认证。
func TestUpstreamHandshake_InitiatorRejectsUntrustedResponder(t *testing.T) {
	f := newFixture(t)
	rogueB := newTestPeer(t, f.otherCA, "b", "10.77.0.20/24", f.before, f.after)
	a := newMachine(t, f.a, caVerifier(f.pool, f.now), true, 1001)
	// 冒充的 B 自己信任任何人，以便它能回出应答包。
	b := newMachine(t, rogueB, func(c cert.Certificate) (*cert.CachedCertificate, error) {
		return f.pool.VerifyCertificate(f.now, c)
	}, false, 2002)

	msg1, err := a.Initiate(nil)
	if err != nil {
		t.Fatalf("A 发起: %v", err)
	}
	msg2, _, err := b.ProcessPacket(nil, msg1)
	if err != nil {
		t.Fatalf("冒充的 B 处理首包: %v", err)
	}
	_, res, err := a.ProcessPacket(nil, msg2)
	if err == nil || res != nil {
		t.Fatalf("A 接受了不受信的应答方: res=%v err=%v", res, err)
	}
	if !errors.Is(err, cert.ErrCaNotFound) {
		t.Errorf("拒绝原因 = %v，应包含 %v", err, cert.ErrCaNotFound)
	}
	if !a.Failed() {
		t.Error("A 的状态机应进入不可恢复状态")
	}
}

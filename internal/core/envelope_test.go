package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	cose "github.com/veraison/go-cose"
)

type testSigner struct {
	purpose Purpose
	priv    ed25519.PrivateKey
}

func newTestSigner(t testing.TB, p Purpose) *testSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testSigner{purpose: p, priv: priv}
}

func (s *testSigner) pub() ed25519.PublicKey        { return s.priv.Public().(ed25519.PublicKey) }
func (s *testSigner) KeyID() []byte                 { return KeyID(s.purpose, s.pub()) }
func (s *testSigner) Purpose() Purpose              { return s.purpose }
func (s *testSigner) Sign(m []byte) ([]byte, error) { return ed25519.Sign(s.priv, m), nil }

func resolver(signers ...*testSigner) KeyResolver {
	return func(id []byte) (TrustedKey, bool) {
		for _, s := range signers {
			if bytes.Equal(id, s.KeyID()) {
				return TrustedKey{Public: s.pub(), Purpose: s.purpose}, true
			}
		}
		return TrustedKey{}, false
	}
}

const testNet = "net-test-1"

func sampleBinding() DeviceBinding {
	return DeviceBinding{
		NetworkID: testNet, DeviceID: "dev-a", VirtualIP: "10.77.0.10",
		TunnelPublicKey: bytes.Repeat([]byte{1}, 32), AuthPublicKey: bytes.Repeat([]byte{2}, 32),
		AuditPublicKey: bytes.Repeat([]byte{3}, 32), CertFingerprint: "ab12",
		BindingVersion: 1, NameVersion: 1, NotBefore: 1000, NotAfter: 2000,
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	issuer := newTestSigner(t, PurposeIdentityIssue)
	in := sampleBinding()
	raw, err := Sign(issuer, in)
	if err != nil {
		t.Fatal(err)
	}
	var out DeviceBinding
	if err := Verify(raw, testNet, resolver(issuer), &out); err != nil {
		t.Fatalf("验证失败: %v", err)
	}
	if out.DeviceID != in.DeviceID || out.VirtualIP != in.VirtualIP || !bytes.Equal(out.AuthPublicKey, in.AuthPublicKey) {
		t.Errorf("往返后内容不一致: %+v", out)
	}
	// 同一内容两次签名的字节必须相同：编码确定，Ed25519 确定。
	raw2, _ := Sign(issuer, in)
	if !bytes.Equal(raw, raw2) {
		t.Error("同一对象两次编码结果不同，编码不是确定的")
	}
}

// 用途隔离：策略密钥、状态密钥、设备密钥都不能签出被接受的设备绑定（ID-02、T02）。
func TestVerifyRejectsWrongPurposeKey(t *testing.T) {
	issuer := newTestSigner(t, PurposeIdentityIssue)
	for _, p := range []Purpose{PurposePolicy, PurposeFreshness, PurposeDeviceAuth, PurposeDeviceAudit, PurposeRelease} {
		other := newTestSigner(t, p)
		if _, err := Sign(other, sampleBinding()); !errors.Is(err, ErrSignerNotAllowed) {
			t.Errorf("%s 密钥签设备绑定: Sign 应拒绝，得到 %v", p, err)
		}
		// 绕过 Sign 的检查，直接伪造一个用该密钥签的对象。
		forged := forge(t, other, MsgDeviceBinding, sampleBinding())
		var out DeviceBinding
		if err := Verify(forged, testNet, resolver(issuer, other), &out); !errors.Is(err, ErrWrongPurpose) {
			t.Errorf("%s 密钥伪造的设备绑定: 应因用途不符被拒，得到 %v", p, err)
		}
	}
}

// 同一把公钥被登记为两种用途时，密钥 ID 不同，不能互相冒用。
func TestKeyIDBindsPurpose(t *testing.T) {
	s := newTestSigner(t, PurposePolicy)
	if bytes.Equal(KeyID(PurposePolicy, s.pub()), KeyID(PurposeIdentityIssue, s.pub())) {
		t.Fatal("不同用途得到了相同的密钥 ID")
	}
	forged := forge(t, s, MsgDeviceBinding, sampleBinding())
	// 解析器把这把公钥错误地当作签发密钥返回，但对象头部的 ID 是按 policy 用途算的。
	bad := func(id []byte) (TrustedKey, bool) {
		return TrustedKey{Public: s.pub(), Purpose: PurposeIdentityIssue}, true
	}
	var out DeviceBinding
	if err := Verify(forged, testNet, bad, &out); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("应因密钥 ID 与用途不符被拒，得到 %v", err)
	}
}

func forge(t testing.TB, s *testSigner, mt MsgType, p any) []byte {
	t.Helper()
	payload, _ := encMode.Marshal(p)
	protected, _ := encMode.Marshal(protectedHeader{Alg: coseAlgEdDSA, ContentType: contentType(mt), KeyID: s.KeyID()})
	tbs, _ := sigStructure(protected, payload)
	raw, err := encMode.Marshal(cbor.Tag{Number: coseSign1Tag, Content: sign1{
		Protected: protected, Unprotected: map[int]cbor.RawMessage{}, Payload: payload, Signature: ed25519.Sign(s.priv, tbs),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyRejections(t *testing.T) {
	issuer := newTestSigner(t, PurposeIdentityIssue)
	policy := newTestSigner(t, PurposePolicy)
	keys := resolver(issuer, policy)
	good, _ := Sign(issuer, sampleBinding())

	t.Run("未知密钥", func(t *testing.T) {
		stranger := newTestSigner(t, PurposeIdentityIssue)
		raw, _ := Sign(stranger, sampleBinding())
		var out DeviceBinding
		if err := Verify(raw, testNet, keys, &out); !errors.Is(err, ErrUnknownKey) {
			t.Errorf("得到 %v", err)
		}
	})
	t.Run("错误网络", func(t *testing.T) {
		var out DeviceBinding
		if err := Verify(good, "other-net", keys, &out); !errors.Is(err, ErrWrongNetwork) {
			t.Errorf("得到 %v", err)
		}
	})
	t.Run("消息类型不符：把策略快照当设备绑定提交", func(t *testing.T) {
		raw, _ := Sign(policy, PolicySnapshot{StateHeader: StateHeader{NetworkID: testNet, Version: 1}})
		var out DeviceBinding
		if err := Verify(raw, testNet, keys, &out); !errors.Is(err, ErrWrongMsgType) {
			t.Errorf("得到 %v", err)
		}
	})
	t.Run("任意一位被篡改", func(t *testing.T) {
		for i := range good {
			bad := bytes.Clone(good)
			bad[i] ^= 0x01
			var out DeviceBinding
			if err := Verify(bad, testNet, keys, &out); err == nil {
				t.Fatalf("第 %d 字节翻转后仍被接受", i)
			}
		}
	})
	t.Run("超过大小上限", func(t *testing.T) {
		var out DeviceBinding
		if err := Verify(make([]byte, MaxObjectSize+1), testNet, keys, &out); !errors.Is(err, ErrTooLarge) {
			t.Errorf("得到 %v", err)
		}
	})
	t.Run("尾部多余数据", func(t *testing.T) {
		var out DeviceBinding
		if err := Verify(append(bytes.Clone(good), 0x00), testNet, keys, &out); err == nil {
			t.Error("带尾部数据的对象被接受")
		}
	})
	t.Run("带未受保护头部字段", func(t *testing.T) {
		payload, _ := encMode.Marshal(sampleBinding())
		protected, _ := encMode.Marshal(protectedHeader{Alg: coseAlgEdDSA, ContentType: contentType(MsgDeviceBinding), KeyID: issuer.KeyID()})
		tbs, _ := sigStructure(protected, payload)
		raw, _ := encMode.Marshal(cbor.Tag{Number: coseSign1Tag, Content: sign1{
			Protected: protected, Unprotected: map[int]cbor.RawMessage{1: {0x27}}, Payload: payload, Signature: ed25519.Sign(issuer.priv, tbs),
		}})
		var out DeviceBinding
		if err := Verify(raw, testNet, keys, &out); !errors.Is(err, ErrMalformed) {
			t.Errorf("得到 %v", err)
		}
	})
	t.Run("算法不是 EdDSA", func(t *testing.T) {
		raw := signRaw(t, issuer, protectedHeader{Alg: -7, ContentType: contentType(MsgDeviceBinding), KeyID: issuer.KeyID()}, mustEnc(t, sampleBinding()))
		var out DeviceBinding
		if err := Verify(raw, testNet, keys, &out); !errors.Is(err, ErrUnsupportedAlg) {
			t.Errorf("得到 %v", err)
		}
	})
	t.Run("载荷含未知字段（签名有效）", func(t *testing.T) {
		m := map[int]any{1: testNet, 2: "dev-a", 3: "10.77.0.10", 99: "extra"}
		raw := signRaw(t, issuer, protectedHeader{Alg: coseAlgEdDSA, ContentType: contentType(MsgDeviceBinding), KeyID: issuer.KeyID()}, mustEnc(t, m))
		var out DeviceBinding
		if err := Verify(raw, testNet, keys, &out); !errors.Is(err, ErrMalformed) {
			t.Errorf("得到 %v", err)
		}
	})
	t.Run("载荷含重复键（签名有效）", func(t *testing.T) {
		// 手工构造 map(2){1:"net-test-1", 1:"net-test-1"}
		dup := append([]byte{0xa2, 0x01}, mustEnc(t, testNet)...)
		dup = append(dup, 0x01)
		dup = append(dup, mustEnc(t, testNet)...)
		raw := signRaw(t, issuer, protectedHeader{Alg: coseAlgEdDSA, ContentType: contentType(MsgDeviceBinding), KeyID: issuer.KeyID()}, dup)
		var out DeviceBinding
		if err := Verify(raw, testNet, keys, &out); !errors.Is(err, ErrMalformed) {
			t.Errorf("得到 %v", err)
		}
	})
	t.Run("载荷不是规范编码（签名有效）", func(t *testing.T) {
		canon := mustEnc(t, sampleBinding())
		// 把首个键 1 从单字节 0x01 改写为等价但非最短的 0x18 0x01。
		if canon[1] != 0x01 {
			t.Fatalf("样本首键不是 1: %x", canon[:2])
		}
		nonCanon := append([]byte{canon[0], 0x18, 0x01}, canon[2:]...)
		raw := signRaw(t, issuer, protectedHeader{Alg: coseAlgEdDSA, ContentType: contentType(MsgDeviceBinding), KeyID: issuer.KeyID()}, nonCanon)
		var out DeviceBinding
		if err := Verify(raw, testNet, keys, &out); !errors.Is(err, ErrNotCanonical) {
			t.Errorf("得到 %v", err)
		}
	})
}

func mustEnc(t testing.TB, v any) []byte {
	t.Helper()
	b, err := encMode.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func signRaw(t testing.TB, s *testSigner, hdr protectedHeader, payload []byte) []byte {
	t.Helper()
	protected := mustEnc(t, hdr)
	tbs, _ := sigStructure(protected, payload)
	return mustEnc(t, cbor.Tag{Number: coseSign1Tag, Content: sign1{
		Protected: protected, Unprotected: map[int]cbor.RawMessage{}, Payload: payload, Signature: ed25519.Sign(s.priv, tbs),
	}})
}

// 跨实现互操作：本实现签出的对象能被 veraison/go-cose 验证，反之亦然。
// go-cose 只在测试中使用，用来确认我们对 RFC 9052 Sig_structure 的实现没有偏差。
func TestInteropWithGoCose(t *testing.T) {
	issuer := newTestSigner(t, PurposeIdentityIssue)
	raw, err := Sign(issuer, sampleBinding())
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := cose.NewVerifier(cose.AlgorithmEdDSA, issuer.pub())
	if err != nil {
		t.Fatal(err)
	}
	var msg cose.Sign1Message
	if err := msg.UnmarshalCBOR(raw); err != nil {
		t.Fatalf("go-cose 解析我们的对象: %v", err)
	}
	if err := msg.Verify(nil, verifier); err != nil {
		t.Fatalf("go-cose 验证我们的签名: %v", err)
	}

	// 反向：go-cose 签，我们验。
	signer, err := cose.NewSigner(cose.AlgorithmEdDSA, issuer.priv)
	if err != nil {
		t.Fatal(err)
	}
	m2 := cose.NewSign1Message()
	m2.Payload = mustEnc(t, sampleBinding())
	m2.Headers.Protected[cose.HeaderLabelAlgorithm] = cose.AlgorithmEdDSA
	m2.Headers.Protected[cose.HeaderLabelContentType] = contentType(MsgDeviceBinding)
	m2.Headers.Protected[cose.HeaderLabelKeyID] = issuer.KeyID()
	if err := m2.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatal(err)
	}
	raw2, err := m2.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	var out DeviceBinding
	if err := Verify(raw2, testNet, resolver(issuer), &out); err != nil {
		t.Fatalf("我们验证 go-cose 的签名: %v", err)
	}
	if !bytes.Equal(raw, raw2) {
		t.Errorf("两个实现对同一对象的编码不同:\n ours   %x\n gocose %x", raw, raw2)
	}
}

// 模糊测试：任意输入都不得导致崩溃；除原样本外不得被接受。
func FuzzVerify(f *testing.F) {
	issuer := newTestSigner(f, PurposeIdentityIssue)
	good, _ := Sign(issuer, sampleBinding())
	f.Add(good)
	f.Add([]byte{0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40})
	f.Add([]byte{})
	keys := resolver(issuer)
	f.Fuzz(func(t *testing.T, data []byte) {
		var out DeviceBinding
		if err := Verify(data, testNet, keys, &out); err == nil && !bytes.Equal(data, good) {
			t.Fatalf("接受了不同于原样本的输入: %x", data)
		}
	})
}

func TestVerifyEnrollment(t *testing.T) {
	dev := newTestSigner(t, PurposeDeviceAuth)
	req := EnrollmentRequest{NetworkID: testNet, Challenge: []byte("c-123"), RequestedName: "开发笔记本",
		TunnelPublicKey: bytes.Repeat([]byte{1}, 32), AuthPublicKey: dev.pub(), AuditPublicKey: bytes.Repeat([]byte{3}, 32), CreatedAt: 1000}
	raw, err := Sign(dev, req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyEnrollment(raw, testNet)
	if err != nil || got.RequestedName != req.RequestedName {
		t.Fatalf("得到 %+v, %v", got, err)
	}
	// 申请里写的是别人的授权公钥：签名者并不持有它，必须拒绝。
	other := newTestSigner(t, PurposeDeviceAuth)
	stolen := req
	stolen.AuthPublicKey = other.pub()
	raw2, _ := Sign(dev, stolen)
	if _, err := VerifyEnrollment(raw2, testNet); err == nil {
		t.Error("声称他人公钥的申请被接受")
	}
	// 用审计用途的密钥签申请：密钥 ID 按用途计算，对不上。
	audit := &testSigner{purpose: PurposeDeviceAudit, priv: dev.priv}
	if _, err := VerifyEnrollment(forge(t, audit, MsgEnrollmentRequest, req), testNet); err == nil {
		t.Error("审计用途密钥签的申请被接受")
	}
	if _, err := VerifyEnrollment(raw, "other-net"); !errors.Is(err, ErrWrongNetwork) {
		t.Errorf("错网络: %v", err)
	}
}

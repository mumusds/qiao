package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// 签名对象封装：确定性 CBOR（RFC 8949 §4.2.1）+ COSE_Sign1（RFC 9052 §4.2），算法固定为 EdDSA/Ed25519。
//
// 验证顺序固定为（POL-03、POL-07）：限大小 → 严格解码外层 → 核对算法与消息类型 →
// 按密钥 ID 取本地受信公钥并核对用途 → 验签 → 严格解码载荷并核对规范编码 → 核对网络。
// 版本、时限、重放等语义检查由调用方在 Verify 成功之后进行。

// MaxObjectSize 是单个签名对象的大小上限。超过即拒绝，不做任何解析。
const MaxObjectSize = 64 << 10

const (
	coseSign1Tag   = 18
	coseAlgEdDSA   = -8
	hdrAlg         = 1
	hdrContentType = 3
	hdrKeyID       = 4
)

var (
	ErrTooLarge         = errors.New("签名对象超过大小上限")
	ErrMalformed        = errors.New("签名对象格式不合法")
	ErrNotCanonical     = errors.New("签名对象不是规范编码")
	ErrUnsupportedAlg   = errors.New("不受支持的签名算法")
	ErrUnknownMsgType   = errors.New("未登记的消息类型")
	ErrWrongMsgType     = errors.New("消息类型与预期不符")
	ErrUnknownKey       = errors.New("签名密钥不在本地受信集合中")
	ErrWrongPurpose     = errors.New("签名密钥的用途与消息类型不符")
	ErrBadSignature     = errors.New("签名无效")
	ErrWrongNetwork     = errors.New("对象不属于本网络")
	ErrPayloadMsgType   = errors.New("载荷类型与消息类型不符")
	ErrSignerNotAllowed = errors.New("此密钥不允许签署该消息类型")
)

// Payload 是可被签名的对象。
type Payload interface {
	MsgType() MsgType
	Network() string
}

// Signer 代表一把限定用途的签名私钥。私钥本身不离开实现方（KEY-01）。
type Signer interface {
	KeyID() []byte
	Purpose() Purpose
	Sign(message []byte) ([]byte, error)
}

// TrustedKey 是本地受信的一把验签公钥及其用途。
type TrustedKey struct {
	Public  ed25519.PublicKey
	Purpose Purpose
}

// KeyResolver 按密钥 ID 返回本地受信的公钥。它只能来自本地已验证的配置或绑定，绝不能来自对象自身。
type KeyResolver func(keyID []byte) (TrustedKey, bool)

// KeyID 由用途和公钥共同导出，因此同一公钥登记为不同用途会得到不同的 ID。
func KeyID(purpose Purpose, pub ed25519.PublicKey) []byte {
	h := sha256.New()
	h.Write([]byte("qiao-key-id-v1\x00"))
	h.Write([]byte(purpose))
	h.Write([]byte{0})
	h.Write(pub)
	return h.Sum(nil)
}

type protectedHeader struct {
	Alg         int    `cbor:"1,keyasint"`
	ContentType string `cbor:"3,keyasint"`
	KeyID       []byte `cbor:"4,keyasint"`
}

type sign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected map[int]cbor.RawMessage
	Payload     []byte
	Signature   []byte
}

var (
	encMode cbor.EncMode
	decMode cbor.DecMode
)

func init() {
	var err error
	if encMode, err = cbor.CoreDetEncOptions().EncMode(); err != nil {
		panic(err)
	}
	decMode, err = cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxNestedLevels:   16,
		MaxArrayElements:  4096,
		MaxMapPairs:       4096,
	}.DecMode()
	if err != nil {
		panic(err)
	}
}

func sigStructure(protected, payload []byte) ([]byte, error) {
	return encMode.Marshal([]any{"Signature1", protected, []byte{}, payload})
}

// Sign 把 p 编码为规范 CBOR 并用 s 签成 COSE_Sign1。s 的用途必须与 p 的消息类型匹配。
func Sign(s Signer, p Payload) ([]byte, error) {
	want, err := PurposeOf(p.MsgType())
	if err != nil {
		return nil, err
	}
	if s.Purpose() != want {
		return nil, fmt.Errorf("%w: 密钥用途 %q，消息 %q 需要 %q", ErrSignerNotAllowed, s.Purpose(), p.MsgType(), want)
	}
	payload, err := encMode.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("编码载荷: %w", err)
	}
	protected, err := encMode.Marshal(protectedHeader{Alg: coseAlgEdDSA, ContentType: contentType(p.MsgType()), KeyID: s.KeyID()})
	if err != nil {
		return nil, fmt.Errorf("编码头部: %w", err)
	}
	tbs, err := sigStructure(protected, payload)
	if err != nil {
		return nil, err
	}
	sig, err := s.Sign(tbs)
	if err != nil {
		return nil, fmt.Errorf("签名: %w", err)
	}
	raw, err := encMode.Marshal(cbor.Tag{Number: coseSign1Tag, Content: sign1{
		Protected: protected, Unprotected: map[int]cbor.RawMessage{}, Payload: payload, Signature: sig,
	}})
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxObjectSize {
		return nil, ErrTooLarge
	}
	return raw, nil
}

// Verify 验证 raw 是一个由本地受信且用途相符的密钥签署的、类型为 out.MsgType() 的对象，
// 并且属于 network。成功时 out 被填充；失败时 out 的内容不可使用。
func Verify(raw []byte, network string, keys KeyResolver, out Payload) error {
	want := out.MsgType()
	wantPurpose, err := PurposeOf(want)
	if err != nil {
		return err
	}
	if len(raw) > MaxObjectSize {
		return ErrTooLarge
	}

	var tag cbor.RawTag
	if err := decMode.Unmarshal(raw, &tag); err != nil || tag.Number != coseSign1Tag {
		return fmt.Errorf("%w: 不是 COSE_Sign1", ErrMalformed)
	}
	var env sign1
	if err := decMode.Unmarshal(tag.Content, &env); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if len(env.Unprotected) != 0 {
		return fmt.Errorf("%w: 不接受未受保护的头部字段", ErrMalformed)
	}

	var hdr protectedHeader
	if err := decMode.Unmarshal(env.Protected, &hdr); err != nil {
		return fmt.Errorf("%w: 头部: %v", ErrMalformed, err)
	}
	if hdr.Alg != coseAlgEdDSA {
		return ErrUnsupportedAlg
	}
	if hdr.ContentType != contentType(want) {
		return fmt.Errorf("%w: 收到 %q，预期 %q", ErrWrongMsgType, hdr.ContentType, want)
	}
	if canon, err := encMode.Marshal(hdr); err != nil || !bytes.Equal(canon, env.Protected) {
		return fmt.Errorf("%w: 头部", ErrNotCanonical)
	}

	key, ok := keys(hdr.KeyID)
	if !ok {
		return ErrUnknownKey
	}
	if key.Purpose != wantPurpose {
		return fmt.Errorf("%w: 密钥用途 %q，消息 %q 需要 %q", ErrWrongPurpose, key.Purpose, want, wantPurpose)
	}
	if len(key.Public) != ed25519.PublicKeySize || !bytes.Equal(KeyID(key.Purpose, key.Public), hdr.KeyID) {
		return ErrUnknownKey
	}

	tbs, err := sigStructure(env.Protected, env.Payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key.Public, tbs, env.Signature) {
		return ErrBadSignature
	}

	// 以下才开始解析载荷语义。
	if err := decMode.Unmarshal(env.Payload, out); err != nil {
		return fmt.Errorf("%w: 载荷: %v", ErrMalformed, err)
	}
	if canon, err := encMode.Marshal(out); err != nil || !bytes.Equal(canon, env.Payload) {
		return fmt.Errorf("%w: 载荷", ErrNotCanonical)
	}
	if out.MsgType() != want {
		return ErrPayloadMsgType
	}
	if out.Network() != network {
		return fmt.Errorf("%w: 对象属于 %q", ErrWrongNetwork, out.Network())
	}
	return nil
}

// Digest 返回签名对象原始字节的 SHA-256，用于状态证明绑定内容（POL-07）。
func Digest(raw []byte) [32]byte { return sha256.Sum256(raw) }

// contentType 把消息类型写成 RFC 9052 要求的媒体类型形式（type/subtype），
// 例如 application/qiao.policy-snapshot.v1+cbor。验证时整串精确比较。
func contentType(t MsgType) string { return "application/" + string(t) + "+cbor" }

// VerifyEnrollment 验证入网申请是由申请中所列授权公钥对应的私钥签署的（持有证明）。
//
// 这是唯一一处“信任对象自带公钥”的验证，它只说明申请者持有该私钥、三把公钥属于同一次申请，
// 不说明申请者有权入网；是否批准由签发方另行决定（ID-01）。
func VerifyEnrollment(raw []byte, network string) (*EnrollmentRequest, error) {
	if len(raw) > MaxObjectSize {
		return nil, ErrTooLarge
	}
	// 第一遍：只为取出自称的公钥，结果不外传。
	var tag cbor.RawTag
	if err := decMode.Unmarshal(raw, &tag); err != nil || tag.Number != coseSign1Tag {
		return nil, fmt.Errorf("%w: 不是 COSE_Sign1", ErrMalformed)
	}
	var env sign1
	if err := decMode.Unmarshal(tag.Content, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	var claimed EnrollmentRequest
	if err := decMode.Unmarshal(env.Payload, &claimed); err != nil {
		return nil, fmt.Errorf("%w: 载荷: %v", ErrMalformed, err)
	}
	if len(claimed.AuthPublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: 授权公钥长度", ErrMalformed)
	}
	self := TrustedKey{Public: ed25519.PublicKey(claimed.AuthPublicKey), Purpose: PurposeDeviceAuth}
	id := KeyID(self.Purpose, self.Public)
	// 第二遍：完整验证，只认这一把密钥。
	var out EnrollmentRequest
	err := Verify(raw, network, func(k []byte) (TrustedKey, bool) {
		return self, bytes.Equal(k, id)
	}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

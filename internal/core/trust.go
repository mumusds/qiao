package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// TrustBundle 是一个网络的信任根：三把角色公钥、隧道根证书、网段。它只含公开信息。
//
// 它本身不带签名——它就是验证其他一切签名的起点，所以必须经独立途径送达：
// 新设备不能从网关拿到它就直接相信（规格 3.1、T01、发布阻断项“网关能单独引入受信设备”）。
// 安装时把 Fingerprint() 与可信管理端显示的值人工核对。
type TrustBundle struct {
	NetworkID    string `json:"network_id"`
	Generation   uint64 `json:"generation"`
	Overlay      string `json:"overlay"`
	IssuerKey    []byte `json:"issuer_key"`    // identity-issue，同时是隧道根证书的密钥
	PolicyKey    []byte `json:"policy_key"`    // policy
	FreshnessKey []byte `json:"freshness_key"` // freshness
	CACertPEM    string `json:"ca_cert_pem"`
}

var ErrBadTrust = errors.New("core: 信任根文件不合规")

// Validate 检查字段完整，且三把角色公钥互不相同（ID-02、POL-05：角色不合并）。
func (t *TrustBundle) Validate() error {
	if t.NetworkID == "" || t.Generation == 0 || t.CACertPEM == "" {
		return fmt.Errorf("%w: 缺少字段", ErrBadTrust)
	}
	p, err := netip.ParsePrefix(t.Overlay)
	if err != nil || !p.Addr().Is4() || p != p.Masked() {
		return fmt.Errorf("%w: 网段 %q", ErrBadTrust, t.Overlay)
	}
	keys := [][]byte{t.IssuerKey, t.PolicyKey, t.FreshnessKey}
	for i, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: 公钥长度", ErrBadTrust)
		}
		for _, o := range keys[:i] {
			if bytes.Equal(k, o) {
				return fmt.Errorf("%w: 两种角色使用了同一把密钥", ErrBadTrust)
			}
		}
	}
	return nil
}

// Prefix 返回组网网段。须先通过 Validate。
func (t *TrustBundle) Prefix() netip.Prefix { return netip.MustParsePrefix(t.Overlay) }

// Resolver 返回只认这三把密钥、且各认各的用途的解析器。
func (t *TrustBundle) Resolver() KeyResolver {
	table := []TrustedKey{
		{Public: t.IssuerKey, Purpose: PurposeIdentityIssue},
		{Public: t.PolicyKey, Purpose: PurposePolicy},
		{Public: t.FreshnessKey, Purpose: PurposeFreshness},
	}
	return func(id []byte) (TrustedKey, bool) {
		for _, k := range table {
			if bytes.Equal(id, KeyID(k.Purpose, k.Public)) {
				return k, true
			}
		}
		return TrustedKey{}, false
	}
}

// Fingerprint 是信任根的指纹，用于带外核对。对规范字段序列取 SHA-256，与文件排版无关。
func (t *TrustBundle) Fingerprint() string {
	h := sha256.New()
	for _, part := range [][]byte{
		[]byte("qiao-trust-v1"), []byte(t.NetworkID), []byte(fmt.Sprint(t.Generation)), []byte(t.Overlay),
		t.IssuerKey, t.PolicyKey, t.FreshnessKey, []byte(strings.TrimSpace(t.CACertPEM)),
	} {
		var n [8]byte
		for i, l := 0, uint64(len(part)); i < 8; i++ {
			n[7-i] = byte(l >> (8 * i))
		}
		h.Write(n[:])
		h.Write(part)
	}
	return FormatFingerprint(h.Sum(nil))
}

// Bootstrap 是交给新设备的引导信息：信任根加上网关的控制地址与 TLS 公钥指纹。
type Bootstrap struct {
	Trust      TrustBundle `json:"trust"`
	GatewayURL string      `json:"gateway_url"`     // 固定的控制目的地（PRIV-01）
	GatewayPin string      `json:"gateway_tls_pin"` // 网关 TLS 证书公钥信息的 SHA-256（十六进制）
	// GatewayTunnel 是网关隧道（发现与中继）的底层地址 host:port。它不受信任根指纹保护，也不需要：
	// 那个地址上的节点必须出示根证书签发的、地址为网关地址的证书，握手才会成功。
	GatewayTunnel string `json:"gateway_tunnel,omitempty"`
}

func (b *Bootstrap) Validate() error {
	if err := b.Trust.Validate(); err != nil {
		return err
	}
	if !strings.HasPrefix(b.GatewayURL, "https://") {
		return fmt.Errorf("%w: 网关地址必须是 https://", ErrBadTrust)
	}
	if raw, err := hex.DecodeString(b.GatewayPin); err != nil || len(raw) != sha256.Size {
		return fmt.Errorf("%w: 网关 TLS 指纹", ErrBadTrust)
	}
	if b.GatewayTunnel != "" {
		host, port, err := net.SplitHostPort(b.GatewayTunnel)
		if p, perr := strconv.Atoi(port); err != nil || perr != nil || host == "" || p < 1 || p > 65535 {
			return fmt.Errorf("%w: 网关隧道地址须为 host:port", ErrBadTrust)
		}
	}
	return nil
}

// ParseBootstrap 严格解析引导文件：不接受未知字段。
func ParseBootstrap(data []byte) (*Bootstrap, error) {
	var b Bootstrap
	if err := strictJSON(data, &b); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadTrust, err)
	}
	return &b, b.Validate()
}

// ParseTrustBundle 严格解析信任根文件。
func ParseTrustBundle(data []byte) (*TrustBundle, error) {
	var t TrustBundle
	if err := strictJSON(data, &t); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadTrust, err)
	}
	return &t, t.Validate()
}

func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// 第一个值之后只能是空白：再解一次必须到头。（dec.More 遇到 } 或 ] 返回假，查不出多余的括号。）
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("尾部有多余内容")
	}
	return nil
}

// FormatFingerprint 把摘要写成 "SHA256:<十六进制>"，每 4 位一组便于人工核对。
func FormatFingerprint(sum []byte) string {
	h := hex.EncodeToString(sum)
	var b strings.Builder
	b.WriteString("SHA256:")
	for i := 0; i < len(h); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(h[i:min(i+4, len(h))])
	}
	return b.String()
}

// KeyFingerprint 是一把公钥的完整指纹（UX-01 的“身份公钥指纹”）。
func KeyFingerprint(pub []byte) string {
	s := sha256.Sum256(pub)
	return FormatFingerprint(s[:])
}

// ShortFingerprint 是列表里显示的缩写，只用于辨认，不能代替完整值的核对。
func ShortFingerprint(full string) string {
	if len(full) < len("SHA256:")+19 {
		return full
	}
	return full[:len("SHA256:")+19]
}

// EqualFingerprint 比较两个指纹，忽略大小写、分隔符与首尾空白。
func EqualFingerprint(a, b string) bool {
	n := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, "sha256:")
		return strings.NewReplacer("-", "", ":", "", " ", "").Replace(s)
	}
	x, y := n(a), n(b)
	return len(x) == 64 && x == y
}

// EnrollChallenge 由邀请码导出入网申请里必须携带的挑战值：申请因此与这一个邀请绑定，
// 截获的申请不能配另一个邀请重放（ID-01、GW-01）。
func EnrollChallenge(invite string) []byte {
	s := sha256.Sum256([]byte("qiao-enroll-challenge-v1\x00" + invite))
	return s[:]
}

// IssuerRequest 是可信管理端对网关管理接口的一次调用凭据，由身份签发密钥签署。
// 网关据此确认调用者是签发端；它不授予网关任何能力。
type IssuerRequest struct {
	NetworkID  string `cbor:"1,keyasint"`
	Action     string `cbor:"2,keyasint"` // 如 "enroll.pending"、"enroll.issue"
	Nonce      []byte `cbor:"3,keyasint"` // 一次性，防重放
	IssuedAt   int64  `cbor:"4,keyasint"`
	BodyDigest []byte `cbor:"5,keyasint"` // 请求正文的 SHA-256，把凭据绑定到这次调用的内容
}

func (IssuerRequest) MsgType() MsgType  { return MsgIssuerRequest }
func (r IssuerRequest) Network() string { return r.NetworkID }

// DeviceRequest 是已入网设备对网关控制接口的一次调用凭据，由设备的授权密钥签署。
// 网关用已签发绑定里的授权公钥验证它，据此知道调用者是哪台设备。
type DeviceRequest struct {
	NetworkID string `cbor:"1,keyasint"`
	DeviceID  string `cbor:"2,keyasint"`
	Action    string `cbor:"3,keyasint"` // 如 "sync"
	Nonce     []byte `cbor:"4,keyasint"` // 一次性，防重放
	IssuedAt  int64  `cbor:"5,keyasint"`
}

func (DeviceRequest) MsgType() MsgType  { return MsgDeviceRequest }
func (r DeviceRequest) Network() string { return r.NetworkID }

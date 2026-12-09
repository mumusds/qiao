// Package nebcert 签发与检查隧道证书。它只使用上游的 cert 包。
//
// 约束（docs/upstream/README.md 第 6 节 G3 的签发侧措施）：
// 每张设备证书只含一个 IPv4 地址，不含不安全网络与分组，name 为不可变的 device_id。
// 签名经回调完成，私钥留在 internal/keystore。
//
// 需求：ID-01、ID-02、CRY-02。
package nebcert

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/mumusds/qiao/third_party/nebula/cert"
)

var (
	ErrBadRequest    = errors.New("nebcert: 签发请求不合规")
	ErrNonConforming = errors.New("nebcert: 证书不符合本项目的签发约束")
)

// SignFunc 用身份签发密钥对给定字节做 Ed25519 签名。
type SignFunc func(tbs []byte) ([]byte, error)

// MaxDeviceCertLifetime 是设备证书的最长有效期上限；实际有效期由配置决定，只能更短。
const MaxDeviceCertLifetime = 90 * 24 * time.Hour

// NewCA 生成网络的自签名根证书。name 建议用 network_id。
func NewCA(name string, network netip.Prefix, pub []byte, notBefore, notAfter time.Time, sign SignFunc) (cert.Certificate, error) {
	if name == "" || !network.IsValid() || !network.Addr().Is4() || network != network.Masked() {
		return nil, fmt.Errorf("%w: 根证书名称或网段", ErrBadRequest)
	}
	if len(pub) != 32 || !notAfter.After(notBefore) {
		return nil, fmt.Errorf("%w: 根证书公钥或有效期", ErrBadRequest)
	}
	t := &cert.TBSCertificate{
		Version: cert.Version2, Curve: cert.Curve_CURVE25519, Name: name, IsCA: true,
		Networks:  []netip.Prefix{network},
		NotBefore: notBefore.Truncate(time.Second), NotAfter: notAfter.Truncate(time.Second),
		PublicKey: pub,
	}
	return t.SignWith(nil, cert.Curve_CURVE25519, cert.SignerLambda(sign))
}

// Request 是一张设备证书的签发请求。
type Request struct {
	DeviceID        string
	VirtualIP       netip.Addr
	TunnelPublicKey []byte // X25519 公钥
	NotBefore       time.Time
	NotAfter        time.Time
}

// Issue 签发一张设备证书。地址必须落在根证书的唯一网段内，且不是网络号或广播地址。
func Issue(ca cert.Certificate, sign SignFunc, r Request) (cert.Certificate, error) {
	if ca == nil || !ca.IsCA() || len(ca.Networks()) != 1 {
		return nil, fmt.Errorf("%w: 根证书须恰有一个网段", ErrBadRequest)
	}
	network := ca.Networks()[0]
	if r.DeviceID == "" || len(r.DeviceID) > 64 {
		return nil, fmt.Errorf("%w: device_id", ErrBadRequest)
	}
	if len(r.TunnelPublicKey) != 32 {
		return nil, fmt.Errorf("%w: 隧道公钥长度", ErrBadRequest)
	}
	ip := r.VirtualIP
	if !ip.IsValid() || !ip.Is4() || !network.Contains(ip) {
		return nil, fmt.Errorf("%w: 地址 %s 不在 %s 内", ErrBadRequest, ip, network)
	}
	if ip == network.Addr() || ip == broadcast(network) {
		return nil, fmt.Errorf("%w: %s 是网络号或广播地址", ErrBadRequest, ip)
	}
	if !r.NotAfter.After(r.NotBefore) || r.NotAfter.Sub(r.NotBefore) > MaxDeviceCertLifetime {
		return nil, fmt.Errorf("%w: 有效期", ErrBadRequest)
	}
	t := &cert.TBSCertificate{
		Version: cert.Version2, Curve: cert.Curve_CURVE25519, Name: r.DeviceID,
		Networks:  []netip.Prefix{netip.PrefixFrom(ip, network.Bits())},
		NotBefore: r.NotBefore.Truncate(time.Second), NotAfter: r.NotAfter.Truncate(time.Second),
		PublicKey: r.TunnelPublicKey,
	}
	c, err := t.SignWith(ca, cert.Curve_CURVE25519, cert.SignerLambda(sign))
	if err != nil {
		return nil, err
	}
	if err := Conforms(c); err != nil {
		return nil, err
	}
	return c, nil
}

// Conforms 检查一张设备证书是否符合本项目的签发约束。
// 端点在为对端下发放行规则前也用它检查握手得到的对端证书：
// 即使签发密钥被误用签出了多地址或带不安全网络的证书，端点也不据此放行。
func Conforms(c cert.Certificate) error {
	switch {
	case c == nil:
		return fmt.Errorf("%w: 空证书", ErrNonConforming)
	case c.IsCA():
		return fmt.Errorf("%w: 是根证书", ErrNonConforming)
	case c.Version() != cert.Version2 || c.Curve() != cert.Curve_CURVE25519:
		return fmt.Errorf("%w: 版本或曲线", ErrNonConforming)
	case len(c.Networks()) != 1 || !c.Networks()[0].Addr().Is4():
		return fmt.Errorf("%w: 须恰有一个 IPv4 地址，实际 %v", ErrNonConforming, c.Networks())
	case len(c.UnsafeNetworks()) != 0:
		return fmt.Errorf("%w: 含不安全网络 %v", ErrNonConforming, c.UnsafeNetworks())
	case len(c.Groups()) != 0:
		return fmt.Errorf("%w: 含分组 %v（本项目不按分组授权）", ErrNonConforming, c.Groups())
	case c.Name() == "":
		return fmt.Errorf("%w: 缺少 device_id", ErrNonConforming)
	}
	return nil
}

func broadcast(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	host := 32 - p.Bits()
	for i := 0; i < host; i++ {
		a[3-i/8] |= 1 << (i % 8)
	}
	return netip.AddrFrom4(a)
}

// Info 是从一张已校验的设备证书里取出的、本项目关心的字段。
type Info struct {
	DeviceID        string
	IP              netip.Addr
	TunnelPublicKey []byte
	Fingerprint     string
	NotBefore       time.Time
	NotAfter        time.Time
}

// ParseCA 解析 PEM 形式的根证书。
func ParseCA(caPEM []byte) (cert.Certificate, error) {
	ca, _, err := cert.UnmarshalCertificateFromPEM(caPEM)
	if err != nil {
		return nil, fmt.Errorf("nebcert: 根证书: %w", err)
	}
	if !ca.IsCA() {
		return nil, fmt.Errorf("%w: 不是根证书", ErrBadRequest)
	}
	return ca, nil
}

// VerifyDevice 用根证书校验一张 PEM 形式的设备证书（签名、有效期、网段约束），
// 并检查它符合本项目的签发约束。now 之时证书必须有效。
func VerifyDevice(caPEM, certPEM []byte, now time.Time) (*Info, error) {
	return verifyDevice(caPEM, certPEM, &now)
}

// InspectDevice 与 VerifyDevice 相同，只是不看有效期：签发端从备份恢复后核对旧证据时用，
// 证书配上绑定以后只是存档，不据此建立任何会话。
func InspectDevice(caPEM, certPEM []byte) (*Info, error) { return verifyDevice(caPEM, certPEM, nil) }

func verifyDevice(caPEM, certPEM []byte, now *time.Time) (*Info, error) {
	ca, err := ParseCA(caPEM)
	if err != nil {
		return nil, err
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("nebcert: 设备证书: %w", err)
	}
	if err := Conforms(c); err != nil {
		return nil, err
	}
	if !c.CheckSignature(ca.PublicKey()) {
		return nil, fmt.Errorf("%w: 不是由该根证书签发", ErrNonConforming)
	}
	if now != nil && (c.Expired(*now) || ca.Expired(*now)) {
		return nil, fmt.Errorf("%w: 证书或根证书不在有效期内", ErrNonConforming)
	}
	if len(ca.Networks()) != 1 || !ca.Networks()[0].Contains(c.Networks()[0].Addr()) || c.Networks()[0].Bits() != ca.Networks()[0].Bits() {
		return nil, fmt.Errorf("%w: 地址不在根证书网段内", ErrNonConforming)
	}
	fp, err := c.Fingerprint()
	if err != nil {
		return nil, err
	}
	return &Info{DeviceID: c.Name(), IP: c.Networks()[0].Addr(), TunnelPublicKey: c.PublicKey(), Fingerprint: fp,
		NotBefore: c.NotBefore(), NotAfter: c.NotAfter()}, nil
}

package identity

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
)

// ErrIssuedMismatch 表示签发结果与申请不符，或绑定与证书互相不符。
var ErrIssuedMismatch = errors.New("identity: 签发结果与申请不符")

// DeviceKeys 是一台设备的三把公钥。
type DeviceKeys struct {
	Tunnel, Auth, Audit []byte
}

// VerifyIssued 校验签发端给出的“设备绑定 + 隧道证书”确实是给这三把公钥的，并且两者互相一致。
// 网关在保存签发结果前、设备在接受签发结果前都调用它；任何一方都不因为对象是从哪条通路
// 来的而信任它，只认信任根里的签发密钥与根证书（ID-01、GW-01“仅在签发并验证后激活”）。
func VerifyIssued(trust *core.TrustBundle, bindingRaw, certPEM []byte, want DeviceKeys, now time.Time) (*core.DeviceBinding, *nebcert.Info, error) {
	var b core.DeviceBinding
	if err := core.Verify(bindingRaw, trust.NetworkID, trust.Resolver(), &b); err != nil {
		return nil, nil, fmt.Errorf("设备绑定: %w", err)
	}
	if !bytes.Equal(b.TunnelPublicKey, want.Tunnel) || !bytes.Equal(b.AuthPublicKey, want.Auth) || !bytes.Equal(b.AuditPublicKey, want.Audit) {
		return nil, nil, fmt.Errorf("%w: 绑定里的公钥不是申请时提交的那三把", ErrIssuedMismatch)
	}
	info, err := nebcert.VerifyDevice([]byte(trust.CACertPEM), certPEM, now)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case info.DeviceID != b.DeviceID:
		return nil, nil, fmt.Errorf("%w: 证书名称与绑定的 device_id 不同", ErrIssuedMismatch)
	case info.IP.String() != b.VirtualIP:
		return nil, nil, fmt.Errorf("%w: 证书地址 %s 与绑定地址 %s 不同", ErrIssuedMismatch, info.IP, b.VirtualIP)
	case !bytes.Equal(info.TunnelPublicKey, b.TunnelPublicKey):
		return nil, nil, fmt.Errorf("%w: 证书公钥与绑定的隧道公钥不同", ErrIssuedMismatch)
	case info.Fingerprint != b.CertFingerprint:
		return nil, nil, fmt.Errorf("%w: 证书指纹与绑定记录的不同", ErrIssuedMismatch)
	case info.NotBefore.Unix() != b.NotBefore || info.NotAfter.Unix() != b.NotAfter:
		return nil, nil, fmt.Errorf("%w: 证书与绑定的有效期不同", ErrIssuedMismatch)
	case !trust.Prefix().Contains(info.IP):
		return nil, nil, fmt.Errorf("%w: 地址不在组网网段内", ErrIssuedMismatch)
	}
	return &b, info, nil
}

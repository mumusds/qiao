package identity

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"

	"github.com/mumusds/qiao/internal/core"
)

var (
	ErrWrongNetwork  = errors.New("identity: 绑定不属于本网络")
	ErrBadBinding    = errors.New("identity: 绑定内容不合规")
	ErrIPInUse       = errors.New("identity: 该虚拟地址已被另一台活跃设备占用")
	ErrDeviceIDUsed  = errors.New("identity: device_id 已被使用过，不能重用")
	ErrKeyReuse      = errors.New("identity: 公钥已被其他设备或其他用途使用")
	ErrUnknownDevice = errors.New("identity: 设备不存在或不活跃")
	ErrNotRenewal    = errors.New("identity: 续签不得改变设备的地址或密钥，且版本须递增")
)

// CheckBinding 检查一份设备绑定的内容是否合规（网络、地址、字段、三把公钥互不相同）。
// 签发端的登记簿（internal/admin）、网关与端点共用同一套规则。
func CheckBinding(network string, prefix netip.Prefix, b core.DeviceBinding) error {
	_, err := checkBinding(network, prefix, b)
	return err
}

func checkBinding(network string, prefix netip.Prefix, b core.DeviceBinding) (netip.Addr, error) {
	if b.NetworkID != network {
		return netip.Addr{}, ErrWrongNetwork
	}
	ip, err := netip.ParseAddr(b.VirtualIP)
	if err != nil || !ip.Is4() || !prefix.Contains(ip) {
		return netip.Addr{}, fmt.Errorf("%w: 地址 %q", ErrBadBinding, b.VirtualIP)
	}
	if b.DeviceID == "" || b.BindingVersion == 0 || b.CertFingerprint == "" || b.NotAfter <= b.NotBefore {
		return netip.Addr{}, fmt.Errorf("%w: 缺少字段", ErrBadBinding)
	}
	if len(b.TunnelPublicKey) != 32 || len(b.AuthPublicKey) != 32 || len(b.AuditPublicKey) != 32 {
		return netip.Addr{}, fmt.Errorf("%w: 公钥长度", ErrBadBinding)
	}
	// 三把钥匙必须互不相同：同一把钥匙不得兼作两种用途（ID-02）。
	if bytes.Equal(b.AuthPublicKey, b.AuditPublicKey) || bytes.Equal(b.AuthPublicKey, b.TunnelPublicKey) || bytes.Equal(b.AuditPublicKey, b.TunnelPublicKey) {
		return netip.Addr{}, fmt.Errorf("%w: 设备内部", ErrKeyReuse)
	}
	return ip, nil
}

// CheckRenewal 判定 next 是不是 cur 的续证（T19、ADR 0019）：同一网络、同一 device_id、同三把公钥、同一地址，
// 绑定版本更高，名称版本不回退。证书指纹与有效期可以变，其余一律不许变。
// 签发端、网关、端点用同一条规则：任何一处都不接受“借续证换掉密钥或地址”。
func CheckRenewal(cur, next core.DeviceBinding) error {
	if next.NetworkID != cur.NetworkID || next.DeviceID != cur.DeviceID || next.VirtualIP != cur.VirtualIP ||
		next.BindingVersion <= cur.BindingVersion || next.NameVersion < cur.NameVersion ||
		!bytes.Equal(next.TunnelPublicKey, cur.TunnelPublicKey) || !bytes.Equal(next.AuthPublicKey, cur.AuthPublicKey) ||
		!bytes.Equal(next.AuditPublicKey, cur.AuditPublicKey) {
		return ErrNotRenewal
	}
	return nil
}

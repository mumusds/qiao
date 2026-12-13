package identity

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"sync"

	"github.com/mumusds/qiao/internal/core"
)

// Registry 是签发侧的设备登记簿，保证同一网络内同一地址至多一台活跃设备（ID-01、T04、T13）。
// 判定与登记在同一把锁内完成，并发的两次确认只有一次成功。
//
// 它是内存实现，只在本包的测试里用来确定规则与并发语义（所以放在测试文件里）。持久化的登记簿在 internal/admin，
// 规则相同（CheckBinding、CheckRenewal），“检查与写入在同一事务内，并由地址上的唯一约束兜底”。
type Registry struct {
	network string
	prefix  netip.Prefix

	mu      sync.Mutex
	active  map[string]core.DeviceBinding // device_id → 当前绑定
	byIP    map[netip.Addr]string         // 地址 → 活跃 device_id
	usedIDs map[string]struct{}           // 出现过的全部 device_id，含已撤销
	usedKey map[string]string             // 公钥 → 首次登记它的 device_id，永不删除
}

func NewRegistry(network string, prefix netip.Prefix) *Registry {
	return &Registry{network: network, prefix: prefix, active: map[string]core.DeviceBinding{},
		byIP: map[netip.Addr]string{}, usedIDs: map[string]struct{}{}, usedKey: map[string]string{}}
}

func (r *Registry) check(b core.DeviceBinding) (netip.Addr, error) {
	return checkBinding(r.network, r.prefix, b)
}

func keysOf(b core.DeviceBinding) []string {
	return []string{hex.EncodeToString(b.TunnelPublicKey), hex.EncodeToString(b.AuthPublicKey), hex.EncodeToString(b.AuditPublicKey)}
}

// Activate 登记一台新设备。设备替换也走这里：先 Revoke 旧设备，再以新的 device_id 与新密钥登记，
// 新设备不继承旧设备的任何批准（批准按 device_id 与公钥关联，不按名称或地址）。
func (r *Registry) Activate(b core.DeviceBinding) error {
	ip, err := r.check(b)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.usedIDs[b.DeviceID]; ok {
		return ErrDeviceIDUsed
	}
	if holder, ok := r.byIP[ip]; ok {
		return fmt.Errorf("%w: %s 由 %s 持有", ErrIPInUse, ip, holder)
	}
	for _, k := range keysOf(b) {
		if owner, ok := r.usedKey[k]; ok {
			return fmt.Errorf("%w: 已登记于 %s", ErrKeyReuse, owner)
		}
	}
	r.usedIDs[b.DeviceID] = struct{}{}
	for _, k := range keysOf(b) {
		r.usedKey[k] = b.DeviceID
	}
	r.byIP[ip] = b.DeviceID
	r.active[b.DeviceID] = b
	return nil
}

// Renew 为活跃设备换发证书：只允许证书指纹、有效期与版本变化。
func (r *Registry) Renew(b core.DeviceBinding) error {
	if _, err := r.check(b); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.active[b.DeviceID]
	if !ok {
		return ErrUnknownDevice
	}
	if err := CheckRenewal(cur, b); err != nil {
		return err
	}
	r.active[b.DeviceID] = b
	return nil
}

// Revoke 撤销一台活跃设备并释放其地址。返回被撤销的绑定，供写入撤销状态。
// device_id 与公钥保留在已用集合中，不能再次登记。
func (r *Registry) Revoke(deviceID string) (core.DeviceBinding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.active[deviceID]
	if !ok {
		return core.DeviceBinding{}, ErrUnknownDevice
	}
	ip, _ := netip.ParseAddr(cur.VirtualIP)
	delete(r.active, deviceID)
	delete(r.byIP, ip)
	return cur, nil
}

// HolderOf 返回当前持有该地址的活跃绑定。
func (r *Registry) HolderOf(ip netip.Addr) (core.DeviceBinding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.byIP[ip]
	if !ok {
		return core.DeviceBinding{}, false
	}
	return r.active[id], true
}

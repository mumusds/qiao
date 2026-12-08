package identity

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mumusds/qiao/internal/core"
)

const netID = "net-test-1"

var prefix = netip.MustParsePrefix("10.77.0.0/24")

func rnd() []byte { b := make([]byte, 32); rand.Read(b); return b }

func binding(id, ip string) core.DeviceBinding {
	return core.DeviceBinding{NetworkID: netID, DeviceID: id, VirtualIP: ip, TunnelPublicKey: rnd(), AuthPublicKey: rnd(),
		AuditPublicKey: rnd(), CertFingerprint: "fp-" + id, BindingVersion: 1, NameVersion: 1, NotBefore: 100, NotAfter: 200}
}

// T04/T13：同一地址的并发确认只有一个成功。
func TestConcurrentActivationSameIP(t *testing.T) {
	for round := 0; round < 20; round++ {
		r := NewRegistry(netID, prefix)
		const n = 64
		var ok, inUse atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			b := binding(fmt.Sprintf("dev-%d", i), "10.77.0.10")
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				switch err := r.Activate(b); {
				case err == nil:
					ok.Add(1)
				case errors.Is(err, ErrIPInUse):
					inUse.Add(1)
				default:
					t.Errorf("意外错误: %v", err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if ok.Load() != 1 || inUse.Load() != n-1 {
			t.Fatalf("第 %d 轮: 成功 %d、地址占用 %d，应为 1 与 %d", round, ok.Load(), inUse.Load(), n-1)
		}
	}
}

func TestActivateRules(t *testing.T) {
	r := NewRegistry(netID, prefix)
	a := binding("dev-a", "10.77.0.10")
	if err := r.Activate(a); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		b    core.DeviceBinding
		want error
	}{
		"别的网络":         {func() core.DeviceBinding { b := binding("x1", "10.77.0.11"); b.NetworkID = "other"; return b }(), ErrWrongNetwork},
		"地址在网段外":       {binding("x2", "10.78.0.11"), ErrBadBinding},
		"device_id 重复": {binding("dev-a", "10.77.0.12"), ErrDeviceIDUsed},
		"复用他人的授权公钥": {func() core.DeviceBinding {
			b := binding("x3", "10.77.0.13")
			b.AuthPublicKey = a.AuthPublicKey
			return b
		}(), ErrKeyReuse},
		"把他人的审计公钥当授权钥": {func() core.DeviceBinding {
			b := binding("x4", "10.77.0.14")
			b.AuthPublicKey = a.AuditPublicKey
			return b
		}(), ErrKeyReuse},
		"授权与审计用同一把钥": {func() core.DeviceBinding {
			b := binding("x5", "10.77.0.15")
			b.AuditPublicKey = b.AuthPublicKey
			return b
		}(), ErrKeyReuse},
		"版本为 0": {func() core.DeviceBinding { b := binding("x6", "10.77.0.16"); b.BindingVersion = 0; return b }(), ErrBadBinding},
	}
	for name, c := range cases {
		if err := r.Activate(c.b); !errors.Is(err, c.want) {
			t.Errorf("%s: 得到 %v", name, err)
		}
	}
}

// 替换设备：撤销后地址可给新设备，但旧 device_id 与旧密钥都不能回来（T13）。
func TestReplaceDoesNotResurrectOldIdentity(t *testing.T) {
	r := NewRegistry(netID, prefix)
	old := binding("dev-a", "10.77.0.10")
	if err := r.Activate(old); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Revoke("dev-a"); err != nil {
		t.Fatal(err)
	}
	if err := r.Activate(old); !errors.Is(err, ErrDeviceIDUsed) {
		t.Errorf("已撤销设备原样重新登记: %v", err)
	}
	reborn := binding("dev-a2", "10.77.0.10")
	reborn.AuthPublicKey = old.AuthPublicKey
	if err := r.Activate(reborn); !errors.Is(err, ErrKeyReuse) {
		t.Errorf("换 device_id 但沿用旧密钥: %v", err)
	}
	fresh := binding("dev-a3", "10.77.0.10")
	if err := r.Activate(fresh); err != nil {
		t.Fatalf("新设备使用已释放的地址: %v", err)
	}
	if h, _ := r.HolderOf(netip.MustParseAddr("10.77.0.10")); h.DeviceID != "dev-a3" {
		t.Errorf("地址持有者为 %q", h.DeviceID)
	}
	if _, err := r.Revoke("dev-a"); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("重复撤销: %v", err)
	}
}

func TestRenew(t *testing.T) {
	r := NewRegistry(netID, prefix)
	a := binding("dev-a", "10.77.0.10")
	r.Activate(a)
	next := a
	next.BindingVersion, next.CertFingerprint, next.NotAfter = 2, "fp-new", 300
	if err := r.Renew(next); err != nil {
		t.Fatal(err)
	}
	if err := r.Renew(next); !errors.Is(err, ErrNotRenewal) {
		t.Errorf("版本未递增: %v", err)
	}
	moved := next
	moved.BindingVersion, moved.VirtualIP = 3, "10.77.0.11"
	if err := r.Renew(moved); !errors.Is(err, ErrNotRenewal) {
		t.Errorf("续签改地址: %v", err)
	}
	rekey := next
	rekey.BindingVersion, rekey.AuthPublicKey = 3, rnd()
	if err := r.Renew(rekey); !errors.Is(err, ErrNotRenewal) {
		t.Errorf("续签换密钥: %v", err)
	}
	if err := r.Renew(binding("ghost", "10.77.0.12")); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("未登记设备续签: %v", err)
	}
}

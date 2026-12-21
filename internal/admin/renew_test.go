package admin_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
)

// 续证与改名（T19、UX-01；ADR 0019）。

func binding(t *testing.T, f *fixture, raw []byte) core.DeviceBinding {
	t.Helper()
	var b core.DeviceBinding
	if err := core.Verify(raw, f.adm.Trust.NetworkID, f.adm.Trust.Resolver(), &b); err != nil {
		t.Fatal(err)
	}
	return b
}

// 续证：同编号、同三把公钥、同地址，版本加一，证书与有效期换新；成员快照同一事务里出新版本；旧版进历史。
func TestRenewKeepsIdentity(t *testing.T) {
	f := newFixture(t)
	iss := f.approve("推理机", "10.77.0.5")
	old := binding(t, f, iss.Binding)
	memBefore := f.state().mem

	f.now = f.now.Add(24 * time.Hour)
	ren, err := f.adm.Renew(ctx, iss.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	nb := binding(t, f, ren.Binding)
	if err := identity.CheckRenewal(old, nb); err != nil {
		t.Fatalf("续证结果不满足续证规则: %v", err)
	}
	if nb.BindingVersion != 2 || nb.CertFingerprint == old.CertFingerprint || nb.NotAfter <= old.NotAfter {
		t.Fatalf("版本 %d，证书指纹是否变化 %v，有效期是否后延 %v", nb.BindingVersion, nb.CertFingerprint != old.CertFingerprint, nb.NotAfter > old.NotAfter)
	}
	if !bytes.Equal(ren.Name, iss.Name) {
		t.Error("续证改动了名称对象")
	}
	if _, _, err := identity.VerifyIssued(f.adm.Trust, ren.Binding, ren.CertPEM,
		identity.DeviceKeys{Tunnel: old.TunnelPublicKey, Auth: old.AuthPublicKey, Audit: old.AuditPublicKey}, f.now); err != nil {
		t.Fatalf("新证书与新绑定对不上: %v", err)
	}
	o := f.state()
	if o.mem.Version != memBefore.Version+1 || len(o.mem.Members) != 1 || !bytes.Equal(o.mem.Members[0].BindingDigest, digest(ren.Binding)) {
		t.Fatalf("成员快照没有登记新绑定：版本 %d → %d", memBefore.Version, o.mem.Version)
	}
	if o.pol.MembershipVersion != o.mem.Version {
		t.Error("策略没有跟上新的成员版本")
	}
	hs, err := f.adm.History(ctx, iss.DeviceID)
	if err != nil || len(hs) != 1 || hs[0].Change != "renew" || hs[0].BindingVersion != 1 {
		t.Fatalf("历史 %+v %v", hs, err)
	}
	ds, _ := f.adm.Devices(ctx)
	if len(ds) != 1 || ds[0].BindingVersion != 2 || ds[0].NotAfter.Unix() != nb.NotAfter {
		t.Fatalf("设备列表 %+v", ds)
	}
}

// 撤销的、证书已过期的、不存在的设备都不能续证。
func TestRenewRefused(t *testing.T) {
	f := newFixture(t)
	a := f.approve("a", "10.77.0.5")
	b := f.approve("b", "10.77.0.6")
	if err := f.adm.Revoke(ctx, a.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.adm.Renew(ctx, a.DeviceID); !errors.Is(err, admin.ErrDeviceRevoked) {
		t.Errorf("撤销的设备续证: %v", err)
	}
	if _, err := f.adm.Renew(ctx, "dev-nope"); !errors.Is(err, identity.ErrUnknownDevice) {
		t.Errorf("不存在的设备续证: %v", err)
	}
	// 有效期短于下限的证书签出来就已过期（起点向前留了 1 分钟），不签。
	f.adm.CertLifetime = time.Minute
	if _, err := f.adm.Renew(ctx, b.DeviceID); err == nil {
		t.Error("有效期 1 分钟的证书签出来了")
	}
	f.adm.CertLifetime = 0
	f.now = f.now.Add(admin.DefaultCertLifetime + time.Hour)
	if _, err := f.adm.Renew(ctx, b.DeviceID); !errors.Is(err, admin.ErrCertExpired) {
		t.Errorf("证书已过期的设备续证: %v", err)
	}
}

// --due 只列出在期限内到期的活跃设备，按到期先后。
func TestDue(t *testing.T) {
	f := newFixture(t)
	f.adm.CertLifetime = 5 * 24 * time.Hour
	soon := f.approve("soon", "10.77.0.5")
	f.adm.CertLifetime = 60 * 24 * time.Hour
	f.approve("later", "10.77.0.6")
	f.adm.CertLifetime = 3 * 24 * time.Hour
	sooner := f.approve("sooner", "10.77.0.7")
	ds, err := f.adm.Due(ctx, 10*24*time.Hour)
	if err != nil || len(ds) != 2 || ds[0].DeviceID != sooner.DeviceID || ds[1].DeviceID != soon.DeviceID {
		t.Fatalf("到期列表 %+v %v", ds, err)
	}
}

// 改名：名称版本加一，旧名进历史；与另一台活跃设备重名（规范化后）拒绝；撤销设备的名称可以被用。
func TestRename(t *testing.T) {
	f := newFixture(t)
	a := f.approve("开发笔记本", "10.77.0.5")
	b := f.approve("推理机", "10.77.0.6")
	raw, err := f.adm.Rename(ctx, a.DeviceID, "  财务终端 ")
	if err != nil {
		t.Fatal(err)
	}
	var n core.DeviceName
	if err := core.Verify(raw, f.adm.Trust.NetworkID, f.adm.Trust.Resolver(), &n); err != nil {
		t.Fatal(err)
	}
	if n.Name != "财务终端" || n.NameVersion != 2 || n.DeviceID != a.DeviceID {
		t.Fatalf("名称对象 %+v", n)
	}
	if _, err := f.adm.Rename(ctx, b.DeviceID, "财务终端"); !errors.Is(err, admin.ErrNameTaken) {
		t.Errorf("重名: %v", err)
	}
	hs, _ := f.adm.History(ctx, a.DeviceID)
	if len(hs) != 1 || hs[0].Change != "rename" || hs[0].Name != "开发笔记本" {
		t.Fatalf("历史 %+v", hs)
	}
	if err := f.adm.Revoke(ctx, a.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.adm.Rename(ctx, b.DeviceID, "财务终端"); err != nil {
		t.Errorf("撤销设备的名称应可再用: %v", err)
	}
	if _, err := f.adm.Rename(ctx, a.DeviceID, "随便"); !errors.Is(err, admin.ErrDeviceRevoked) {
		t.Errorf("撤销的设备改名: %v", err)
	}
}

// 撤销一台续过证的设备：续证前、还没到期的旧证书指纹也进撤销名单（POL-07、T07）；
// 旧证书到期后不再列，最后一张始终保留。
func TestRevocationListsUnexpiredOldCerts(t *testing.T) {
	f := newFixture(t)
	iss := f.approve("推理机", "10.77.0.5")
	fps := []string{binding(t, f, iss.Binding).CertFingerprint}
	for i := 0; i < 2; i++ {
		f.now = f.now.Add(24 * time.Hour)
		ren, err := f.adm.Renew(ctx, iss.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		fps = append(fps, binding(t, f, ren.Binding).CertFingerprint)
	}
	if err := f.adm.Revoke(ctx, iss.DeviceID); err != nil {
		t.Fatal(err)
	}
	got := f.state().rev.RevokedCertFingerprints
	if len(got) != 3 {
		t.Fatalf("撤销名单里的证书 %d 张，应为 3 张（当前一张加两张未到期的旧证书）：%v", len(got), got)
	}
	for _, fp := range fps {
		found := false
		for _, g := range got {
			found = found || g == fp
		}
		if !found {
			t.Errorf("证书 %s 不在撤销名单里", fp)
		}
	}
	// 全部到期并过了宽限之后，下一次重签只留最后一张。
	f.now = f.now.Add(40 * 24 * time.Hour)
	f.approve("另一台", "10.77.0.6")
	got = f.state().rev.RevokedCertFingerprints
	if len(got) != 1 || got[0] != fps[2] {
		t.Fatalf("旧证书到期后撤销名单应只留最后一张：%v", got)
	}
}

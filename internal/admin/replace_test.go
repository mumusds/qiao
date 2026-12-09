package admin_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/keystore"
)

// 换机（T08、ID-01；ADR 0022 第 1 条）。

// request 生成一份新机的入网申请；authKey 非空时用它做授权密钥（模拟拿旧机的密钥来换）。
func (f *fixture) request(name string, auth *keystore.Key) (raw []byte, fp string) {
	f.t.Helper()
	var err error
	if auth == nil {
		if auth, err = keystore.Generate(core.PurposeDeviceAuth); err != nil {
			f.t.Fatal(err)
		}
	}
	audit, err := keystore.Generate(core.PurposeDeviceAudit)
	if err != nil {
		f.t.Fatal(err)
	}
	tun, err := keystore.GenerateTunnel()
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err = core.Sign(auth, core.EnrollmentRequest{NetworkID: f.adm.Trust.NetworkID, Challenge: core.EnrollChallenge("invite-" + name),
		RequestedName: name, TunnelPublicKey: tun.Public(), AuthPublicKey: auth.Public(), AuditPublicKey: audit.Public(), CreatedAt: f.now.Unix()})
	if err != nil {
		f.t.Fatal(err)
	}
	return raw, core.KeyFingerprint(auth.Public())
}

// 换机：新设备批准、旧设备撤销，在同一版状态里；新设备是新编号、新地址，记下替换自谁；原样重试幂等。
func TestReplace(t *testing.T) {
	f := newFixture(t)
	old := f.approve("开发笔记本", "10.77.0.5")
	peer := f.approve("推理机", "10.77.0.6")
	before := f.state()

	raw, fp := f.request("开发笔记本-新", nil)
	if _, err := f.adm.Replace(ctx, old.DeviceID, raw, "10.77.0.7", "SHA256:"+fp[len(fp)-4:]); !errors.Is(err, admin.ErrFingerprint) {
		t.Fatalf("指纹不符: %v", err)
	}
	if got := f.state(); got.mem.Version != before.mem.Version {
		t.Fatal("指纹不符时状态变了")
	}

	iss, err := f.adm.Replace(ctx, old.DeviceID, raw, "10.77.0.7", fp)
	if err != nil {
		t.Fatal(err)
	}
	if nb := binding(t, f, iss.Binding); iss.DeviceID == old.DeviceID || nb.VirtualIP != "10.77.0.7" {
		t.Fatalf("新设备 %s %s", iss.DeviceID, nb.VirtualIP)
	}
	o := f.state()
	if o.mem.Version != before.mem.Version+1 || o.rev.Version != before.rev.Version+1 {
		t.Fatalf("成员 %d→%d，撤销 %d→%d：批准与撤销应在同一版里", before.mem.Version, o.mem.Version, before.rev.Version, o.rev.Version)
	}
	if got := sorted(memberIDs(o.mem)...); !slices.Equal(got, sorted(peer.DeviceID, iss.DeviceID)) {
		t.Fatalf("成员 %v", got)
	}
	if !slices.Contains(o.rev.RevokedDeviceIDs, old.DeviceID) {
		t.Fatal("旧设备不在撤销名单里")
	}
	ds, _ := f.adm.Devices(ctx)
	byID := map[string]admin.Device{}
	for _, d := range ds {
		byID[d.DeviceID] = d
	}
	if byID[old.DeviceID].State != "revoked" || byID[iss.DeviceID].State != "active" || byID[iss.DeviceID].Replaces != old.DeviceID || byID[peer.DeviceID].Replaces != "" {
		t.Fatalf("设备列表 %+v", ds)
	}

	again, err := f.adm.Replace(ctx, old.DeviceID, raw, "10.77.0.7", fp)
	if err != nil || again.DeviceID != iss.DeviceID {
		t.Fatalf("原样重试: %v %+v", err, again)
	}
	if o2 := f.state(); o2.mem.Version != o.mem.Version || o2.rev.Version != o.rev.Version {
		t.Fatal("原样重试又出了新版本")
	}
}

// 拿旧设备自己的密钥换、旧设备不存在、新设备已记为替换别的设备、恢复模式：都拒绝且不改动。
func TestReplaceRefused(t *testing.T) {
	f := newFixture(t)
	auth, err := keystore.Generate(core.PurposeDeviceAuth)
	if err != nil {
		t.Fatal(err)
	}
	raw, fp := f.request("a", auth)
	a, err := f.adm.Approve(ctx, raw, "10.77.0.5", fp)
	if err != nil {
		t.Fatal(err)
	}
	b := f.approve("b", "10.77.0.6")
	before := f.state()

	same, sfp := f.request("a2", auth)
	if _, err := f.adm.Replace(ctx, a.DeviceID, same, "10.77.0.7", sfp); !errors.Is(err, admin.ErrReplaceSelf) {
		t.Errorf("用旧设备自己的密钥换: %v", err)
	}
	nr, nfp := f.request("a2", nil)
	if _, err := f.adm.Replace(ctx, "dev-nope", nr, "10.77.0.7", nfp); !errors.Is(err, identity.ErrUnknownDevice) {
		t.Errorf("旧设备不存在: %v", err)
	}
	if got := f.state(); got.mem.Version != before.mem.Version || got.rev.Version != before.rev.Version {
		t.Fatal("拒绝时状态变了")
	}
	if ds, _ := f.adm.Devices(ctx); len(ds) != 2 {
		t.Fatalf("拒绝时登记簿多了设备: %+v", ds)
	}

	iss, err := f.adm.Replace(ctx, a.DeviceID, nr, "10.77.0.7", nfp)
	if err != nil {
		t.Fatal(err)
	}
	// 同一份新申请再拿去换另一台：它已记为替换了 a。
	if _, err := f.adm.Replace(ctx, b.DeviceID, nr, "10.77.0.7", nfp); !errors.Is(err, admin.ErrReplacedOther) {
		t.Errorf("新设备已替换别的设备: %v", err)
	}
	ds, _ := f.adm.Devices(ctx)
	for _, d := range ds {
		if d.DeviceID == b.DeviceID && d.State != "active" {
			t.Fatalf("b 被动了: %+v", d)
		}
	}

	// 旧设备已撤销时照样可以换（只是不再撤一次）。
	if err := f.adm.Revoke(ctx, b.DeviceID); err != nil {
		t.Fatal(err)
	}
	r2, fp2 := f.request("b2", nil)
	nb, err := f.adm.Replace(ctx, b.DeviceID, r2, "10.77.0.8", fp2)
	if err != nil || nb.DeviceID == iss.DeviceID {
		t.Fatalf("换掉已撤销的设备: %v", err)
	}
}

// 下一信任世代（ADR 0022 第 2 条）：同一网络、同一网段、世代加一，三把角色密钥与根证书全换；
// 旧目录不动；默认策略带过去；可重入；新目录不能是旧目录，也不能沿用旧密钥。
func TestInitNext(t *testing.T) {
	f := newFixture(t)
	if err := admin.SetDefaultPolicy(f.dir, "closed"); err != nil {
		t.Fatal(err)
	}
	f.approve("a", "10.77.0.5")
	oldTrust, err := os.ReadFile(filepath.Join(f.dir, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	prev, next, err := admin.InitNext(ctx, f.dir, dir, secret, kdf, nil)
	if err != nil {
		t.Fatal(err)
	}
	if next.NetworkID != prev.NetworkID || next.Overlay != prev.Overlay || next.Generation != prev.Generation+1 || next.Generation != 2 {
		t.Fatalf("新世代 %s/%s/%d，旧 %s/%s/%d", next.NetworkID, next.Overlay, next.Generation, prev.NetworkID, prev.Overlay, prev.Generation)
	}
	for _, k := range [][]byte{next.IssuerKey, next.PolicyKey, next.FreshnessKey} {
		for _, o := range [][]byte{prev.IssuerKey, prev.PolicyKey, prev.FreshnessKey} {
			if bytes.Equal(k, o) {
				t.Fatal("新世代沿用了旧的角色密钥")
			}
		}
	}
	if next.CACertPEM == prev.CACertPEM || next.Fingerprint() == prev.Fingerprint() {
		t.Fatal("根证书或信任根指纹没有变")
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "default-policy")); strings.TrimSpace(string(raw)) != "closed" {
		t.Errorf("默认策略没带过去: %q", raw)
	}
	if now, _ := os.ReadFile(filepath.Join(f.dir, "trust.json")); !bytes.Equal(now, oldTrust) {
		t.Error("旧目录的信任根被改了")
	}
	// 新管理端的登记簿从空开始；旧世代签的绑定在新世代验不过。
	adm, err := admin.Open(ctx, dir, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer adm.Close()
	if ds, err := adm.Devices(ctx); err != nil || len(ds) != 0 {
		t.Fatalf("新世代的登记簿不空: %+v %v", ds, err)
	}
	if _, again, err := admin.InitNext(ctx, f.dir, dir, secret, kdf, nil); err != nil || again.Fingerprint() != next.Fingerprint() {
		t.Fatalf("重入: %v", err)
	}
	if _, _, err := admin.InitNext(ctx, f.dir, f.dir, secret, kdf, nil); !errors.Is(err, admin.ErrSameDir) {
		t.Errorf("新旧同一目录: %v", err)
	}
	// 拿第 2 世代的目录当 --from 建到已是第 2 世代的目录：不是它的下一世代。
	if _, _, err := admin.InitNext(ctx, dir, dir+"-x", secret, kdf, nil); err != nil {
		t.Fatalf("第 3 世代: %v", err)
	}
	if _, _, err := admin.InitNext(ctx, dir+"-x", dir, secret, kdf, nil); err == nil {
		t.Error("在已是第 2 世代的目录里建第 4 世代")
	}
	// 把旧目录的密钥文件拷进新目录（没有信任根）：拒绝沿用。
	cp := t.TempDir()
	for _, n := range []string{"issuer.key", "policy.key", "freshness.key"} {
		raw, err := os.ReadFile(filepath.Join(f.dir, n))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cp, n), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := admin.InitNext(ctx, f.dir, cp, secret, kdf, nil); err == nil {
		t.Error("沿用旧密钥建了新世代")
	}
	if _, err := os.Stat(filepath.Join(cp, "trust.json")); err == nil {
		t.Error("拒绝后仍写出了信任根")
	}
}

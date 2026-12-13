package admin_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/core"
)

// 撤销不可逆（ID-04、T10）：本机登记簿里已撤销、而签名器还没提交进任何状态的设备，核对时不得因为
// 证据（撤销之前的一组）把它改回活跃；核对后签出的撤销名单必须有它。
func TestReconcileKeepsLocalRevocation(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	f.sign(admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22})
	sg := f.signer(0)
	latest, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ev := evidence(t, sg, &latest.Bundle) // 签名器最后提交的一组：乙还是成员
	// 管理员撤销乙；签名器停着，没有提交这一版。此时做备份。
	if err := f.adm.Revoke(ctx, b); err != nil {
		t.Fatal(err)
	}
	files := f.backup()

	_, ra := f.restore(files, true)
	r, err := ra.Reconcile(ctx, []admin.Evidence{{Source: "最新提交记录", File: ev, Current: true}}, 0)
	if err != nil {
		t.Fatalf("核对: %v（%+v）", err, r)
	}
	if r.Active != 1 || r.Revoked != 1 || !slices.Equal(r.KeptRevoked, []string{b}) {
		t.Errorf("核对结果: %+v", r)
	}
	devs, err := ra.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		if d.DeviceID == b && d.State != "revoked" {
			t.Fatalf("乙被改回 %s", d.State)
		}
	}
	st, err := ra.CurrentState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var mem core.MembershipSnapshot
	var rev core.RevocationState
	keys, net := ra.Trust.Resolver(), ra.Trust.NetworkID
	if err := core.Verify(st.Membership, net, keys, &mem); err != nil {
		t.Fatal(err)
	}
	if err := core.Verify(st.Revocation, net, keys, &rev); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(memberIDs(mem), []string{a}) {
		t.Errorf("核对后的成员: %v", memberIDs(mem))
	}
	if !slices.Contains(rev.RevokedDeviceIDs, b) || len(rev.RevokedCertFingerprints) != 1 {
		t.Errorf("核对后的撤销名单没有乙: %+v", rev)
	}
}

// POL-03、T30：备份之后新建又删除的规则，核对之后再建，授权世代不得回到 1（端点上旧的本地同意不能复活）。
func TestReconcileGenerationFloorForUnseenRules(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	keep := admin.PolicyRule{Src: b, Dst: a, Proto: "tcp", Port: 443}
	f.sign(keep)
	sg := f.signer(0)
	if _, err := sg.Issue(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	files := f.backup()

	// 备份之后：新建规则 R（世代 1，端点据此批准），随后删除。
	rule := admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22}
	if g := gen(t, f.sign(keep, rule), a, b, "tcp", 22); g != 1 {
		t.Fatalf("新建时世代 %d", g)
	}
	f.sign(keep)
	latest, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ev := evidence(t, sg, &latest.Bundle)

	_, ra := f.restore(files, true)
	if r, err := ra.Reconcile(ctx, []admin.Evidence{{Source: "网关", File: ev, Current: true}}, 0); err != nil {
		t.Fatalf("核对: %v（%+v）", err, r)
	}
	raw, _, err := ra.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{keep, rule}})
	if err != nil {
		t.Fatal(err)
	}
	var p core.PolicySnapshot
	if err := core.Verify(raw, ra.Trust.NetworkID, ra.Trust.Resolver(), &p); err != nil {
		t.Fatal(err)
	}
	if g := gen(t, p, a, b, "tcp", 22); g <= 1 {
		t.Errorf("核对后重建的规则授权世代为 %d：旧的本地同意会复活", g)
	}
	// 之后再建别的新规则同样不低于下限；已有规则的世代不变。
	if g := gen(t, p, b, a, "tcp", 443); g != 1 {
		t.Errorf("基准里的规则世代变成 %d", g)
	}
}

// 默认策略文件读不出（不是不存在）时不得按 open 处理：打不开管理端。
func TestOpenFailsWhenDefaultPolicyUnreadable(t *testing.T) {
	f := newFixture(t)
	p := filepath.Join(f.dir, "default-policy")
	os.Remove(p)
	if err := os.Mkdir(p, 0o700); err != nil { // 目录：存在但读不出
		t.Fatal(err)
	}
	if a, err := admin.Open(ctx, f.dir, secret, nil); err == nil {
		a.Close()
		t.Fatal("默认策略文件读不出时仍打开了管理端")
	}
	os.Remove(p)
	a, err := admin.Open(ctx, f.dir, secret, nil)
	if err != nil {
		t.Fatalf("文件不存在时应照常打开: %v", err)
	}
	a.Close()
}

// 按设备编号写的规则不受别的设备显示名的影响；策略文件尾部不许有多余内容。
func TestPolicyResolveByIDFirstAndStrictTail(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	c := f.approve("丙", "10.77.0.4").DeviceID
	if _, err := f.adm.Rename(ctx, c, a); err != nil { // 丙改名为甲的设备编号
		t.Skipf("名称规则不允许取成设备编号的样子：%v", err)
	}
	p := f.sign(admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22})
	if gen(t, p, a, b, "tcp", 22) == 0 {
		t.Error("按编号写的规则没有解析到甲")
	}
	for _, in := range []string{`{"rules":[]} }`, `{"rules":[]}{"rules":[]}`, `{"rules":[]}]`} {
		if _, err := admin.ParsePolicyFile([]byte(in)); !errors.Is(err, admin.ErrPolicy) {
			t.Errorf("%q: %v", in, err)
		}
	}
	if _, err := admin.ParsePolicyFile([]byte("{\"rules\":[]}\n")); err != nil {
		t.Errorf("尾部换行: %v", err)
	}
}

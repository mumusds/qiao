package admin_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/keystore"
)

// 签发端从备份恢复后的恢复模式与按证据核对（internal/admin/reconcile.go；T10、T13、POL-03、ADR 0020）。

// backup 按 qiao-admin backup 的做法取一份备份：登记簿的一致快照加目录里其他文件。
func (f *fixture) backup() []keystore.BackupFile {
	f.t.Helper()
	files, _, err := keystore.ReadDirFiles(f.dir, admin.BackupSkip)
	if err != nil {
		f.t.Fatal(err)
	}
	snap := filepath.Join(f.t.TempDir(), admin.FileDB)
	if _, err := admin.Snapshot(ctx, f.dir, snap); err != nil {
		f.t.Fatal(err)
	}
	data, err := os.ReadFile(snap)
	if err != nil {
		f.t.Fatal(err)
	}
	files = append(files, keystore.BackupFile{Name: admin.FileDB, Mode: 0o600, Data: data})
	return files
}

// restore 按 qiao-admin restore 的做法把备份写进新目录；recover 为真时置恢复模式。返回打开的签发端。
func (f *fixture) restore(files []keystore.BackupFile, recover bool) (string, *admin.Admin) {
	f.t.Helper()
	dir := filepath.Join(f.t.TempDir(), "restored")
	if err := keystore.WriteDirFiles(dir, files); err != nil {
		f.t.Fatal(err)
	}
	if recover {
		if _, err := admin.EnterRecovery(ctx, dir, f.now, f.now.Add(-time.Hour)); err != nil {
			f.t.Fatal(err)
		}
	}
	a, err := admin.Open(ctx, dir, secret, func() time.Time { return f.now })
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { a.Close() })
	return dir, a
}

// evidence 按网关导出的样子组一份证据：一组状态对象与签发端登记的全部设备。
func evidence(t *testing.T, sg *admin.Signer, b *freshness.Bundle) *checkpoint.File {
	t.Helper()
	bindings, certs, names, err := sg.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return &checkpoint.File{Version: 1, NetworkID: sg.Trust.NetworkID, Generation: sg.Trust.Generation, CreatedAt: time.Now().Unix(),
		Proof: b.Proof, Policy: b.Policy, Membership: b.Membership, Revocation: b.Revocation, Bindings: bindings, Certs: certs, Names: names}
}

func TestReconcileRebuildsFromEvidence(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	f.sign(admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22})
	sg := f.signer(0)
	if _, err := sg.Issue(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	files := f.backup()

	// 备份之后真实的签发端继续前进：新设备丙、撤销乙、甲续证并改名、新规则甲→丙。
	f.now = f.now.Add(time.Minute)
	c := f.approve("丙", "10.77.0.4").DeviceID
	midB, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	mid := evidence(t, sg, &midB.Bundle) // 备份之后、撤销乙之前的一份（例如当天的独立检查点）
	if err := f.adm.Revoke(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, err := f.adm.Renew(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := f.adm.Rename(ctx, a, "甲二"); err != nil {
		t.Fatal(err)
	}
	pol := f.sign(admin.PolicyRule{Src: a, Dst: c, Proto: "tcp", Port: 80})
	genAC := gen(t, pol, a, c, "tcp", 80)
	latest, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// 一台端点见过最新的一组：之后的证明对它不能是回退，也不能是同号异内容。
	endpoint := f.verifier(freshness.HighWater{}, 0)
	seen, err := endpoint.Accept(latest.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	ev := evidence(t, sg, &latest.Bundle)

	// 用旧备份恢复：恢复模式里签署、批准、撤销、发布与签发全部拒绝。
	rdir, ra := f.restore(files, true)
	if rec, err := ra.Recovery(ctx); err != nil || !rec.Active {
		t.Fatalf("恢复后不在恢复模式: %v", err)
	}
	if err := ra.Revoke(ctx, a); !errors.Is(err, admin.ErrRecovering) {
		t.Errorf("恢复模式里撤销: %v", err)
	}
	if _, _, err := ra.SignPolicy(ctx, &admin.PolicyFile{}); !errors.Is(err, admin.ErrRecovering) {
		t.Errorf("恢复模式里签策略: %v", err)
	}
	if _, err := ra.Renew(ctx, a); !errors.Is(err, admin.ErrRecovering) {
		t.Errorf("恢复模式里续证: %v", err)
	}
	rsg, err := admin.OpenSigner(ctx, rdir, secret, func() time.Time { return f.now }, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer rsg.Close()
	if _, err := rsg.Issue(ctx, time.Minute); !errors.Is(err, admin.ErrRecovering) {
		t.Fatalf("恢复模式里签发证明: %v", err)
	}

	// 只有撤销之前的一份检查点、没有最新确认记录：不能证明完整，保持恢复模式（否则乙的撤销会复活）。
	if r, err := ra.Reconcile(ctx, []admin.Evidence{{Source: "检查点", File: mid}}, 0); !errors.Is(err, admin.ErrNotCurrent) {
		t.Fatalf("没有最新确认记录: %v %+v", err, r)
	}
	if rec, _ := ra.Recovery(ctx); !rec.Active {
		t.Fatal("没有最新确认记录时解除了恢复模式")
	}
	r, err := ra.Reconcile(ctx, []admin.Evidence{{Source: "检查点", File: mid}, {Source: "网关", File: ev, Current: true}}, 0)
	if err != nil {
		t.Fatalf("核对: %v（%+v）", err, r)
	}
	if r.Base != "网关" || r.BaseSeq != seen.Proof.Sequence || r.Active != 2 || r.Revoked != 1 || r.Added != 1 || r.Updated != 1 {
		t.Errorf("核对结果: %+v", r)
	}
	if r.NewSeq != seen.Proof.Sequence+admin.DefaultReconcileMargin {
		t.Errorf("新序号 %d，基准 %d", r.NewSeq, seen.Proof.Sequence)
	}
	if rec, _ := ra.Recovery(ctx); rec.Active {
		t.Error("核对后仍在恢复模式")
	}

	// 核对之前打开的签名器内存里是旧序号：不能接着签。
	if _, err := rsg.Issue(ctx, time.Minute); !errors.Is(err, admin.ErrSignerStale) {
		t.Errorf("核对前打开的签名器: %v", err)
	}
	// 重新打开的签名器签出的一组，见过最新状态的端点照常接受：序号与三个版本都更高，不是回退也不是分叉。
	sg2 := f.signerAt(rdir)
	nb, err := sg2.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatalf("核对后签发: %v", err)
	}
	st, err := endpoint.Accept(nb.Bundle)
	if err != nil {
		t.Fatalf("见过最新状态的端点不接受核对后的一组: %v", err)
	}
	if st.Proof.Sequence != r.NewSeq || st.Policy.Version != seen.Policy.Version+admin.DefaultReconcileMargin ||
		st.Membership.Version != seen.Membership.Version+admin.DefaultReconcileMargin || st.Revocation.Version != seen.Revocation.Version+admin.DefaultReconcileMargin {
		t.Errorf("核对后的版本: 序号 %d 策略 %d 成员 %d 撤销 %d", st.Proof.Sequence, st.Policy.Version, st.Membership.Version, st.Revocation.Version)
	}
	// 撤销没有复活；新设备、续证、改名都在；授权世代保留。
	if !slices.Contains(st.Revocation.RevokedDeviceIDs, b) {
		t.Error("乙的撤销在核对后复活")
	}
	if got := sorted(memberIDs(st.Membership)...); !slices.Equal(got, sorted(a, c)) {
		t.Errorf("成员 %v", got)
	}
	if g := gen(t, st.Policy, a, c, "tcp", 80); g != genAC {
		t.Errorf("甲→丙的授权世代 %d，原为 %d", g, genAC)
	}
	devs, err := ra.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		switch d.DeviceID {
		case a:
			if d.Name != "甲二" || d.BindingVersion < 2 || d.State != "active" {
				t.Errorf("甲: %+v", d)
			}
		case b:
			if d.State != "revoked" {
				t.Errorf("乙: %+v", d)
			}
		case c:
			if d.Name != "丙" || d.State != "active" {
				t.Errorf("丙: %+v", d)
			}
		}
	}
	// 核对之后照常工作：续证、撤销都能做，签名器跟得上。
	if _, err := ra.Renew(ctx, c); err != nil {
		t.Errorf("核对后续证: %v", err)
	}
	if err := ra.Revoke(ctx, c); err != nil {
		t.Errorf("核对后撤销: %v", err)
	}
	nb2, err := sg2.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.Accept(nb2.Bundle); err != nil {
		t.Errorf("核对后再变化: %v", err)
	}
	// 再核对一次：已不在恢复模式。
	if _, err := ra.Reconcile(ctx, []admin.Evidence{{Source: "网关", File: ev, Current: true}}, 0); !errors.Is(err, admin.ErrNotRecovering) {
		t.Errorf("不在恢复模式时核对: %v", err)
	}
}

func (f *fixture) signerAt(dir string) *admin.Signer {
	f.t.Helper()
	sg, err := admin.OpenSigner(ctx, dir, secret, func() time.Time { return f.now }, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { sg.Close() })
	return sg
}

func TestReconcileKeepsRecoveryWithoutEvidence(t *testing.T) {
	f := newFixture(t)
	a := f.approve("甲", "10.77.0.2").DeviceID
	sg := f.signer(0)
	if _, err := sg.Issue(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	files := f.backup()
	c := f.approve("丙", "10.77.0.4").DeviceID
	latest, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, ra := f.restore(files, true)

	// 没有任何证据、证据验不过：保持恢复模式。
	if _, err := ra.Reconcile(ctx, nil, 0); !errors.Is(err, admin.ErrNoEvidence) {
		t.Errorf("没有证据: %v", err)
	}
	bad := evidence(t, sg, &latest.Bundle)
	bad.Proof = append([]byte{}, bad.Proof...)
	bad.Proof[len(bad.Proof)-1] ^= 1
	r, err := ra.Reconcile(ctx, []admin.Evidence{{Source: "改过的", File: bad, Current: true}}, 0)
	if !errors.Is(err, admin.ErrNoEvidence) || !slices.Equal(r.Rejected, []string{"改过的"}) {
		t.Errorf("验不过的证据: %v %+v", err, r)
	}
	// 只有状态、没有丙的绑定：证据不全，保持恢复模式，报出缺的设备。
	thin := evidence(t, sg, &latest.Bundle)
	thin.Bindings, thin.Certs, thin.Names = nil, nil, nil
	r, err = ra.Reconcile(ctx, []admin.Evidence{{Source: "最新提交记录", File: thin, Current: true}}, 0)
	if !errors.Is(err, admin.ErrEvidenceMissing) || !slices.Equal(r.Missing, []string{c}) {
		t.Errorf("缺绑定: %v %+v", err, r)
	}
	if rec, _ := ra.Recovery(ctx); !rec.Active {
		t.Error("证据不全时解除了恢复模式")
	}
	if _, err := ra.Renew(ctx, a); !errors.Is(err, admin.ErrRecovering) {
		t.Errorf("证据不全后续证: %v", err)
	}
	// 补上丙的绑定（例如在丙上 qiaoctl export-state）：核对通过。
	full := evidence(t, sg, &latest.Bundle)
	only := &checkpoint.File{Version: 1, NetworkID: full.NetworkID, Generation: full.Generation}
	for _, raw := range full.Bindings {
		var bd core.DeviceBinding
		if err := core.Verify(raw, f.adm.Trust.NetworkID, f.adm.Trust.Resolver(), &bd); err == nil && bd.DeviceID == c {
			only.Bindings = append(only.Bindings, raw)
		}
	}
	if r, err := ra.Reconcile(ctx, []admin.Evidence{{Source: "最新提交记录", File: thin, Current: true}, {Source: "丙", File: only}}, 0); err != nil || r.Added != 1 {
		t.Errorf("补齐证据后: %v %+v", err, r)
	}
}

func TestReconcileRejectsForkedEvidence(t *testing.T) {
	f := newFixture(t)
	f.approve("甲", "10.77.0.2")
	sg := f.signer(0)
	if _, err := sg.Issue(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	files := f.backup()
	f.approve("乙", "10.77.0.3")
	one, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// 另一份副本不经恢复模式接着签（误操作）：同一序号、不同内容。
	odir, other := f.restore(files, false)
	f.approveOn(other, "丁", "10.77.0.9")
	osg := f.signerAt(odir)
	two, err := osg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var p1, p2 core.FreshnessProof
	core.Verify(one.Proof, f.adm.Trust.NetworkID, f.adm.Trust.Resolver(), &p1)
	core.Verify(two.Proof, f.adm.Trust.NetworkID, f.adm.Trust.Resolver(), &p2)
	if p1.Sequence != p2.Sequence || bytes.Equal(p1.Membership.Digest, p2.Membership.Digest) {
		t.Fatalf("没有造出分叉: %d %d", p1.Sequence, p2.Sequence)
	}
	_, ra := f.restore(files, true)
	_, err = ra.Reconcile(ctx, []admin.Evidence{{Source: "网关", File: evidence(t, sg, &one.Bundle), Current: true}, {Source: "副本", File: evidence(t, osg, &two.Bundle)}}, 0)
	if !errors.Is(err, admin.ErrEvidenceFork) {
		t.Errorf("分叉的证据: %v", err)
	}
	// 副本那边的端点导出（策略视图）与全网的一组同序号不同状态：同样是分叉。
	_, err = ra.Reconcile(ctx, []admin.Evidence{{Source: "网关", File: evidence(t, sg, &one.Bundle), Current: true}, {Source: "副本端点", File: viewEvidence(t, osg, two, two.Views[0].DeviceID)}}, 0)
	if !errors.Is(err, admin.ErrEvidenceFork) {
		t.Errorf("视图与全网的一组分叉: %v", err)
	}
	if rec, _ := ra.Recovery(ctx); !rec.Active {
		t.Error("分叉时解除了恢复模式")
	}
}

// viewEvidence 按端点 qiaoctl export-state 的样子组一份证据：这台设备的证明与策略视图，和登记的全部设备。
func viewEvidence(t *testing.T, sg *admin.Signer, is *admin.IssuedState, device string) *checkpoint.File {
	t.Helper()
	f := evidence(t, sg, &is.Bundle)
	for _, vp := range is.Views {
		if vp.DeviceID == device {
			f.Proof, f.Policy = vp.Proof, vp.Policy
			return f
		}
	}
	t.Fatalf("没有 %s 的视图", device)
	return nil
}

// 端点导出（策略视图）作为证据（ADR 0026）：同序号时与全网的一组可比、可用；序号最高的只有视图时缺全网策略原文，
// 保持恢复模式，给出更新的全网证据后通过。
func TestReconcileWithEndpointViews(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	f.sign(admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22})
	sg := f.signer(0)
	if _, err := sg.Issue(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	files := f.backup()
	f.approve("丙", "10.77.0.4")
	latest, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 同一序号：全网的一组与甲的视图状态相同，不算分叉；基准取全网的一组。
	_, ra := f.restore(files, true)
	r, err := ra.Reconcile(ctx, []admin.Evidence{{Source: "甲", File: viewEvidence(t, sg, latest, a)}, {Source: "网关", File: evidence(t, sg, &latest.Bundle), Current: true}}, 0)
	if err != nil || r.Base != "网关" || !slices.Equal(r.Used, []string{"甲", "网关"}) {
		t.Fatalf("视图与全网同序号: %v %+v", err, r)
	}

	// 2. 序号最高的只有视图（网关给的是旧一组）：缺全网策略原文，保持恢复模式。
	f.approve("丁", "10.77.0.5")
	newer, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, rb := f.restore(files, true)
	stale := admin.Evidence{Source: "网关", File: evidence(t, sg, &latest.Bundle), Current: true}
	if r, err := rb.Reconcile(ctx, []admin.Evidence{stale, {Source: "甲", File: viewEvidence(t, sg, newer, a)}}, 0); !errors.Is(err, admin.ErrNoFullPolicy) {
		t.Fatalf("只有视图是最新的: %v %+v", err, r)
	}
	if rec, _ := rb.Recovery(ctx); !rec.Active {
		t.Fatal("缺全网策略原文时解除了恢复模式")
	}
	// 补上最新提交记录（全网的一组）：通过，基准是它。
	r, err = rb.Reconcile(ctx, []admin.Evidence{stale, {Source: "甲", File: viewEvidence(t, sg, newer, a)},
		{Source: "最新提交记录", File: evidence(t, sg, &newer.Bundle), Current: true}}, 0)
	if err != nil || r.Base != "最新提交记录" || r.BaseSeq != r.NewSeq-admin.DefaultReconcileMargin {
		t.Fatalf("补上全网证据后: %v %+v", err, r)
	}
}

// 网关报告回退或分叉时签名器置恢复模式：批准、撤销与签发一并停下。
func TestSignerHalt(t *testing.T) {
	f := newFixture(t)
	a := f.approve("甲", "10.77.0.2").DeviceID
	sg := f.signer(0)
	if _, err := sg.Issue(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := sg.Halt(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.adm.Revoke(ctx, a); !errors.Is(err, admin.ErrRecovering) {
		t.Errorf("停下后撤销: %v", err)
	}
	if _, err := sg.Issue(ctx, time.Minute); !errors.Is(err, admin.ErrRecovering) {
		t.Errorf("停下后签发: %v", err)
	}
	rec, err := f.adm.Recovery(ctx)
	if err != nil || !rec.Active || rec.StateSeq != 1 {
		t.Errorf("恢复模式记录: %+v %v", rec, err)
	}
}

// 两个签名器用同一目录：落后的那个停下，不签出回退的证明。
func TestSignerStaleWhenAnotherCommitted(t *testing.T) {
	f := newFixture(t)
	f.approve("甲", "10.77.0.2")
	one, two := f.signer(0), f.signer(0)
	if _, err := one.Issue(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := two.Issue(ctx, time.Minute); !errors.Is(err, admin.ErrSignerStale) {
		t.Errorf("落后的签名器: %v", err)
	}
	if _, err := one.Issue(ctx, time.Minute); err != nil {
		t.Errorf("先提交的签名器: %v", err)
	}
}

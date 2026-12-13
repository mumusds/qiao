package checkpoint_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
)

// 最新提交记录（ADR 0020）：签名器每提交一组新状态先写它；已有记录更新或同号异内容时不得覆盖。

func TestLatestRecord(t *testing.T) {
	ctx := context.Background()
	secret := []byte("unlock-for-tests")
	dir := t.TempDir()
	if _, err := admin.Init(ctx, dir, netip.MustParsePrefix("10.77.0.0/24"), secret, keystore.KDFParams{Time: 1, MemKiB: 19 << 10, Threads: 1}, nil); err != nil {
		t.Fatal(err)
	}
	adm, err := admin.Open(ctx, dir, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer adm.Close()
	auth, _ := keystore.Generate(core.PurposeDeviceAuth)
	audit, _ := keystore.Generate(core.PurposeDeviceAudit)
	tun, _ := keystore.GenerateTunnel()
	req, err := core.Sign(auth, core.EnrollmentRequest{NetworkID: adm.Trust.NetworkID, Challenge: core.EnrollChallenge("x"), RequestedName: "甲",
		TunnelPublicKey: tun.Public(), AuthPublicKey: auth.Public(), AuditPublicKey: audit.Public(), CreatedAt: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adm.Approve(ctx, req, "10.77.0.2", core.KeyFingerprint(auth.Public())); err != nil {
		t.Fatal(err)
	}
	sg, err := admin.OpenSigner(ctx, dir, secret, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sg.Close()
	b, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var p core.FreshnessProof
	if err := core.Verify(b.Proof, adm.Trust.NetworkID, adm.Trust.Resolver(), &p); err != nil {
		t.Fatal(err)
	}

	cp := filepath.Join(t.TempDir(), "cp")
	if _, err := checkpoint.CheckLatest(cp, adm.Trust, p); err != nil {
		t.Fatalf("没有记录时: %v", err)
	}
	f := &checkpoint.File{Version: 1, Kind: checkpoint.KindLatest, NetworkID: adm.Trust.NetworkID, Generation: adm.Trust.Generation,
		Proof: b.Proof, Policy: b.Policy, Membership: b.Membership, Revocation: b.Revocation}
	path, err := checkpoint.WriteLatest(cp, f)
	if err != nil || filepath.Base(path) != checkpoint.LatestName {
		t.Fatalf("写记录: %v %s", err, path)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("记录的权限: %v", err)
	}
	if got, err := checkpoint.List(cp); err != nil || len(got) != 0 {
		t.Errorf("最新提交记录不该算作每日检查点: %v", got)
	}
	if _, err := checkpoint.CheckLatest(cp, adm.Trust, p); err != nil {
		t.Errorf("同一组: %v", err)
	}
	next := p
	next.Sequence++
	if _, err := checkpoint.CheckLatest(cp, adm.Trust, next); err != nil {
		t.Errorf("更新的一组: %v", err)
	}
	older := p
	older.Sequence--
	if _, err := checkpoint.CheckLatest(cp, adm.Trust, older); !errors.Is(err, checkpoint.ErrAhead) {
		t.Errorf("更旧的一组: %v", err)
	}
	fork := p
	fork.Membership.Version++
	if _, err := checkpoint.CheckLatest(cp, adm.Trust, fork); !errors.Is(err, checkpoint.ErrAhead) {
		t.Errorf("同号异内容: %v", err)
	}
	// 验不过的记录不能当证据，覆盖无妨。
	if err := os.WriteFile(path, []byte(`{"version":1,"proof":"AAAA"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bad, err := checkpoint.CheckLatest(cp, adm.Trust, older)
	if err != nil || bad != path+checkpoint.BadSuffix {
		t.Errorf("坏记录: %v %q", err, bad)
	}
	if _, err := os.Stat(bad); err != nil {
		t.Errorf("坏记录没有留存: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("坏记录没有挪开: %v", err)
	}
	// 记录在而读不出（这里用目录顶替；权限、I/O 错误同理）：不是“没有记录”，不得放行。
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := checkpoint.CheckLatest(cp, adm.Trust, p); err == nil || errors.Is(err, checkpoint.ErrAhead) {
		t.Errorf("读不出的记录被放行: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("读不出的记录不该被动: %v", err)
	}
}

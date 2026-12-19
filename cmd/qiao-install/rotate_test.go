package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/conf"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// 信任世代轮换的本机一步（ADR 0022 第 3、4 条）。

var (
	ctx = context.Background()
	kdf = keystore.KDFParams{Time: 1, MemKiB: 19 << 10, Threads: 1}
)

// trusts 建一个网络的第 1、2 世代，再建一个别的网络；返回三份信任根文件的路径与内容。
func trusts(t *testing.T) (g1, g2, other string, t1, t2, to *core.TrustBundle) {
	t.Helper()
	base := t.TempDir()
	secret := []byte("unlock-for-tests")
	ov := netip.MustParsePrefix("10.77.0.0/24")
	var err error
	if t1, err = admin.Init(ctx, filepath.Join(base, "a1"), ov, secret, kdf, nil); err != nil {
		t.Fatal(err)
	}
	if _, t2, err = admin.InitNext(ctx, filepath.Join(base, "a1"), filepath.Join(base, "a2"), secret, kdf, nil); err != nil {
		t.Fatal(err)
	}
	if to, err = admin.Init(ctx, filepath.Join(base, "o"), ov, secret, kdf, nil); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(base, "a1", "trust.json"), filepath.Join(base, "a2", "trust.json"), filepath.Join(base, "o", "trust.json"), t1, t2, to
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, path, table string) int {
	t.Helper()
	db, err := store.Open(ctx, path, gwsync.Migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.View(ctx, func(tx *sql.Tx) error { return tx.QueryRow(`select count(*) from ` + table).Scan(&n) }); err != nil {
		t.Fatal(err)
	}
	return n
}

// gatewayDir 建一个第 1 世代网关的状态目录：库里有一个账号、两个恢复码、恢复凭据和一个网页会话。
func gatewayDir(t *testing.T, g1 string) string {
	t.Helper()
	dir := t.TempDir()
	copyFile(t, g1, filepath.Join(dir, conf.FileTrust))
	db, err := store.Open(ctx, filepath.Join(dir, conf.FileDB), gwsync.Migrations)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`insert into accounts(email, role, totp_state, totp_seed, created_at, updated_at) values('ops@corp.example', 'admin', 2, x'0102', 1, 1)`,
			`insert into recovery_codes(account_id, code_mac) values(1, x'aa'), (1, x'bb')`,
			`insert into recovery_credential(id, mac, created_at) values(1, x'cc', 1)`,
			`insert into web_sessions(id, account_id, stage, csrf, created_at, last_seen_at, max_until) values(x'dd', 1, 'full', 'c', 1, 1, 9999999999)`,
		} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{conf.FileBootstrap, "control-tls.key", "control-tls.crt", conf.FileTunnelKey, conf.FileTunnelPub, conf.FileTunnelCrt,
		conf.FileWebKey, conf.FileSMTPCred, "unlock.local", conf.FileConfig} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRotateGateway(t *testing.T) {
	g1, g2, other, t1, t2, to := trusts(t)
	dir := gatewayDir(t, g1)
	cfg := &conf.Config{Listen: "127.0.0.1:1"}
	before := func() {
		t.Helper()
		if data, _ := os.ReadFile(filepath.Join(dir, conf.FileTrust)); !strings.Contains(string(data), t1.NetworkID) || count(t, filepath.Join(dir, conf.FileDB), "web_sessions") != 1 {
			t.Fatal("拒绝时网关目录被改了")
		}
		if _, err := os.Stat(filepath.Join(dir, "archive")); err == nil {
			t.Fatal("拒绝时建了归档")
		}
	}
	// 指纹不符、别的网络、不高于现有世代、网关在运行：都在动文件之前拒绝。
	for _, c := range []struct{ path, fp, want string }{
		{g2, t1.Fingerprint(), "指纹"},
		{other, to.Fingerprint(), "另一个网络"},
		{g1, t1.Fingerprint(), ""}, // 同一世代：当作已轮换，什么都不做
	} {
		arch, _, err := rotateGateway(ctx, dir, cfg, c.path, c.fp)
		if c.want == "" {
			if err != nil || arch != "" {
				t.Errorf("同一世代重跑: %q %v", arch, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.want, err)
		}
		before()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := rotateGateway(ctx, dir, &conf.Config{Listen: ln.Addr().String()}, g2, t2.Fingerprint()); err == nil || !strings.Contains(err.Error(), "还在运行") {
		t.Errorf("网关在运行: %v", err)
	}
	ln.Close()
	before()

	arch, nt, err := rotateGateway(ctx, dir, cfg, g2, t2.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}
	if nt.Generation != 2 || !strings.Contains(arch, filepath.Join("archive", "gen-1-")) {
		t.Fatalf("世代 %d，归档 %s", nt.Generation, arch)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, conf.FileTrust)); !strings.Contains(string(data), `"generation": 2`) {
		t.Fatal("信任根没有换成第 2 世代")
	}
	for _, f := range []string{conf.FileTrust, conf.FileBootstrap, "control-tls.key", "control-tls.crt", conf.FileTunnelKey, conf.FileTunnelPub, conf.FileTunnelCrt, conf.FileDB} {
		if _, err := os.Stat(filepath.Join(arch, f)); err != nil {
			t.Errorf("%s 没有归档: %v", f, err)
		}
	}
	for _, f := range []string{conf.FileBootstrap, "control-tls.key", conf.FileTunnelKey, conf.FileTunnelCrt} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s 还留在网关目录里", f)
		}
	}
	for _, f := range []string{conf.FileWebKey, conf.FileSMTPCred, "unlock.local", conf.FileConfig} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s 不该动: %v", f, err)
		}
	}
	db := filepath.Join(dir, conf.FileDB)
	if count(t, db, "accounts") != 1 || count(t, db, "recovery_codes") != 2 || count(t, db, "recovery_credential") != 1 {
		t.Error("网页账号没有原样迁入")
	}
	if count(t, db, "web_sessions") != 0 || count(t, db, "enrollments") != 0 {
		t.Error("会话或登记被带进了新库")
	}
	if count(t, db, "web_ops") != 1 || count(t, filepath.Join(arch, conf.FileDB), "web_sessions") != 1 {
		t.Error("操作记录或归档的旧库不对")
	}
	// 换完再跑一次：已在第 2 世代，什么都不做。
	if again, _, err := rotateGateway(ctx, dir, cfg, g2, t2.Fingerprint()); err != nil || again != "" {
		t.Fatalf("重跑: %q %v", again, err)
	}
	// 拿第 1 世代的信任根往回轮换：拒绝。
	if _, _, err := rotateGateway(ctx, dir, cfg, g1, t1.Fingerprint()); err == nil || !strings.Contains(err.Error(), "不高于") {
		t.Errorf("往回轮换: %v", err)
	}
}

func bootstrapFile(t *testing.T, dir string, tr *core.TrustBundle) string {
	t.Helper()
	b := core.Bootstrap{Trust: *tr, GatewayURL: "https://203.0.113.5:8443", GatewayPin: strings.Repeat("ab", 32), GatewayTunnel: "203.0.113.5:4242"}
	data, _ := json.MarshalIndent(b, "", "  ")
	p := filepath.Join(dir, "bootstrap.json")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRejoinClient(t *testing.T) {
	_, _, _, t1, t2, to := trusts(t)
	dir := t.TempDir()
	bootstrapFile(t, dir, t1)
	for _, f := range []string{"state.json", "auth.key", "tunnel.key", "binding.cbor", "endpoint.db", "unlock.local"} {
		data := f
		if f == "state.json" {
			data = `{"phase":"enrolled","network_id":"` + t1.NetworkID + `","name":"node-a","device_id":"dev-1"}`
		}
		if err := os.WriteFile(filepath.Join(dir, f), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	newBoot := func(tr *core.TrustBundle) *core.Bootstrap {
		b, err := core.ParseBootstrap(mustRead(t, bootstrapFile(t, t.TempDir(), tr)))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range []struct {
		b        *core.Bootstrap
		fp, want string
	}{
		{newBoot(t2), t1.Fingerprint(), "指纹"},
		{newBoot(to), to.Fingerprint(), "另一个网络"},
		{newBoot(t1), t2.Fingerprint(), "指纹"},
	} {
		if _, _, err := rejoinClient(dir, c.b, c.fp); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.want, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "auth.key")); err != nil {
			t.Fatal("拒绝时动了本机密钥")
		}
	}
	// qiaod 还在运行（本机接口能连上）：拒绝。
	ln, err := net.Listen("unix", filepath.Join(dir, "qiaod.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := rejoinClient(dir, newBoot(t2), t2.Fingerprint()); err == nil || !strings.Contains(err.Error(), "还在运行") {
		t.Errorf("qiaod 在运行: %v", err)
	}
	ln.Close()
	os.Remove(filepath.Join(dir, "qiaod.sock"))

	arch, name, err := rejoinClient(dir, newBoot(t2), t2.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}
	if name != "node-a" || !strings.Contains(arch, filepath.Join("archive", "gen-1-")) {
		t.Fatalf("旧名 %q，归档 %s", name, arch)
	}
	left, _ := os.ReadDir(dir)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "archive,unlock.local" {
		t.Fatalf("状态目录里还剩 %v", names)
	}
	for _, f := range []string{"bootstrap.json", "state.json", "auth.key", "tunnel.key", "binding.cbor", "endpoint.db"} {
		if _, err := os.Stat(filepath.Join(arch, f)); err != nil {
			t.Errorf("%s 没有归档", f)
		}
	}
	// 归档之后入网没走完（新引导文件已存下、还没有 state.json）：重跑不再归档，名称取自最近的归档。
	copyFile(t, bootstrapFile(t, t.TempDir(), t2), filepath.Join(dir, "bootstrap.json"))
	if again, name, err := rejoinClient(dir, newBoot(t2), t2.Fingerprint()); err != nil || again != "" || name != "node-a" {
		t.Fatalf("重跑：归档 %q 名称 %q %v", again, name, err)
	}
	// 没有入过网的目录不能 --rejoin。
	if _, _, err := rejoinClient(t.TempDir(), newBoot(t2), t2.Fingerprint()); err == nil {
		t.Error("空目录 --rejoin 没有拒绝")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// 轮换在归档途中被打断（旧库已移进归档、新库没换上）：重跑时停下并指路，不拿空库顶替。
func TestRotateGatewayInterrupted(t *testing.T) {
	g1, g2, _, _, t2, _ := trusts(t)
	dir := gatewayDir(t, g1)
	cfg := &conf.Config{Listen: "127.0.0.1:1"}
	arch := filepath.Join(dir, "archive", "gen-1-20260101T000000Z")
	if err := os.MkdirAll(arch, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, conf.FileDB), filepath.Join(arch, conf.FileDB)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rotateGateway(ctx, dir, cfg, g2, t2.Fingerprint()); err == nil || !strings.Contains(err.Error(), "被打断") {
		t.Fatalf("旧库已归档时重跑: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, conf.FileDB)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("停下时不该新建库")
	}
	// 信任根也已归档的情形。
	if err := os.Rename(filepath.Join(dir, conf.FileTrust), filepath.Join(arch, conf.FileTrust)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rotateGateway(ctx, dir, cfg, g2, t2.Fingerprint()); err == nil || !strings.Contains(err.Error(), "被打断") {
		t.Fatalf("信任根已归档时重跑: %v", err)
	}
	// 按提示移回后能完成，账号还在。
	for _, f := range []string{conf.FileDB, conf.FileTrust} {
		if err := os.Rename(filepath.Join(arch, f), filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := rotateGateway(ctx, dir, cfg, g2, t2.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, filepath.Join(dir, conf.FileDB), "accounts"); n == 0 {
		t.Fatal("移回后轮换，网页账号没有迁入")
	}
}

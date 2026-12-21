package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/release"
)

type edKey struct{ priv ed25519.PrivateKey }

func (k edKey) Public() ed25519.PublicKey     { return k.priv.Public().(ed25519.PublicKey) }
func (k edKey) Sign(m []byte) ([]byte, error) { return ed25519.Sign(k.priv, m), nil }

// publisher 是测试里的发布者：一把根密钥、一把发布密钥，按序号签发行目录。
type publisher struct {
	t        *testing.T
	rk, lk   edKey
	raw, sig []byte
	seq      uint64
}

func newPublisher(t *testing.T) *publisher {
	_, a, _ := ed25519.GenerateKey(rand.Reader)
	_, b, _ := ed25519.GenerateKey(rand.Reader)
	p := &publisher{t: t, rk: edKey{a}, lk: edKey{b}}
	key := func(k edKey) release.Key {
		return release.Key{ID: release.KeyID(k.Public()), Public: release.AuthorizedKey(k.Public())}
	}
	r := &release.Root{Type: release.TypeRoot, Version: 1, Expires: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
		Keys: []release.Key{key(p.rk), key(p.lk)},
		Root: release.Role{Keys: []string{key(p.rk).ID}, Threshold: 1}, Release: release.Role{Keys: []string{key(p.lk).ID}, Threshold: 1}}
	p.raw, _ = release.Encode(r)
	p.sig, _ = release.Sign(p.rk, p.raw)
	return p
}

type pkgFile struct {
	name string
	mode int64
	data string
}

// dist 写一个只含 qiao-admin 包的发行目录；包里的 qiao-admin 是报出 reported 版本的脚本。
func (p *publisher) dist(version, reported string) string {
	return p.distOf("qiao-admin", version, []pkgFile{
		{"bin/qiao-admin", 0o755, "#!/bin/sh\necho \"qiao-admin " + reported + " (commit x, spec v1.5)\"\n"},
		{"systemd/qiao-signer.service", 0o644, "[Service]\n# " + version + "\n"},
	})
}

// distOf 写一个只含一个组件包的发行目录。
func (p *publisher) distOf(component, version string, files []pkgFile) string {
	t := p.t
	base := component + "_" + version + "_linux-amd64"
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range files {
		tw.WriteHeader(&tar.Header{Name: base + "/" + e.name, Mode: e.mode, Size: int64(len(e.data)), Typeflag: tar.TypeReg})
		tw.Write([]byte(e.data))
	}
	tw.Close()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(raw.Bytes())
	zw.Close()
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, release.RootsDir), 0o755)
	os.WriteFile(release.RootPath(d, 1), p.raw, 0o644)
	os.WriteFile(release.RootPath(d, 1)+release.SigSuffix, p.sig, 0o644)
	os.WriteFile(filepath.Join(d, base+".tar.gz"), gz.Bytes(), 0o644)
	sum := sha256.Sum256(gz.Bytes())
	p.seq++
	m := &release.Manifest{Type: release.TypeManifest, Version: version, Sequence: p.seq, Expires: time.Now().Add(time.Hour).UTC().Truncate(time.Second),
		MinSecure: "v1.0.0", Commit: strings.Repeat("a", 40), SourceDateEpoch: 1,
		Files: []release.File{{Name: base + ".tar.gz", Size: int64(gz.Len()), SHA256: hex.EncodeToString(sum[:]), Component: component, Platform: "linux-amd64"}}}
	mraw, _ := release.Encode(m)
	msig, _ := release.Sign(p.lk, mraw)
	os.WriteFile(filepath.Join(d, release.ManifestName), mraw, 0o644)
	os.WriteFile(filepath.Join(d, release.ManifestName+release.SigSuffix), msig, 0o644)
	return d
}

// fakeSystemctl 写一个模拟的 systemctl：状态记在 dir/state；调用都记进 dir/calls。start 时按当前单元里的标记：
// broken：把状态目录的库写成 migrated（模拟新版本迁移了数据库），然后启动失败；
// 库是 migrated 时：别的版本都打不开它（模拟旧程序拒绝模式更新的库），启动失败；
// flaky：在状态目录里记一条本机拒绝（模拟新版本运行期间本机的变化），然后启动失败，库不动。
func fakeSystemctl(t *testing.T, root, stateDir string) (string, string) {
	d := t.TempDir()
	script := `#!/bin/sh
D=` + d + `
echo "$*" >> $D/calls
case "$1" in
  stop) echo inactive > $D/state ;;
  start)
    U=` + root + `/etc/systemd/system/qiao-signer.service; S=` + stateDir + `
    if grep -q broken $U; then echo migrated > $S/state.db; echo failed > $D/state
    elif grep -q migrated $S/state.db; then echo failed > $D/state
    elif grep -q flaky $U; then echo deny >> $S/denials; echo failed > $D/state
    else echo active > $D/state; fi ;;
  is-active) s=$(cat $D/state 2>/dev/null || echo inactive); echo $s; [ "$s" = active ] ;;
  daemon-reload) ;;
esac
`
	p := filepath.Join(d, "systemctl")
	os.WriteFile(p, []byte(script), 0o755)
	os.WriteFile(filepath.Join(d, "state"), []byte("active\n"), 0o644)
	return p, d
}

func TestUpgradeAndRollback(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "admin")
	os.MkdirAll(stateDir, 0o700)
	os.WriteFile(filepath.Join(stateDir, "state.db"), []byte("v1"), 0o600)
	pub := newPublisher(t)

	// 首次安装 v1.0.0
	d1 := pub.dist("v1.0.0", "v1.0.0")
	tr, err := release.FirstTrust(pub.raw, pub.sig, release.Fingerprint(pub.raw))
	if err != nil {
		t.Fatal(err)
	}
	v1, err := tr.OpenWith(d1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := release.Install(v1, "qiao-admin", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	if err := tr.Accept(v1).Save(root); err != nil {
		t.Fatal(err)
	}
	sc, calls := fakeSystemctl(t, root, stateDir)
	u := &upgrader{root: root, stateDir: stateDir, component: "qiao-admin", info: components["qiao-admin"], svc: hostnet.Services{Systemctl: sc},
		healthTimeout: 3 * time.Second, stableFor: 200 * time.Millisecond, keep: 3}

	// 1 正常升级到 v1.1.0
	if code, err := u.run(ctx, pub.dist("v1.1.0", "v1.1.0"), "linux-amd64"); err != nil || code != 0 {
		t.Fatalf("升级：%d %v", code, err)
	}
	if release.CurrentVersion(root, "qiao-admin") != "v1.1.0" {
		t.Fatal("没有切到 v1.1.0")
	}
	if j, _ := release.LoadJournal(root, "qiao-admin"); j != nil {
		t.Fatal("成功后还留着升级日志")
	}
	if st, _ := release.LoadTrust(root); st.State.Sequence != 2 {
		t.Fatalf("高水位 %+v", st.State)
	}

	// 2 自检不过（程序报出的版本不对）：不停服务、不切换
	os.WriteFile(filepath.Join(calls, "calls"), nil, 0o644)
	if _, err := u.run(ctx, pub.dist("v1.2.0", "v1.1.9"), "linux-amd64"); err == nil || !strings.Contains(err.Error(), "自检") {
		t.Fatalf("自检不过：%v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(calls, "calls")); strings.Contains(string(b), "stop") {
		t.Fatalf("自检不过还停了服务：%s", b)
	}
	if release.CurrentVersion(root, "qiao-admin") != "v1.1.0" {
		t.Fatal("自检不过却切换了")
	}
	if _, err := os.Lstat(filepath.Join(root, release.OptDir, "qiao-admin", "releases", "v1.2.0")); !os.IsNotExist(err) {
		t.Fatalf("自检不过还留着这次解开的目录：%v", err)
	}

	// 3 健康检查不过，新版本迁移了库：旧版本在当前状态上起不来 → 恢复快照、重新启动
	d3 := pub.dist("v1.3.0-broken", "v1.3.0-broken")
	if _, err := u.run(ctx, d3, "linux-amd64"); err == nil || !strings.Contains(err.Error(), "已回退到 v1.1.0") {
		t.Fatalf("健康检查不过：%v", err)
	}
	if release.CurrentVersion(root, "qiao-admin") != "v1.1.0" {
		t.Fatal("没有切回 v1.1.0")
	}
	if b, _ := os.ReadFile(filepath.Join(stateDir, "state.db")); string(b) != "v1" {
		t.Fatalf("状态没有从快照恢复：%q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(calls, "state")); strings.TrimSpace(string(b)) != "active" {
		t.Fatal("回退后服务没有重新启动")
	}
	if st, _ := release.LoadTrust(root); st.State.Sequence != 2 {
		t.Fatalf("失败的升级不应推进高水位：%+v", st.State)
	}
	if j, _ := release.LoadJournal(root, "qiao-admin"); j != nil {
		t.Fatal("回退后还留着升级日志")
	}

	// 3b 健康检查不过，新版本没迁移、但运行期间本机有了变化：旧版本在当前状态上能起 → 不恢复快照，变化保留（T13）
	if _, err := u.run(ctx, pub.dist("v1.3.1-flaky", "v1.3.1-flaky"), "linux-amd64"); err == nil || !strings.Contains(err.Error(), "已回退到 v1.1.0") {
		t.Fatalf("健康检查不过：%v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(stateDir, "denials")); string(b) != "deny\n" {
		t.Fatalf("回退丢了新版本运行期间本机的拒绝：%q", b)
	}
	if release.CurrentVersion(root, "qiao-admin") != "v1.1.0" {
		t.Fatal("没有切回 v1.1.0")
	}

	// 中途被杀：留下“已切换”的日志，current 已是新版本
	interrupted := func(d, from, to string) {
		t.Helper()
		tr, _ := release.LoadTrust(root)
		v, err := tr.OpenWith(d, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		res, err := release.Prepare(v, "qiao-admin", "linux-amd64", root)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := release.Snapshot(root, stateDir, "qiao-admin", from, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		(&release.Journal{Component: "qiao-admin", From: from, To: to, Unit: "qiao-signer.service", WasActive: true,
			StateDir: stateDir, Snapshot: snap, Phase: release.PhaseSwitched, Started: time.Now().Unix()}).Save(root)
		release.Activate(root, res)
	}

	// 4 被杀后新版本没在运行、库已迁移：下次运行先回退，旧版本打不开迁移过的库 → 恢复快照
	d4 := pub.dist("v1.4.0", "v1.4.0")
	interrupted(d4, "v1.1.0", "v1.4.0")
	os.WriteFile(filepath.Join(stateDir, "state.db"), []byte("migrated"), 0o600)
	os.WriteFile(filepath.Join(calls, "state"), []byte("failed\n"), 0o644)
	if err := u.recoverPending(ctx); err != nil {
		t.Fatal(err)
	}
	if release.CurrentVersion(root, "qiao-admin") != "v1.1.0" {
		t.Fatal("中断恢复没有切回")
	}
	if b, _ := os.ReadFile(filepath.Join(stateDir, "state.db")); string(b) != "v1" {
		t.Fatalf("中断恢复没有恢复状态：%q", b)
	}
	// 恢复后再升级照常
	if code, err := u.run(ctx, d4, "linux-amd64"); err != nil || code != 0 {
		t.Fatalf("恢复后升级：%v", err)
	}
	if release.CurrentVersion(root, "qiao-admin") != "v1.4.0" {
		t.Fatal("恢复后升级没有切到 v1.4.0")
	}

	// 4b 被杀后新版本在运行且健康：继续完成，不回退，状态目录不动（新版本运行期间本机的拒绝保留，T13）；
	// 再运行同一个发行目录时高水位前进
	d4b := pub.dist("v1.4.1", "v1.4.1")
	interrupted(d4b, "v1.4.0", "v1.4.1")
	os.WriteFile(filepath.Join(stateDir, "denials"), []byte("deny\ndeny-under-v1.4.1\n"), 0o600)
	os.WriteFile(filepath.Join(calls, "state"), []byte("active\n"), 0o644)
	callsSince0, _ := os.ReadFile(filepath.Join(calls, "calls"))
	if err := u.recoverPending(ctx); err != nil {
		t.Fatal(err)
	}
	if release.CurrentVersion(root, "qiao-admin") != "v1.4.1" {
		t.Fatal("新版本健康时不该回退")
	}
	if j, _ := release.LoadJournal(root, "qiao-admin"); j != nil {
		t.Fatal("继续完成后还留着升级日志")
	}
	if b, _ := os.ReadFile(filepath.Join(stateDir, "denials")); string(b) != "deny\ndeny-under-v1.4.1\n" {
		t.Fatalf("继续完成时状态被动过：%q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(calls, "calls")); strings.Contains(string(b[len(callsSince0):]), "stop") {
		t.Fatalf("继续完成时停了服务：%s", b[len(callsSince0):])
	}
	seq := func() uint64 { st, _ := release.LoadTrust(root); return st.State.Sequence }
	before := seq()
	if code, err := u.run(ctx, d4b, "linux-amd64"); err != nil || code != 0 {
		t.Fatalf("继续完成后再运行：%v", err)
	}
	if seq() <= before {
		t.Fatalf("再运行后高水位没有前进：%d", seq())
	}

	// 5 新版本多一个单元：升级时设为开机启动；升级失败回退时取消；已有的单元不再设
	withExtra := func(version, unitNote string) string {
		return pub.distOf("qiao-admin", version, []pkgFile{
			{"bin/qiao-admin", 0o755, "#!/bin/sh\necho \"qiao-admin " + version + " (commit x, spec v1.5)\"\n"},
			{"systemd/qiao-signer.service", 0o644, "[Service]\n# " + unitNote + "\n"},
			{"systemd/qiao-extra.service", 0o644, "[Install]\nWantedBy=sysinit.target\n"},
		})
	}
	callsSince := func() string {
		b, _ := os.ReadFile(filepath.Join(calls, "calls"))
		os.WriteFile(filepath.Join(calls, "calls"), nil, 0o644)
		return string(b)
	}
	callsSince()
	if _, err := u.run(ctx, withExtra("v1.5.0", "broken"), "linux-amd64"); err == nil {
		t.Fatal("坏版本升级成功了")
	}
	if c := callsSince(); !strings.Contains(c, "enable qiao-extra.service") || !strings.Contains(c, "disable qiao-extra.service") {
		t.Fatalf("回退没有取消新增单元的开机启动：%s", c)
	}
	if code, err := u.run(ctx, withExtra("v1.6.0", "v1.6.0"), "linux-amd64"); err != nil || code != 0 {
		t.Fatalf("带新单元的升级：%v", err)
	}
	if c := callsSince(); !strings.Contains(c, "enable qiao-extra.service") || strings.Contains(c, "disable") {
		t.Fatalf("新增的单元没有设为开机启动：%s", c)
	}
	if _, err := u.run(ctx, withExtra("v1.7.0", "v1.7.0"), "linux-amd64"); err != nil {
		t.Fatal(err)
	}
	if c := callsSince(); strings.Contains(c, "enable") {
		t.Fatalf("已有的单元又设了一次：%s", c)
	}
}

// 升级在切换之前失败（这里是状态快照做不成）：原来在运行的服务重新启动，原来停着的不启动（L341）。
func TestUpgradeFailureKeepsStopped(t *testing.T) {
	for _, active := range []bool{true, false} {
		root := t.TempDir()
		stateDir := filepath.Join(t.TempDir(), "missing") // 不存在：快照失败
		pub := newPublisher(t)
		tr, err := release.FirstTrust(pub.raw, pub.sig, release.Fingerprint(pub.raw))
		if err != nil {
			t.Fatal(err)
		}
		v1, err := tr.OpenWith(pub.dist("v1.0.0", "v1.0.0"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := release.Install(v1, "qiao-admin", "linux-amd64", root); err != nil {
			t.Fatal(err)
		}
		if err := tr.Accept(v1).Save(root); err != nil {
			t.Fatal(err)
		}
		sc, d := fakeSystemctl(t, root, t.TempDir())
		if !active {
			os.WriteFile(filepath.Join(d, "state"), []byte("inactive\n"), 0o644)
		}
		u := &upgrader{root: root, stateDir: stateDir, component: "qiao-admin", info: components["qiao-admin"], svc: hostnet.Services{Systemctl: sc},
			healthTimeout: time.Second, stableFor: 100 * time.Millisecond, keep: 3}
		_, err = u.run(context.Background(), pub.dist("v1.1.0", "v1.1.0"), "linux-amd64")
		if err == nil || !strings.Contains(err.Error(), "快照") {
			t.Fatalf("快照应当失败：%v", err)
		}
		b, _ := os.ReadFile(filepath.Join(d, "calls"))
		if started := strings.Contains(string(b), "start "); started != active {
			t.Errorf("升级前运行=%v，失败后启动=%v：\n%s", active, started, b)
		}
		if release.CurrentVersion(root, "qiao-admin") != "v1.0.0" {
			t.Error("快照失败却切换了版本")
		}
	}
}

// 升级只用本机保存的发布根；给了 --release-root-fingerprint 就须相符。
func TestUpgradeChecksFingerprint(t *testing.T) {
	root := t.TempDir()
	pub := newPublisher(t)
	tr, err := release.FirstTrust(pub.raw, pub.sig, release.Fingerprint(pub.raw))
	if err != nil {
		t.Fatal(err)
	}
	v1, err := tr.OpenWith(pub.dist("v1.0.0", "v1.0.0"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := release.Install(v1, "qiao-admin", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	if err := tr.Accept(v1).Save(root); err != nil {
		t.Fatal(err)
	}
	sc, d := fakeSystemctl(t, root, t.TempDir())
	code, err := upgradeRelease([]string{pub.dist("v1.1.0", "v1.1.0"), "--root", root, "--component", "qiao-admin", "--systemctl", sc,
		"--release-root-fingerprint", "SHA256:" + strings.Repeat("0", 64)})
	if err == nil || code != cli.ExitFailed || !strings.Contains(err.Error(), "另一个发布根") {
		t.Fatalf("指纹不符：%d %v", code, err)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "calls")); len(b) != 0 || release.CurrentVersion(root, "qiao-admin") != "v1.0.0" {
		t.Errorf("指纹不符还动了东西：%s", b)
	}
}

// 没给状态目录时：先取安装时 --state-dir 记在单元覆盖文件里的目录，再取默认目录；都在安装根之下。
func TestStateDirOr(t *testing.T) {
	root := t.TempDir()
	if d, err := stateDirOr("/x/y", root, "qiao-client", "/var/lib/qiao/client"); err != nil || d != "/x/y" {
		t.Fatalf("给了的目录：%q %v", d, err)
	}
	if d, err := stateDirOr("", root, "qiao-client", "/var/lib/qiao/client"); err != nil || d != filepath.Join(root, "/var/lib/qiao/client") {
		t.Fatalf("没装时取默认：%q %v", d, err)
	}
	rel := filepath.Join(release.OptDir, "qiao-client", "releases", "v1.0.0")
	for p, body := range map[string]string{"bin/qiaod": "x", "systemd/qiaod.service": "[Service]\nExecStart=/usr/local/bin/qiaod --dir /var/lib/qiao/client\n"} {
		f := filepath.Join(root, rel, p)
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res := &release.Installed{Component: "qiao-client", Version: "v1.0.0", Dir: rel, Commands: []string{"qiaod"}, Units: []string{"qiaod.service"}}
	if err := release.Activate(root, res); err != nil {
		t.Fatal(err)
	}
	if _, err := release.SetStateDir(root, res, "/data/c"); err != nil {
		t.Fatal(err)
	}
	if d, err := stateDirOr("", root, "qiao-client", "/var/lib/qiao/client"); err != nil || d != filepath.Join(root, "/data/c") {
		t.Fatalf("装时记下的目录：%q %v", d, err)
	}
}

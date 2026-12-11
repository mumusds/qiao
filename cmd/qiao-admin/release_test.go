package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/release"
)

func init() { releaseKDF = keystore.KDFParams{Time: 1, MemKiB: 19 << 10, Threads: 1} }

// fakeDist 造一个 make release 那样的输出目录。
func fakeDist(t *testing.T, version string) string {
	t.Helper()
	d := t.TempDir()
	files := map[string]string{
		"qiao-client_" + version + "_linux-amd64.tar.gz":    "client-amd64",
		"qiao-client_" + version + "_linux-amd64.spdx.json": "{}",
		"qiao-gateway_" + version + "_linux-arm64.tar.gz":   "gateway-arm64",
		"qiao-deps_" + version + ".tar.gz":                  "deps",
		"BUILD-INFO.json":                                   `{"version":"` + version + `","commit":"0123456789abcdef0123456789abcdef01234567","source_date_epoch":1700000000}`,
	}
	var sums []string
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256([]byte(c))
		sums = append(sums, hex.EncodeToString(s[:])+"  "+n)
	}
	if err := os.WriteFile(filepath.Join(d, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return d
}

// installerOpen 按安装方的做法核对：拿第 1 版根与独立途径得到的指纹起步。
func installerOpen(t *testing.T, pub, dist string, st release.State, now time.Time) (*release.Verified, error) {
	t.Helper()
	raw, err := os.ReadFile(release.RootPath(pub, 1))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(release.RootPath(pub, 1) + release.SigSuffix)
	if err != nil {
		t.Fatal(err)
	}
	root, err := release.TrustRoot(raw, sig, release.Fingerprint(raw))
	if err != nil {
		t.Fatal(err)
	}
	return release.Open(dist, root, raw, sig, st, now)
}

func TestReleaseInitSignRotate(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	pub := filepath.Join(t.TempDir(), "release")
	secret := []byte("unlock-secret-for-test")
	fp, err := releaseInit(pub, secret, 2, 2, 1, 1, now.Add(defaultRootLife))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(release.RootPath(pub, 1))
	if fp != release.Fingerprint(raw) {
		t.Fatalf("指纹 %s 与第 1 版根不符", fp)
	}
	if _, err := releaseInit(pub, secret, 1, 1, 1, 1, now.Add(defaultRootLife)); err == nil {
		t.Fatal("已初始化的目录不得再 init")
	}
	for _, e := range mustReadDir(t, filepath.Join(pub, releaseKeysDir)) {
		if fi, _ := e.Info(); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s 权限为 %v", e.Name(), fi.Mode().Perm())
		}
	}

	// 第一份清单：最低安全版本默认取本次版本；装得上。
	dist := fakeDist(t, "v1.0.0")
	m, err := releaseSign(pub, dist, secret, "", now, defaultManifestLife)
	if err != nil {
		t.Fatal(err)
	}
	if m.Sequence != 1 || m.MinSecure != "v1.0.0" || len(m.Files) != 6 { // 五个文件加 SHA256SUMS 本身
		t.Fatalf("清单 %+v", m)
	}
	if f, ok := m.Find("qiao-client", "linux-amd64"); !ok || f.Name != "qiao-client_v1.0.0_linux-amd64.tar.gz" {
		t.Fatalf("找不到客户端包：%+v", f)
	}
	v, err := installerOpen(t, pub, dist, release.State{}, now)
	if err != nil {
		t.Fatal(err)
	}
	st := v.State
	sshVerify(t, dist)

	// 输出目录在构建后被改：拒签。
	bad := fakeDist(t, "v1.0.1")
	os.WriteFile(filepath.Join(bad, "qiao-deps_v1.0.1.tar.gz"), []byte("changed"), 0o644)
	if _, err := releaseSign(pub, bad, secret, "", now, defaultManifestLife); err == nil || !strings.Contains(err.Error(), "SHA256SUMS") {
		t.Fatalf("改过的输出目录应拒签：%v", err)
	}
	// 包名里的版本与 BUILD-INFO 不符：拒签。
	mixed := fakeDist(t, "v1.0.1")
	os.WriteFile(filepath.Join(mixed, "BUILD-INFO.json"), []byte(`{"version":"v1.0.2","commit":"x","source_date_epoch":1}`), 0o644)
	if _, err := releaseSign(pub, mixed, secret, "", now, defaultManifestLife); err == nil {
		t.Fatal("版本不符应拒签")
	}
	// 最低安全版本不能调低。
	if _, err := releaseSign(pub, fakeDist(t, "v1.0.1"), secret, "v0.9.0", now, defaultManifestLife); err == nil {
		t.Fatal("调低最低安全版本应拒签")
	}
	// 解锁秘密不对：签不出来。
	if _, err := releaseSign(pub, fakeDist(t, "v1.0.1"), []byte("wrong"), "", now, defaultManifestLife); !errors.Is(err, keystore.ErrWrongSecret) {
		t.Fatalf("解锁秘密不对：%v", err)
	}

	// 轮换根（发布密钥不变），再签下一版；安装方从第 1 版逐版前进。
	if n, err := releaseRotate(pub, secret, 1, 1, false, 0, 0, now.Add(defaultRootLife)); err != nil || n != 2 {
		t.Fatalf("轮换：%d %v", n, err)
	}
	dist2 := fakeDist(t, "v1.1.0")
	m2, err := releaseSign(pub, dist2, secret, "", now, defaultManifestLife)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Sequence != 2 || m2.MinSecure != "v1.0.0" {
		t.Fatalf("第二份清单 %+v", m2)
	}
	v2, err := installerOpen(t, pub, dist2, st, now)
	if err != nil {
		t.Fatal(err)
	}
	if v2.Root.Version != 2 || v2.State.Sequence != 2 {
		t.Fatalf("根版本 %d、序号 %d", v2.Root.Version, v2.State.Sequence)
	}
	// 再换一次，连发布密钥一起换；旧的发布密钥不再被接受。
	if n, err := releaseRotate(pub, secret, 1, 1, true, 1, 1, now.Add(defaultRootLife)); err != nil || n != 3 {
		t.Fatalf("轮换：%d %v", n, err)
	}
	dist3 := fakeDist(t, "v1.2.0")
	if _, err := releaseSign(pub, dist3, secret, "v1.1.0", now, defaultManifestLife); err != nil {
		t.Fatal(err)
	}
	// 已装过的主机从本机存下的根（第 2 版）起步。
	v3, err := release.Open(dist3, v2.Root, v2.RootRaw, v2.RootSig, v2.State, now)
	if err != nil {
		t.Fatal(err)
	}
	if v3.Root.Version != 3 || v3.State.MinSecure != "v1.1.0" {
		t.Fatalf("根版本 %d、最低安全版本 %s", v3.Root.Version, v3.State.MinSecure)
	}
	// 拿第 2 版目录（只有第 1、2 版根、旧发布密钥签的清单）给已到第 3 版根的主机：回退，拒绝。
	if _, err := release.Open(dist2, v3.Root, v3.RootRaw, v3.RootSig, v3.State, now); err == nil {
		t.Fatal("旧发行应被拒绝")
	}
	sshVerify(t, dist3)
}

// TestReleaseRotateNeedsOldRoot：旧根密钥不在手边时不能轮换。
func TestReleaseRotateNeedsOldRoot(t *testing.T) {
	now := time.Now()
	pub := filepath.Join(t.TempDir(), "release")
	secret := []byte("s")
	if _, err := releaseInit(pub, secret, 1, 1, 1, 1, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(pub, releaseKeysDir, "v1-root-1.key"))
	if _, err := releaseRotate(pub, secret, 1, 1, false, 0, 0, now.Add(time.Hour)); err == nil {
		t.Fatal("没有旧根密钥不得轮换")
	}
	if _, err := os.Stat(release.RootPath(pub, 2)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("失败的轮换留下了第 2 版根")
	}
}

func mustReadDir(t *testing.T, d string) []os.DirEntry {
	t.Helper()
	es, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// sshVerify 用系统的 ssh-keygen 独立核对清单签名（L216）；没有 ssh-keygen 时跳过这一步。
func sshVerify(t *testing.T, dist string) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Log("没有 ssh-keygen，跳过独立核对")
		return
	}
	in, _ := os.ReadFile(filepath.Join(dist, release.ManifestName))
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", filepath.Join(dist, "allowed_signers"), "-I", "qiao-release", "-n", release.Namespace, "-s", filepath.Join(dist, release.ManifestName+release.SigSuffix))
	cmd.Stdin = bytes.NewReader(in)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen 核对失败：%v\n%s", err, out)
	}
}

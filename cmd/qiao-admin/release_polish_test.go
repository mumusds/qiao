package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/release"
)

// 清单写到一半失败后重签：不得用同一个序号签出另一份清单（序号先落盘）。
func TestReleaseSignSequenceSurvivesFailedWrite(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	pub := filepath.Join(t.TempDir(), "release")
	secret := []byte("unlock-secret-for-test")
	if _, err := releaseInit(pub, secret, 1, 1, 1, 1, now.Add(defaultRootLife)); err != nil {
		t.Fatal(err)
	}
	dist := fakeDist(t, "v1.0.0")
	// 让清单的签名文件写不成：同名位置放一个非空目录。
	blocker := filepath.Join(dist, release.ManifestName+release.SigSuffix)
	if err := os.MkdirAll(filepath.Join(blocker, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := releaseSign(pub, dist, secret, "", now, defaultManifestLife); err == nil {
		t.Fatal("写不成时应当失败")
	}
	if err := os.RemoveAll(blocker); err != nil {
		t.Fatal(err)
	}
	m, err := releaseSign(pub, dist, secret, "", now, defaultManifestLife)
	if err != nil {
		t.Fatal(err)
	}
	if m.Sequence != 2 {
		t.Errorf("失败的那一次用掉了序号 1，重签应为 2，得到 %d", m.Sequence)
	}
}

// init 在写完签名、还没写根文件时中断：重跑应当完成，而不是卡在“文件已存在”。
func TestReleaseInitReentersAfterOrphanSig(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	pub := filepath.Join(t.TempDir(), "release")
	secret := []byte("unlock-secret-for-test")
	fp1, err := releaseInit(pub, secret, 1, 1, 1, 1, now.Add(defaultRootLife))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(release.RootPath(pub, 1)); err != nil { // 模拟根文件没写成：只剩签名与密钥
		t.Fatal(err)
	}
	fp2, err := releaseInit(pub, secret, 1, 1, 1, 1, now.Add(defaultRootLife))
	if err != nil {
		t.Fatalf("重跑 init: %v", err)
	}
	if fp1 != fp2 {
		t.Errorf("重跑沿用同一批密钥与同一截止时间，指纹应相同：%s / %s", fp1, fp2)
	}
	if _, err := installerOpen(t, pub, signed(t, pub, secret, now), release.State{}, now); err != nil {
		t.Errorf("重跑后的根装不上：%v", err)
	}
}

func signed(t *testing.T, pub string, secret []byte, now time.Time) string {
	t.Helper()
	dist := fakeDist(t, "v1.0.0")
	if _, err := releaseSign(pub, dist, secret, "", now, defaultManifestLife); err != nil {
		t.Fatal(err)
	}
	return dist
}

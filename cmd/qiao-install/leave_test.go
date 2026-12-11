package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/release"
)

// eraseState 擦除密钥文件与本地解锁秘密后删掉整个状态目录；遇到冒充密钥文件的符号链接就停下，
// 链接指向的文件不动（CL-06）。
func TestEraseState(t *testing.T) {
	d := filepath.Join(t.TempDir(), "client")
	os.MkdirAll(filepath.Join(d, "audit"), 0o700)
	for _, n := range []string{"auth.key", "audit.key", "tunnel.key", cli.LocalUnlockFile, "policy.cbor", hostnet.GuardFileName, "audit/1.log"} {
		os.WriteFile(filepath.Join(d, n), []byte("x"), 0o600)
	}
	if err := eraseState(d); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d); !errors.Is(err, os.ErrNotExist) {
		t.Error("状态目录还在")
	}

	d2 := filepath.Join(t.TempDir(), "client")
	os.MkdirAll(d2, 0o700)
	outside := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(outside, []byte("keep"), 0o600)
	os.Symlink(outside, filepath.Join(d2, "auth.key"))
	if err := eraseState(d2); err == nil {
		t.Error("符号链接冒充的密钥文件应当让擦除停下")
	}
	if b, _ := os.ReadFile(outside); string(b) != "keep" {
		t.Error("链接指向的文件被改了")
	}
}

// 退网时升级快照一并擦除：只擦本组件的，别的组件的快照不动。
func TestEraseSnapshots(t *testing.T) {
	root := t.TempDir()
	snaps := filepath.Join(root, release.SnapshotsDir)
	for _, n := range []string{"qiao-client-v1.0.0-1", "qiao-client-v1.1.0-2.partial", "qiao-gateway-v1.0.0-3"} {
		os.MkdirAll(filepath.Join(snaps, n), 0o700)
		os.WriteFile(filepath.Join(snaps, n, "auth.key"), []byte("sealed"), 0o600)
	}
	if n, err := eraseSnapshots(root, "qiao-client"); err != nil || n != 2 {
		t.Fatalf("擦除：%d %v", n, err)
	}
	es, _ := os.ReadDir(snaps)
	if len(es) != 1 || es[0].Name() != "qiao-gateway-v1.0.0-3" {
		t.Errorf("剩下 %v", es)
	}
	if n, err := eraseSnapshots(t.TempDir(), "qiao-client"); err != nil || n != 0 {
		t.Errorf("没有快照目录：%d %v", n, err)
	}
}

// 退网说明写在本机信任目录里，0600；没确认撤销时（没通知到网关，或 --no-wait）写明原因与签发端要执行的撤销命令；
// 确认撤销后不再写“待远端撤销”。
func TestWriteLeaveNote(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	p, err := writeLeaveNote(root, "dev-1", "甲（设备编号 dev-1）", false, false, "连不上网关", now)
	if err != nil {
		t.Fatal(err)
	}
	if p != "/var/lib/qiao/installed/left-dev-1.txt" {
		t.Errorf("说明路径 %s", p)
	}
	b, _ := os.ReadFile(filepath.Join(root, p))
	for _, w := range []string{"没能通知（连不上网关）", "qiao-admin revoke --device dev-1", "待远端撤销"} {
		if !strings.Contains(string(b), w) {
			t.Errorf("说明里没有 %q：\n%s", w, b)
		}
	}
	if fi, _ := os.Stat(filepath.Join(root, p)); fi.Mode().Perm() != 0o600 {
		t.Errorf("说明权限 %v", fi.Mode().Perm())
	}
	// 读不出设备编号时按时间命名，提示按名称或地址找设备
	p, _ = writeLeaveNote(root, "", "", false, false, "读不出本机身份", now)
	b, _ = os.ReadFile(filepath.Join(root, p))
	if !strings.HasSuffix(p, "left-20261211T080000Z.txt") || !strings.Contains(string(b), "按名称或地址") {
		t.Errorf("没有设备编号时：%s\n%s", p, b)
	}
	p, _ = writeLeaveNote(root, "dev-2", "乙", true, false, "", now)
	if b, _ := os.ReadFile(filepath.Join(root, p)); !strings.Contains(string(b), "已记下退网申请；没有等撤销") || !strings.Contains(string(b), "待远端撤销") {
		t.Errorf("通知到网关、没等撤销时：\n%s", b)
	}
	p, _ = writeLeaveNote(root, "dev-3", "丙", true, true, "", now)
	if b, _ := os.ReadFile(filepath.Join(root, p)); !strings.Contains(string(b), "撤销已确认") || strings.Contains(string(b), "待远端撤销") {
		t.Errorf("确认撤销后：\n%s", b)
	}
}

// uninstall：客户端状态还在（有 guard.nft）时留下开机保护单元，不停不禁用它；状态不在时连它一起删；
// 有没做完的升级时拒绝，什么都不删（CL-06、L140）。
func TestUninstallCommand(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(t.TempDir(), "client")
	os.MkdirAll(state, 0o700)
	os.WriteFile(filepath.Join(state, hostnet.GuardFileName), []byte("table inet qiao_guard {}\n"), 0o644)
	pub := newPublisher(t)
	files := []pkgFile{
		{"bin/qiaod", 0o755, "#!/bin/sh\n"},
		{"bin/qiaoctl", 0o755, "#!/bin/sh\n"},
		{"systemd/qiaod.service", 0o644, "[Service]\n"},
		{"systemd/" + guardUnit, 0o644, "[Service]\nType=oneshot\n"},
	}
	tr, err := release.FirstTrust(pub.raw, pub.sig, release.Fingerprint(pub.raw))
	if err != nil {
		t.Fatal(err)
	}
	install := func(version string) {
		t.Helper()
		v, err := tr.OpenWith(pub.distOf("qiao-client", version, files), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := release.Install(v, "qiao-client", "linux-amd64", root); err != nil {
			t.Fatal(err)
		}
	}
	sc, d := fakeSystemctl(t, root, state)
	calls := func() string {
		b, _ := os.ReadFile(filepath.Join(d, "calls"))
		os.Remove(filepath.Join(d, "calls"))
		return string(b)
	}
	args := []string{"--root", root, "--component", "qiao-client", "--state-dir", state, "--systemctl", sc}
	unit := func(n string) bool {
		_, err := os.Stat(filepath.Join(root, release.UnitDir, n))
		return err == nil
	}

	install("v1.0.0")
	if code, err := uninstall(args); err != nil || code != cli.ExitOK {
		t.Fatalf("卸载：%d %v", code, err)
	}
	c := calls()
	if !strings.Contains(c, "stop qiaod.service") || !strings.Contains(c, "disable qiaod.service") || strings.Contains(c, guardUnit) {
		t.Errorf("状态还在时的服务调用：\n%s", c)
	}
	if unit("qiaod.service") || !unit(guardUnit) {
		t.Error("状态还在时应删 qiaod.service、留 qiao-guard.service")
	}
	if _, err := os.Stat(filepath.Join(state, hostnet.GuardFileName)); err != nil {
		t.Error("状态目录被动了")
	}

	// 有没做完的升级：拒绝，什么都不删
	install("v1.0.1")
	(&release.Journal{Component: "qiao-client", From: "v1.0.0", To: "v1.0.1", Unit: "qiaod.service", StateDir: state,
		Snapshot: "x", Phase: release.PhaseStopped}).Save(root)
	if code, err := uninstall(args); err == nil || code == cli.ExitOK {
		t.Fatal("有没做完的升级时应当拒绝")
	}
	if release.CurrentVersion(root, "qiao-client") != "v1.0.1" || calls() != "" {
		t.Error("拒绝时动了东西")
	}
	os.Remove(filepath.Join(root, release.TrustDir, "upgrade-qiao-client.json"))

	// 状态已经不在（退过网）：开机保护单元也删
	os.RemoveAll(state)
	if code, err := uninstall(args); err != nil || code != cli.ExitOK {
		t.Fatalf("卸载：%d %v", code, err)
	}
	if c := calls(); !strings.Contains(c, "stop "+guardUnit) || !strings.Contains(c, "disable "+guardUnit) {
		t.Errorf("状态不在时的服务调用：\n%s", c)
	}
	if unit("qiaod.service") || unit(guardUnit) {
		t.Error("状态不在时两个单元都应删掉")
	}
}

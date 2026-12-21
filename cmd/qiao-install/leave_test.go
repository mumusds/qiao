package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/desktopui"
	"github.com/mumusds/qiao/internal/gateway/conf"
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

	// 归档的旧世代（archive/gen-*/）里的密钥同样擦除：放一个冒充密钥的符号链接，擦除走到它就停下
	d3 := filepath.Join(t.TempDir(), "client")
	os.MkdirAll(filepath.Join(d3, "archive", "gen-1"), 0o700)
	kept := filepath.Join(t.TempDir(), "kept")
	os.WriteFile(kept, []byte("keep"), 0o600)
	os.Symlink(kept, filepath.Join(d3, "archive", "gen-1", "auth.key"))
	if err := eraseState(d3); err == nil || !strings.Contains(err.Error(), filepath.Join("archive", "gen-1", "auth.key")) {
		t.Errorf("归档目录里的密钥文件没有处理：%v", err)
	}
	os.Remove(filepath.Join(d3, "archive", "gen-1", "auth.key"))
	os.WriteFile(filepath.Join(d3, "archive", "gen-1", "auth.key"), []byte("old key"), 0o600)
	if err := eraseState(d3); err != nil {
		t.Fatal(err)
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
	// 没装：到此为止，不在安装根下新建任何东西（包括加锁用的目录）
	empty := t.TempDir()
	if code, err := uninstall([]string{"--root", empty, "--component", "qiao-client", "--yes"}); err == nil || code != cli.ExitFailed {
		t.Errorf("没装时：%d %v", code, err)
	}
	if es, _ := os.ReadDir(empty); len(es) != 0 {
		t.Errorf("没装时在安装根下建了东西：%v", es)
	}
	if code, err := uninstall([]string{"--root", empty, "--component", "bogus", "--yes"}); err == nil || code != cli.ExitUsage || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("组件名不对：%d %v", code, err)
	}
	unit := func(n string) bool {
		_, err := os.Stat(filepath.Join(root, release.UnitDir, n))
		return err == nil
	}

	install("v1.0.0")
	// 托盘是 qiao-install client 装的，卸载客户端程序时一并移除
	tray := filepath.Join(root, desktopui.Launcher)
	os.MkdirAll(filepath.Dir(tray), 0o755)
	os.WriteFile(tray, []byte("#!/bin/sh\n"), 0o755)
	// 非交互而没有 --yes：拒绝，什么都不动
	if code, err := uninstall(args); err == nil || code != cli.ExitUsage {
		t.Fatalf("没有 --yes：%d %v", code, err)
	}
	if release.CurrentVersion(root, "qiao-client") != "v1.0.0" || calls() != "" {
		t.Fatal("没有确认就动了东西")
	}
	args = append(args, "--yes")
	if code, err := uninstall(args); err != nil || code != cli.ExitOK {
		t.Fatalf("卸载：%d %v", code, err)
	}
	if _, err := os.Lstat(tray); !errors.Is(err, os.ErrNotExist) {
		t.Error("卸载客户端后托盘还在")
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

// leave 只认客户端状态目录；读不出本机身份或授权密钥时，不加 --no-wait 就停下，什么都不改（CL-06）。
func TestLeaveRefuses(t *testing.T) {
	root := t.TempDir()
	sc, d := fakeSystemctl(t, root, root)
	snapshot := func(dir string) string {
		var b strings.Builder
		filepath.WalkDir(dir, func(p string, e os.DirEntry, _ error) error {
			if e != nil && !e.IsDir() {
				data, _ := os.ReadFile(p)
				b.WriteString(p + "=" + string(data) + "\n")
			}
			return nil
		})
		return b.String()
	}
	mk := func(files ...string) string {
		dir := filepath.Join(t.TempDir(), "state")
		os.MkdirAll(dir, 0o700)
		for _, f := range files {
			os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600)
		}
		return dir
	}
	for name, c := range map[string]struct {
		dir  string
		want string
	}{
		"网关的状态目录":       {mk(conf.FileConfig, conf.FileBootstrap, "tunnel.key", "state.json"), "网关的状态目录"},
		"不是状态目录":        {mk("notes.txt", "some.key"), "不是客户端状态目录"},
		"不存在":           {filepath.Join(t.TempDir(), "none"), "没有客户端状态目录"},
		"读不出身份而没有明确选离线": {mk("state.json", "auth.key"), "--no-wait"},
	} {
		before := snapshot(c.dir)
		code, err := leave([]string{"--root", root, "--dir", c.dir + "/", "--systemctl", sc, "--yes"})
		if err == nil || code != cli.ExitFailed || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：%d %v", name, code, err)
		}
		if after := snapshot(c.dir); strings.ReplaceAll(after, filepath.Join(c.dir, ".lock")+"=\n", "") != before {
			t.Errorf("%s：拒绝时动了目录：\n%s", name, after)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(d, "calls")); len(b) != 0 {
		t.Errorf("拒绝时动了服务：%s", b)
	}

	idErr, keyErr := errors.New("身份坏了"), errors.New("缺少解锁秘密")
	if leaveBlocked(nil, nil, false) != nil || leaveBlocked(idErr, nil, true) != nil || leaveBlocked(nil, keyErr, true) != nil {
		t.Error("身份与密钥都在，或明确选了离线卸载时不该拦")
	}
	if err := leaveBlocked(nil, keyErr, false); err == nil || !strings.Contains(err.Error(), "--unlock-file") || !strings.Contains(err.Error(), "缺少解锁秘密") {
		t.Errorf("取不到授权密钥：%v", err)
	}
	if err := leaveBlocked(idErr, nil, false); err == nil {
		t.Error("读不出身份而没有 --no-wait 应当停下")
	}
}

// 网关状态目录交给服务账户：账户不在时只说明怎么建，不报错；在时整棵改属主。
func TestHandOver(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o700)
	os.WriteFile(filepath.Join(dir, "sub", "f"), nil, 0o600)
	if note, err := handOver(dir, ""); note != "" || err != nil {
		t.Errorf("没指定账户：%q %v", note, err)
	}
	note, err := handOver(dir, "qiao-no-such-account")
	if err != nil || !strings.Contains(note, "useradd") {
		t.Errorf("账户不在：%q %v", note, err)
	}
	if err := chownTree(dir, os.Getuid(), os.Getgid()); err != nil {
		t.Error(err)
	}
}

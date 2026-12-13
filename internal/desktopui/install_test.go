package desktopui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

var src = fstest.MapFS{
	"qiao_tray/__init__.py":           {Data: []byte("APP_ID = 'x'\n")},
	"qiao_tray/__main__.py":           {Data: []byte("def main(): return 0\n")},
	"qiao_tray/icons/a.svg":           {Data: []byte("<svg/>")},
	"qiao_tray/tests/test_model.py":   {Data: []byte("x")},
	"qiao_tray/__pycache__/m.pyc":     {Data: []byte("x")},
	"qiao_tray/README.md":             {Data: []byte("x")},
	"qiao_tray/icons/__pycache__/x.p": {Data: []byte("x")},
}

func ok(string) error      { return nil }
func missing(string) error { return errors.New("没有 GTK 4") }

func exists(t *testing.T, root, rel string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(root, rel))
	return err == nil
}

func TestTrayInstallAndRemove(t *testing.T) {
	root := t.TempDir()
	r, err := Apply(src, Options{Mode: ModeTray, Root: root, Unit: []byte("[Unit]\n"), Probe: ok})
	if err != nil || !r.Installed {
		t.Fatalf("安装失败：%v %+v", err, r)
	}
	for _, rel := range []string{LibDir + "/qiao_tray/__init__.py", LibDir + "/qiao_tray/__main__.py", LibDir + "/qiao_tray/icons/a.svg", Launcher, UnitFile, UnitWant, DesktopFile} {
		if !exists(t, root, rel) {
			t.Errorf("缺少 %s", rel)
		}
	}
	for _, rel := range []string{LibDir + "/qiao_tray/tests", LibDir + "/qiao_tray/__pycache__", LibDir + "/qiao_tray/README.md", LibDir + "/qiao_tray/icons/__pycache__"} {
		if exists(t, root, rel) {
			t.Errorf("不该安装 %s", rel)
		}
	}
	data, _ := os.ReadFile(filepath.Join(root, Launcher))
	if s := string(data); !strings.Contains(s, " -I ") || !strings.Contains(s, `"/usr/local/lib/qiao"`) || strings.Contains(s, root) {
		t.Errorf("启动器应使用隔离模式与最终路径：%s", s)
	}
	if fi, _ := os.Stat(filepath.Join(root, Launcher)); fi.Mode().Perm() != 0o755 {
		t.Errorf("启动器权限 %v", fi.Mode())
	}
	if link, _ := os.Readlink(filepath.Join(root, UnitWant)); link != "../qiao-tray.service" {
		t.Errorf("启用链接指向 %q", link)
	}
	// 重装（升级）可重复执行。
	if _, err := Apply(src, Options{Mode: ModeAuto, Root: root, Unit: []byte("[Unit]\n"), Probe: ok}); err != nil {
		t.Fatalf("重装失败：%v", err)
	}
	// 改成只用命令行：移除装过的文件，别的不动。
	keep := filepath.Join(root, LibDir, "other")
	os.MkdirAll(keep, 0o755)
	r, err = Apply(src, Options{Mode: ModeCLI, Root: root})
	if err != nil || !r.Removed || r.Installed {
		t.Fatalf("移除失败：%v %+v", err, r)
	}
	if exists(t, root, Launcher) || exists(t, root, UnitWant) || exists(t, root, LibDir+"/qiao_tray") || !exists(t, root, LibDir+"/other") {
		t.Error("移除的范围不对")
	}
}

func TestMissingDependency(t *testing.T) {
	root := t.TempDir()
	r, err := Apply(src, Options{Mode: ModeAuto, Root: root, Unit: []byte("u"), Probe: missing})
	if err != nil || r.Installed || r.Reason == "" || exists(t, root, Launcher) {
		t.Fatalf("auto 缺依赖时应跳过并说明原因：%v %+v", err, r)
	}
	if _, err := Apply(src, Options{Mode: ModeTray, Root: root, Unit: []byte("u"), Probe: missing}); err == nil {
		t.Fatal("tray 缺依赖时应报错")
	}
	if _, err := Apply(src, Options{Mode: "gui", Root: root, Probe: ok}); err == nil {
		t.Fatal("未知模式应报错")
	}
	for _, py := range []string{"python3", "/usr/bin/python3 -c x", "/usr/bin/py'thon", "/usr/bin/$(id)"} {
		if _, err := Apply(src, Options{Mode: ModeTray, Root: root, Unit: []byte("u"), Probe: ok, Python: py}); err == nil {
			t.Fatalf("不该接受解释器路径 %q", py)
		}
	}
	if _, err := Apply(src, Options{Mode: ModeTray, Root: root, Unit: []byte("u"), Probe: ok, Python: "/usr/bin/python3.12"}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(root, Launcher)); !strings.Contains(string(data), "exec /usr/bin/python3.12 -I ") {
		t.Errorf("启动器没有用指定的解释器：%s", data)
	}
}

func TestDoesNotFollowPlantedLink(t *testing.T) {
	root := t.TempDir()
	victim := filepath.Join(root, "victim")
	os.WriteFile(victim, []byte("原样"), 0o600)
	os.MkdirAll(filepath.Join(root, "usr/local/bin"), 0o755)
	os.Symlink(victim, filepath.Join(root, Launcher))
	if _, err := Apply(src, Options{Mode: ModeTray, Root: root, Unit: []byte("u"), Probe: ok}); err != nil {
		t.Fatalf("安装失败：%v", err)
	}
	if data, _ := os.ReadFile(victim); string(data) != "原样" {
		t.Error("安装沿着预先放好的符号链接改写了别的文件")
	}
}

// 只移除托盘（cli）用不到解释器：解释器路径不合要求也照样移除。
func TestApplyCLIIgnoresPython(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, Launcher)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755)
	r, err := Apply(nil, Options{Mode: ModeCLI, Root: root, Python: "not absolute"})
	if err != nil || !r.Removed {
		t.Fatalf("cli 方式：%+v %v", r, err)
	}
	if _, err := Apply(nil, Options{Mode: ModeTray, Root: root, Python: "not absolute"}); err == nil {
		t.Error("装托盘时解释器路径仍须检查")
	}
}

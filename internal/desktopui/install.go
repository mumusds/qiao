// Package desktopui 安装或移除桌面托盘的文件（OPS-03，ADR 0006）。
//
// 托盘是独立的用户会话进程，只经 qiaod 的本机受限接口工作；这里只放文件，不启动任何东西，
// 不改任何账户的组成员关系。无头机不装（--ui cli），客户端本身没有图形依赖。
package desktopui

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// 界面选择（qiao-install --ui）。
const (
	ModeAuto = "auto" // 本机有 GTK 4 的 Python 绑定就装托盘，没有就只用命令行
	ModeCLI  = "cli"  // 只用命令行；移除以前装过的托盘文件
	ModeTray = "tray" // 必须装托盘；缺依赖时报错
)

// 安装位置（相对于 Root）。
const (
	LibDir      = "usr/local/lib/qiao"
	Launcher    = "usr/local/bin/qiao-tray"
	UnitFile    = "etc/systemd/user/qiao-tray.service"
	UnitWant    = "etc/systemd/user/graphical-session.target.wants/qiao-tray.service"
	DesktopFile = "usr/local/share/applications/qiao-tray.desktop"
)

// DefaultPython 是系统自带的解释器：发行版的 PyGObject 只为它提供绑定。
const DefaultPython = "/usr/bin/python3"

// launcher 生成启动器。用隔离模式（-I）：不读环境变量里的模块路径，不把当前目录放进搜索路径。
func launcher(python string) string {
	return `#!/bin/sh
# qiao 托盘启动器（由 qiao-install 生成）。
exec ` + python + ` -I -c 'import sys; sys.path.insert(0, "/` + LibDir + `"); from qiao_tray.__main__ import main; sys.exit(main())' "$@"
`
}

const desktopEntry = `[Desktop Entry]
Type=Application
Name=qiao
Comment=查看和处理组网访问申请
Exec=/` + Launcher + ` --window
Icon=network-vpn
Terminal=false
Categories=Network;
StartupNotify=false
`

// Options 是一次安装的参数。
type Options struct {
	Mode string
	// Root 是安装根，默认 "/"。打包或测试时指向暂存目录；生成的文件里写的仍是最终路径。
	Root string
	// Unit 是用户服务单元的内容（deploy/systemd/user/qiao-tray.service）。
	Unit []byte
	// Python 是运行托盘的解释器的绝对路径，默认 DefaultPython（docs/dev/10）。
	Python string
	// Probe 检查这个解释器能否运行托盘；nil 时用 ProbeGTK。
	Probe func(python string) error
}

// Result 说明做了什么。
type Result struct {
	Installed bool
	Removed   bool
	Reason    string // 没有安装时的原因
}

// ProbeGTK 检查系统 Python 能否载入 GTK 4。只看依赖在不在，不看此刻有没有图形会话：
// 经 SSH 安装、尚未登录桌面，都不该让这台主机以后的图形会话没有托盘。
func ProbeGTK(python string) error {
	if _, err := os.Stat(python); err != nil {
		return fmt.Errorf("没有 %s", python)
	}
	cmd := exec.Command(python, "-I", "-c", "import gi; gi.require_version('Gtk', '4.0'); from gi.repository import Gtk")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s 载入不了 GTK 4（需要 python3-gi 与 gir1.2-gtk-4.0）", python)
	}
	return nil
}

// Apply 按 o.Mode 安装或移除托盘文件。src 是含 qiao_tray 目录的文件系统。
func Apply(src fs.FS, o Options) (Result, error) {
	root := o.Root
	if root == "" {
		root = "/"
	}
	probe := o.Probe
	if probe == nil {
		probe = ProbeGTK
	}
	python := o.Python
	if python == "" {
		python = DefaultPython
	}
	switch o.Mode {
	case ModeCLI:
		// 只移除：用不到解释器，不检查它
		removed, err := remove(root)
		return Result{Removed: removed, Reason: "选择了只用命令行"}, err
	case ModeAuto, ModeTray:
		// 路径会写进启动器脚本：只接受不含空白与引号的绝对路径。
		if !filepath.IsAbs(python) || strings.ContainsAny(python, " \t\n'\"\\$`;&|<>()") {
			return Result{}, fmt.Errorf("解释器须为不含空白与特殊字符的绝对路径：%q", python)
		}
		if err := probe(python); err != nil {
			if o.Mode == ModeTray {
				return Result{}, fmt.Errorf("不能安装托盘：%w", err)
			}
			return Result{Reason: err.Error()}, nil
		}
	default:
		return Result{}, fmt.Errorf("操作界面的方式须为 auto、cli 或 tray：%q", o.Mode)
	}
	if len(o.Unit) == 0 {
		return Result{}, errors.New("缺少用户服务单元的内容")
	}
	// 先清掉旧版本，避免留下已删除的模块。
	if _, err := remove(root); err != nil {
		return Result{}, err
	}
	if err := copyTree(src, "qiao_tray", filepath.Join(root, LibDir, "qiao_tray")); err != nil {
		return Result{}, err
	}
	files := []struct {
		rel  string
		data []byte
		mode os.FileMode
	}{
		{Launcher, []byte(launcher(python)), 0o755},
		{UnitFile, o.Unit, 0o644},
		{DesktopFile, []byte(desktopEntry), 0o644},
	}
	for _, f := range files {
		if err := writeFile(filepath.Join(root, f.rel), f.data, f.mode); err != nil {
			return Result{}, err
		}
	}
	// 对所有用户的图形会话启用：等价于 systemctl --global enable，但不要求此刻有 systemd 在运行。
	want := filepath.Join(root, UnitWant)
	if err := os.MkdirAll(filepath.Dir(want), 0o755); err != nil {
		return Result{}, err
	}
	if err := os.Symlink("../qiao-tray.service", want); err != nil {
		return Result{}, err
	}
	return Result{Installed: true}, nil
}

// remove 只删本包装过的路径。
func remove(root string) (bool, error) {
	removed := false
	for _, rel := range []string{UnitWant, UnitFile, DesktopFile, Launcher} {
		err := os.Remove(filepath.Join(root, rel))
		if err == nil {
			removed = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return removed, err
		}
	}
	lib := filepath.Join(root, LibDir, "qiao_tray")
	if _, err := os.Lstat(lib); err == nil {
		removed = true
		if err := os.RemoveAll(lib); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func skip(name string) bool {
	return name == "tests" || name == "__pycache__" || name == "README.md" || strings.HasSuffix(name, ".pyc")
}

func copyTree(src fs.FS, from, to string) error {
	return fs.WalkDir(src, from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != from && skip(d.Name()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		dst := filepath.Join(to, strings.TrimPrefix(p, from))
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("托盘源码里有不是普通文件的条目：%s", p)
		}
		data, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		return writeFile(dst, data, 0o644)
	})
}

// writeFile 新建文件；已存在即失败（调用前已清理），不跟随别人预先放好的符号链接。
func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

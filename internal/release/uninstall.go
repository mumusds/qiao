package release

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// ErrNotInstalled 表示安装根里没有这个组件。
var ErrNotInstalled = errors.New("release: 没有装这个组件")

// Removed 是卸载一个组件的结果（路径都相对安装根）。
type Removed struct {
	Component, Version string
	Links              []string // 删掉的程序链接
	Units              []string // 删掉的单元文件
	KeptUnits          []string // 留下的单元文件：调用方要求留下的，或被改过、与包里的不同
}

// ShippedUnits 返回组件已解开的各个版本带来的单元：单元名 → 各版本里的内容。回退到旧版本以后，
// 新版本新增的单元仍在 etc/systemd/system，卸载时也要算上。
func ShippedUnits(root, component string) (map[string][][]byte, error) {
	rels := filepath.Join(root, OptDir, component, "releases")
	es, err := os.ReadDir(rels)
	if err != nil {
		return nil, err
	}
	units := map[string][][]byte{}
	for _, e := range es {
		if !e.IsDir() || !ValidVersion(e.Name()) {
			continue
		}
		d, err := Describe(root, component, e.Name())
		if err != nil {
			return nil, fmt.Errorf("%s：%w", e.Name(), err)
		}
		for _, u := range d.Units {
			data, err := os.ReadFile(filepath.Join(root, d.Dir, "systemd", u))
			if err != nil {
				return nil, err
			}
			units[u] = append(units[u], data)
		}
	}
	return units, nil
}

// Uninstall 删除一个组件的程序：usr/local/bin 里指向它的链接、它放进 etc/systemd/system 且与某个已解开版本里
// 相同的单元、opt/qiao/<组件>。keep 里的单元不删。状态目录与本机信任（发布根、高水位）不动（CL-06）。
func Uninstall(root, component string, keep []string) (*Removed, error) {
	if !slices.Contains(Components, component) {
		return nil, fmt.Errorf("release: 不认识的组件 %q", component)
	}
	v := CurrentVersion(root, component)
	if v == "" {
		return nil, ErrNotInstalled
	}
	shipped, err := ShippedUnits(root, component)
	if err != nil {
		return nil, err
	}
	res := &Removed{Component: component, Version: v}
	// 链接：只删指向本组件的（qiao-install 在网关包与客户端包里都有，链接指向最后装的那个组件）
	prefix := path.Join("../../..", OptDir, component) + "/"
	bin := filepath.Join(root, BinDir)
	es, err := os.ReadDir(bin)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range es {
		p := filepath.Join(bin, e.Name())
		if t, err := os.Readlink(p); err == nil && strings.HasPrefix(t, prefix) {
			if err := os.Remove(p); err != nil {
				return nil, err
			}
			res.Links = append(res.Links, filepath.Join("/", BinDir, e.Name()))
		}
	}
	// 两个组件都带的命令（qiao-install）只有一条链接，指向最后装的那个组件。刚才删掉的链接里，
	// 另一个仍装着的组件也有同名程序的，改指向它：不然那个组件还在，安装器却从 PATH 里消失了。
	for _, l := range res.Links {
		name := filepath.Base(l)
		for _, other := range Components {
			if other == component || CurrentVersion(root, other) == "" {
				continue
			}
			if _, err := os.Stat(filepath.Join(root, OptDir, other, "current", "bin", name)); err != nil {
				continue
			}
			if err := replaceLink(filepath.Join(bin, name), path.Join("../../..", OptDir, other, "current", "bin", name)); err != nil {
				return nil, err
			}
			break
		}
	}
	names := slices.Sorted(maps.Keys(shipped))
	for _, u := range names {
		p := filepath.Join(root, UnitDir, u)
		os.Remove(p + UnitNewSuffix) // 安装时因为单元被改过而放在旁边的新单元：程序都卸了，不再留
		if slices.Contains(keep, u) {
			res.KeptUnits = append(res.KeptUnits, filepath.Join("/", UnitDir, u))
			continue
		}
		have, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(shipped[u], func(want []byte) bool { return bytes.Equal(have, want) }) {
			res.KeptUnits = append(res.KeptUnits, filepath.Join("/", UnitDir, u))
			continue
		}
		if err := os.Remove(p); err != nil {
			return nil, err
		}
		if err := removeDropin(root, u); err != nil { // 状态目录的覆盖文件随单元一起删（statedir.go）
			return nil, err
		}
		res.Units = append(res.Units, filepath.Join("/", UnitDir, u))
	}
	if err := os.RemoveAll(filepath.Join(root, OptDir, component)); err != nil {
		return nil, err
	}
	os.Remove(filepath.Join(root, OptDir)) // 空了才删得掉
	return res, nil
}

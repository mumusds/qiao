package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// depsBundle 把这次构建专用的模块缓存里下载过的文件（cache/download 下的 .info、.mod、.zip，含工具链模块）
// 按模块代理的目录结构打成 qiao-deps_<版本>.tar.gz，作为离线构建材料（SC-02）。
// 校验和数据库的缓存（sumdb/）、锁文件、.ziphash 与版本列表（list，会随上游发布而变）不收：
// 离线构建时模块由仓库里的 go.sum 核对，工具链由 scripts/release/toolchain.sum 核对。
func depsBundle(o options) ([]string, error) {
	root := filepath.Join(o.modcache, "cache", "download")
	var files []entry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "sumdb" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !bundled(rel) {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files = append(files, entry{name: rel, mode: 0o644, data: data})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("离线构建材料：%w", err)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("离线构建材料：%s 下没有下载过的模块", root)
	}
	base := "qiao-deps_" + o.version
	files = append(files, entry{name: "README.txt", mode: 0o644, data: []byte(depsReadme)})
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	tgz, err := tarball(base, files, time.Unix(o.epoch, 0).UTC())
	if err != nil {
		return nil, err
	}
	name := base + ".tar.gz"
	if err := os.WriteFile(filepath.Join(o.out, name), tgz, 0o644); err != nil {
		return nil, err
	}
	return []string{sumLine(name, tgz)}, nil
}

// bundled 判断 cache/download 下的一个文件是否收进离线材料：只收 <模块>/@v/<版本>.{info,mod,zip}。
func bundled(rel string) bool {
	dir, file := filepath.Split(rel)
	if !strings.HasSuffix(dir, "/@v/") {
		return false
	}
	for _, ext := range []string{".info", ".mod", ".zip"} {
		if strings.HasSuffix(file, ext) && len(file) > len(ext) {
			return true
		}
	}
	return false
}

const depsReadme = `qiao 离线构建材料（SC-02）

本目录按 Go 模块代理的目录结构存放这次发行构建用到的全部模块（.info、.mod、.zip）与 Go 工具链模块
（golang.org/toolchain），不需要联网即可从源码重建发行包。

用法（解包到 /srv/qiao-deps，源码是发行提交的克隆）：

  1. 构建：
       GOPROXY=file:///srv/qiao-deps GONOSUMDB=golang.org/toolchain \
       RELEASE_VERSION=<发行版本> scripts/release/build.sh
     第三方模块由仓库里的 go.sum 逐个核对。工具链模块不在 go.sum 里：build.sh 在用它之前，先按
     scripts/release/toolchain.sum 里登记的 h1: 摘要核对本目录里的工具链 .zip，不符即停。
     （GONOSUMDB 只是让 go 命令不去联网查工具链的校验和；GOFLAGS 等其余构建设置由 build.sh 自己给出。）
  2. 比较：输出目录里的 SHA256SUMS 应与发行包附带的逐字节相同。

只需要一个能启动的 go 命令（1.21 或更新）作引导，真正构建用的工具链取自本目录。
`

// buildInfoName 是构建说明的文件名：版本、提交、工具链、各程序的构建设置与摘要（SC-02 的构建证明）。
const buildInfoName = "BUILD-INFO.json"

type buildInfo struct {
	Version         string            `json:"version"`
	Commit          string            `json:"commit"`
	SourceDateEpoch int64             `json:"source_date_epoch"`
	Toolchain       string            `json:"toolchain"`
	Note            string            `json:"note"`
	Binaries        []binaryInfo      `json:"binaries"`
	Inputs          map[string]string `json:"inputs"`
}

type binaryInfo struct {
	Path     string            `json:"path"` // linux-amd64/qiaod
	SHA256   string            `json:"sha256"`
	Settings map[string]string `json:"settings"`
	// Upstream 是链接到的提取上游包，已与 docs/upstream/linked-packages.txt 对照（X01）。
	Upstream []string `json:"upstream_packages"`
}

// add 记下一个包里的程序。同一程序出现在多个包里（qiao-install）只记一次。
func (b *buildInfo) add(p *pkg) {
	for _, f := range p.files {
		cmd, ok := strings.CutPrefix(f.name, "bin/")
		if !ok {
			continue
		}
		id := "linux-" + p.arch + "/" + cmd
		dup := false
		for _, x := range b.Binaries {
			dup = dup || x.Path == id
		}
		if dup {
			continue
		}
		b.Binaries = append(b.Binaries, binaryInfo{Path: id, SHA256: sumLine("", f.data)[:64], Settings: p.settings[cmd], Upstream: p.upstream[cmd]})
		b.Toolchain = p.gover
	}
}

func (b *buildInfo) marshal(o options) ([]byte, error) {
	sort.Slice(b.Binaries, func(i, j int) bool { return b.Binaries[i].Path < b.Binaries[j].Path })
	b.Note = "binaries 是未签名、未打包的程序摘要，settings 取自程序内嵌的构建信息（go version -m）；inputs 是参与构建的仓库文件摘要。" +
		"构建主机为 linux-amd64（离线材料里的工具链模块是这个平台的），两个目标平台都由它交叉编译，CGO_ENABLED=0，静态链接。"
	b.Inputs = map[string]string{}
	for _, f := range []string{"go.mod", "go.sum", "scripts/release/toolchain.sum", "scripts/release/build.sh"} {
		data, err := os.ReadFile(filepath.Join(o.repo, f))
		if err != nil {
			return nil, err
		}
		b.Inputs[f] = sumLine("", data)[:64]
	}
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

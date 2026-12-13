// relkit 把 scripts/release/build.sh 构建好的二进制打成发行包，为每个包生成 SPDX 2.3 SBOM 与第三方许可证全文，
// 并把本次构建用到的模块与工具链打成离线构建材料（M3-A；SC-01、SC-02）。
// 只用标准库，不联网：许可证原文与离线材料都取自 build.sh 这次构建专用的模块缓存。
//
// 产出全部由输入决定：文件按名字排序，时间一律取提交时间（SOURCE_DATE_EPOCH），属主为 0，gzip 不写文件名与时间。
// 同一提交、同一工具链在别的路径、别的用户、别的时区下重建，得到逐字节相同的产物（scripts/release/rebuild.sh 核对）。
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"time"
)

// component 是一个组件包：装在哪类主机上、带哪些程序与单元文件。
type component struct {
	name  string
	cmds  []string
	units []string
	// runtime 是不随包分发、由系统提供的运行依赖，只记进 SBOM。
	runtime []external
}

type external struct{ name, comment string }

var components = []component{
	{name: "qiao-gateway", cmds: []string{"qiao-gateway", "qiao-install"}, units: []string{"qiao-gateway.service"}},
	{name: "qiao-client", cmds: []string{"qiaod", "qiaoctl", "qiao-install"}, units: []string{"qiaod.service", "qiao-guard.service"},
		runtime: []external{
			{"nftables", "出站保护（L140）由系统的 nft 装入（qiaod 与 qiao-guard.service），不随包分发"},
			{"python3", "托盘（ADR 0006）运行时由系统提供，不随包分发；没有图形桌面的主机不需要"},
			{"PyGObject", "同上（python3-gi）"},
			{"GTK 4", "同上（gir1.2-gtk-4.0）"},
		}},
	{name: "qiao-admin", cmds: []string{"qiao-admin"}, units: []string{"qiao-signer.service"}},
}

var arches = []string{"amd64", "arm64"}

const modulePath = "github.com/mumusds/qiao"

// nebulaPkg 是提取的上游代码；它属于本仓库的主模块，buildinfo 里看不到，按导入关系单独记。
const nebulaPkg = modulePath + "/third_party/nebula"

type options struct {
	version, commit, repo, build, out, modcache string
	epoch                                       int64
}

func main() {
	var o options
	flag.StringVar(&o.version, "version", "", "发行版本，例如 v1.0.0-rc.1")
	flag.StringVar(&o.commit, "commit", "", "完整的提交编号")
	flag.Int64Var(&o.epoch, "epoch", -1, "提交时间（SOURCE_DATE_EPOCH）")
	flag.StringVar(&o.repo, "repo", ".", "仓库根目录")
	flag.StringVar(&o.build, "build", "", "build.sh 的构建目录（内有 linux-amd64/、linux-arm64/）")
	flag.StringVar(&o.modcache, "modcache", "", "这次构建专用的模块缓存（GOMODCACHE）")
	flag.StringVar(&o.out, "out", "", "输出目录")
	flag.Parse()
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, "relkit："+err.Error())
		os.Exit(1)
	}
}

var versionRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)
var commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

func run(o options) error {
	if !versionRE.MatchString(o.version) {
		return fmt.Errorf("版本 %q 须形如 v1.0.0 或 v1.0.0-rc.1", o.version)
	}
	if !commitRE.MatchString(o.commit) || o.epoch < 0 || o.build == "" || o.out == "" || o.modcache == "" {
		return errors.New("缺少 -commit（40 位）、-epoch、-build、-modcache 或 -out")
	}
	goroot, err := goEnv("GOROOT")
	if err != nil {
		return err
	}
	var sums []string
	info := buildInfo{Version: o.version, Commit: o.commit, SourceDateEpoch: o.epoch}
	for _, arch := range arches {
		for _, c := range components {
			files, err := packageFiles(o, c, arch, o.modcache, goroot)
			if err != nil {
				return fmt.Errorf("%s linux-%s：%w", c.name, arch, err)
			}
			names, err := files.write(o)
			if err != nil {
				return err
			}
			sums = append(sums, names...)
			info.add(files)
		}
	}
	deps, err := depsBundle(o)
	if err != nil {
		return err
	}
	sums = append(sums, deps...)
	raw, err := info.marshal(o)
	if err != nil {
		return err
	}
	sums = append(sums, sumLine(buildInfoName, raw))
	if err := os.WriteFile(filepath.Join(o.out, buildInfoName), raw, 0o644); err != nil {
		return err
	}
	sort.Slice(sums, func(i, j int) bool { return sums[i][66:] < sums[j][66:] })
	return os.WriteFile(filepath.Join(o.out, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o644)
}

func sumLine(name string, data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:]) + "  " + name
}

// pkg 是一个待写出的组件包。
type pkg struct {
	base  string // qiao-client_v1.0.0-rc.1_linux-amd64
	comp  component
	arch  string
	files []entry // 包内文件，路径相对于顶层目录
	links map[string][]dep
	// settings 是各程序内嵌的构建设置（go version -m 的 build 行），记进 BUILD-INFO.json。
	settings map[string]map[string]string
	// upstream 是各程序链接的提取上游包（X01），记进 BUILD-INFO.json。
	upstream map[string][]string
	modules  []dep // 全部被链接的第三方模块（去重、排序）
	gover    string
	nebula   bool
	repo     string
}

type entry struct {
	name string
	mode int64
	data []byte
}

type dep struct {
	path, version, sum string
}

func packageFiles(o options, c component, arch, modcache, goroot string) (*pkg, error) {
	p := &pkg{base: c.name + "_" + o.version + "_linux-" + arch, comp: c, arch: arch, links: map[string][]dep{}, settings: map[string]map[string]string{}, upstream: map[string][]string{}, repo: o.repo}
	seen := map[string]dep{}
	for _, cmd := range c.cmds {
		bin := filepath.Join(o.build, "linux-"+arch, cmd)
		data, err := os.ReadFile(bin)
		if err != nil {
			return nil, err
		}
		bi, err := buildinfo.ReadFile(bin)
		if err != nil {
			return nil, fmt.Errorf("%s 读不出构建信息：%w", cmd, err)
		}
		if err := checkBuild(bi, o, arch, cmd); err != nil {
			return nil, err
		}
		if err := checkBinary(data, o, cmd); err != nil {
			return nil, err
		}
		p.settings[cmd] = map[string]string{}
		for _, s := range bi.Settings {
			p.settings[cmd][s.Key] = s.Value
		}
		if p.gover == "" {
			p.gover = bi.GoVersion
		} else if p.gover != bi.GoVersion {
			return nil, fmt.Errorf("%s 的工具链 %s 与同包其他程序 %s 不同", cmd, bi.GoVersion, p.gover)
		}
		for _, d := range bi.Deps {
			if d.Replace != nil {
				return nil, fmt.Errorf("%s 链接的 %s 被 replace，发行构建不接受", cmd, d.Path)
			}
			if _, ok := moduleLicenses[d.Path]; !ok {
				return nil, fmt.Errorf("%s 链接的 %s@%s 不在许可证对照表里（scripts/release/relkit/licenses.go）", cmd, d.Path, d.Version)
			}
			x := dep{d.Path, d.Version, d.Sum}
			p.links[cmd] = append(p.links[cmd], x)
			seen[d.Path] = x
		}
		neb, err := upstreamPackages(o.repo, cmd, arch)
		if err != nil {
			return nil, err
		}
		if err := checkUpstream(o.repo, cmd, neb); err != nil {
			return nil, err
		}
		p.upstream[cmd] = neb
		if len(neb) > 0 {
			p.links[cmd] = append(p.links[cmd], dep{path: nebulaPkg})
			p.nebula = true
		}
		p.files = append(p.files, entry{name: "bin/" + cmd, mode: 0o755, data: data})
	}
	for _, d := range seen {
		p.modules = append(p.modules, d)
	}
	sort.Slice(p.modules, func(i, j int) bool { return p.modules[i].path < p.modules[j].path })
	for _, u := range c.units {
		data, err := os.ReadFile(filepath.Join(o.repo, "deploy", "systemd", u))
		if err != nil {
			return nil, err
		}
		p.files = append(p.files, entry{name: "systemd/" + u, mode: 0o644, data: data})
	}
	for _, f := range []string{"LICENSE", "NOTICE"} {
		data, err := os.ReadFile(filepath.Join(o.repo, f))
		if err != nil {
			return nil, err
		}
		p.files = append(p.files, entry{name: f, mode: 0o644, data: data})
	}
	third, err := p.thirdParty(modcache, goroot)
	if err != nil {
		return nil, err
	}
	p.files = append(p.files, entry{name: "THIRD_PARTY_LICENSES", mode: 0o644, data: third})
	sort.Slice(p.files, func(i, j int) bool { return p.files[i].name < p.files[j].name })
	return p, nil
}

// checkBuild 按嵌入的构建信息核对二进制确实是本次发行构建：静态、去路径、对应提交、工作区干净、没有故障注入标签。
// -trimpath 时 go 不在构建信息里记 -ldflags（它可能含路径），链接参数的效果由 checkBinary 从二进制本身核对。
func checkBuild(bi *debug.BuildInfo, o options, arch, cmd string) error {
	set := map[string]string{}
	for _, s := range bi.Settings {
		set[s.Key] = s.Value
	}
	want := map[string]string{
		"CGO_ENABLED": "0", "-trimpath": "true", "GOOS": "linux", "GOARCH": arch,
		"vcs": "git", "vcs.revision": o.commit, "vcs.modified": "false",
	}
	for k, v := range want {
		if set[k] != v {
			return fmt.Errorf("%s 的构建设置 %s=%q，应为 %q", cmd, k, set[k], v)
		}
	}
	level := map[string]string{"amd64": "GOAMD64", "arm64": "GOARM64"}[arch]
	if level == "" || set[level] != map[string]string{"amd64": "v1", "arm64": "v8.0"}[arch] {
		return fmt.Errorf("%s 的指令集级别 %s=%q 不是发行约定的最低级别", cmd, level, set[level])
	}
	if strings.Contains(set["-tags"], "qiaofault") {
		return fmt.Errorf("%s 带了故障注入标签 qiaofault", cmd)
	}
	if bi.Path != modulePath+"/cmd/"+cmd {
		return fmt.Errorf("%s 的主包是 %s", cmd, bi.Path)
	}
	return nil
}

// checkBinary 从二进制本身核对链接参数的效果：没有构建 ID（-buildid=）、没有符号表与调试信息（-s -w）、
// 带有本次的发行版本与提交（-X）。
func checkBinary(data []byte, o options, cmd string) error {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("%s 不是 ELF 文件：%w", cmd, err)
	}
	defer f.Close()
	if sec := f.Section(".note.go.buildid"); sec != nil {
		return fmt.Errorf("%s 带有构建 ID（应以 -ldflags -buildid= 构建）", cmd)
	}
	for _, sec := range f.Sections {
		if sec.Name == ".symtab" || strings.HasPrefix(sec.Name, ".debug_") || strings.HasPrefix(sec.Name, ".zdebug_") {
			return fmt.Errorf("%s 带有符号表或调试信息 %s（应以 -ldflags \"-s -w\" 构建）", cmd, sec.Name)
		}
	}
	// 构建信息里本来就有完整的提交号（vcs.revision），打了同名标签时还有主模块的版本号：只查“出现过”等于没查。
	// -X 写入的是单独的字符串：12 位提交号后面不接完整提交号的其余部分；版本号前面不是构建信息里分隔字段的制表符。
	short, rest := []byte(o.commit[:12]), []byte(o.commit[12:])
	if !occurs(data, short, func(i int) bool { return !bytes.HasPrefix(data[i+len(short):], rest) }) {
		return fmt.Errorf("%s 里找不到单独的 %q（提交须以 -X 写入）", cmd, short)
	}
	if !occurs(data, []byte(o.version), func(i int) bool { return i == 0 || data[i-1] != '\t' }) {
		return fmt.Errorf("%s 里找不到单独的 %q（发行版本须以 -X 写入）", cmd, o.version)
	}
	return nil
}

// occurs 报告 w 在 data 里是否有一处出现满足 ok（参数是出现的位置）。
func occurs(data, w []byte, ok func(i int) bool) bool {
	for off := 0; ; {
		i := bytes.Index(data[off:], w)
		if i < 0 {
			return false
		}
		if ok(off + i) {
			return true
		}
		off += i + 1
	}
}

// upstreamVersion 读提取的上游版本（third_party/nebula/UPSTREAM 的第二列，由 scripts/upstream/extract.sh 写出）：
// SBOM 与许可证清单里的版本跟着它走，升级上游时不会留下旧版本号。
func upstreamVersion(repo string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(repo, "third_party", "nebula", "UPSTREAM"))
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(raw))
	if len(f) != 4 || f[0] != "github.com/slackhq/nebula" || !strings.HasPrefix(f[1], "v") {
		return "", fmt.Errorf("third_party/nebula/UPSTREAM 的格式不对：%q", strings.TrimSpace(string(raw)))
	}
	return f[1], nil
}

// upstreamPackages 列出程序按发行构建的平台与设置链接到的提取上游包（写作 nebula/…，排序）。
func upstreamPackages(repo, cmd, arch string) ([]string, error) {
	c := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", "./cmd/"+cmd)
	c.Dir = repo
	c.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	out, err := c.Output()
	if err != nil {
		return nil, fmt.Errorf("go list ./cmd/%s：%w", cmd, err)
	}
	var pkgs []string
	for _, l := range strings.Split(string(out), "\n") {
		if l == nebulaPkg || strings.HasPrefix(l, nebulaPkg+"/") {
			pkgs = append(pkgs, strings.TrimPrefix(l, modulePath+"/third_party/"))
		}
	}
	sort.Strings(pkgs)
	return pkgs, nil
}

// tunnelCmds 是承载隧道的程序：它们链接的上游包须与来源清单逐项一致；其余程序只许链接证书包（X01、REUSE-01）。
var tunnelCmds = map[string]bool{"qiaod": true, "qiao-gateway": true}

var certOnly = []string{"nebula/cert", "nebula/cert/p256"}

// checkUpstream 把程序实际链接的上游包与 docs/upstream/linked-packages.txt 对照（X01）。
// 上游的进程入口（nebula/cmd/…）不在清单里，链接了就失败。
func checkUpstream(repo, cmd string, pkgs []string) error {
	raw, err := os.ReadFile(filepath.Join(repo, "docs", "upstream", "linked-packages.txt"))
	if err != nil {
		return err
	}
	want := strings.Fields(string(raw))
	sort.Strings(want)
	if tunnelCmds[cmd] {
		if strings.Join(pkgs, " ") != strings.Join(want, " ") {
			return fmt.Errorf("%s 链接的上游包 %v 与来源清单 %v 不一致", cmd, pkgs, want)
		}
		return nil
	}
	for _, x := range pkgs {
		if !slices.Contains(certOnly, x) {
			return fmt.Errorf("%s 链接了证书包以外的上游包 %s", cmd, x)
		}
	}
	return nil
}

func goEnv(k string) (string, error) {
	out, err := exec.Command("go", "env", k).Output()
	if err != nil {
		return "", fmt.Errorf("go env %s：%w", k, err)
	}
	v := strings.TrimSpace(string(out))
	if v == "" {
		return "", fmt.Errorf("go env %s 为空", k)
	}
	return v, nil
}

// escapeModule 按模块缓存的规则转义路径：大写字母写成 ! 加小写。
func escapeModule(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// licenseFiles 返回目录根部的许可证类文件（按名字排序）。一个都没有时报错。
func licenseFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		low := strings.ToLower(e.Name())
		for _, pre := range licenseFilePrefixes {
			if strings.HasPrefix(low, pre) {
				out = append(out, e.Name())
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s 里没有许可证文件", dir)
	}
	sort.Strings(out)
	return out, nil
}

const rule = "================================================================================\n"

// thirdParty 生成 THIRD_PARTY_LICENSES：本包程序链接到的每个第三方组件的标识与许可证全文。
func (p *pkg) thirdParty(modcache, goroot string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("本包中的程序是静态链接的，内含以下第三方组件。逐项列出版本、SPDX 许可证标识与许可证原文。\n")
	b.WriteString("机器可读的清单见同名的 .spdx.json。\n\n")
	section := func(title, id, dir string, files []string) error {
		fmt.Fprintf(&b, "%s%s\nSPDX-License-Identifier: %s\n", rule, title, id)
		for _, f := range files {
			data, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "\n--- %s ---\n\n", f)
			b.Write(bytes.TrimRight(data, "\n"))
			b.WriteString("\n")
		}
		b.WriteString("\n")
		return nil
	}
	if err := section("Go 工具链与标准库 "+p.gover, "BSD-3-Clause", goroot, []string{"LICENSE", "PATENTS"}); err != nil {
		return nil, err
	}
	if p.nebula {
		ver, err := upstreamVersion(p.repo)
		if err != nil {
			return nil, err
		}
		if err := section("github.com/slackhq/nebula "+ver+"（裁剪提取，见 third_party/nebula/CHANGES.md）", "MIT",
			filepath.Join(p.repo, "third_party", "nebula"), []string{"LICENSE"}); err != nil {
			return nil, err
		}
	}
	for _, d := range p.modules {
		dir := filepath.Join(modcache, escapeModule(d.path)+"@"+d.version)
		files, err := licenseFiles(dir)
		if err != nil {
			return nil, fmt.Errorf("%s@%s：%w（先运行 go mod download）", d.path, d.version, err)
		}
		var all []byte
		for _, f := range files {
			data, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil {
				return nil, err
			}
			all = append(append(all, data...), '\n')
		}
		if err := checkMarkers(moduleLicenses[d.path], all); err != nil {
			return nil, fmt.Errorf("%s@%s：%w", d.path, d.version, err)
		}
		if err := section(d.path+" "+d.version, moduleLicenses[d.path], dir, files); err != nil {
			return nil, err
		}
	}
	return b.Bytes(), nil
}

// checkMarkers 核对许可证原文与对照表里的标识相符：表达式里的每个标识，原文里都要有它的特征句。
// 模块换了许可证而对照表没跟着改时，打包在这里失败（默认拒绝）。
func checkMarkers(expr string, text []byte) error {
	norm := strings.Join(strings.Fields(strings.ToLower(string(text))), " ")
	for _, id := range strings.Split(expr, " AND ") {
		marks, ok := licenseMarkers[id]
		if !ok {
			return fmt.Errorf("许可证标识 %q 没有特征句，不能认定", id)
		}
		for _, m := range marks {
			if !strings.Contains(norm, m) {
				return fmt.Errorf("许可证原文里没有 %s 的特征句 %q", id, m)
			}
		}
	}
	return nil
}

// write 写出 <base>.tar.gz 与 <base>.spdx.json，返回两行 SHA256SUMS。
func (p *pkg) write(o options) ([]string, error) {
	mtime := time.Unix(o.epoch, 0).UTC()
	tgz, err := tarball(p.base, p.files, mtime)
	if err != nil {
		return nil, err
	}
	sbom, err := p.spdx(o, mtime, tgz)
	if err != nil {
		return nil, err
	}
	var sums []string
	for _, f := range []struct {
		name string
		data []byte
	}{{p.base + ".tar.gz", tgz}, {p.base + ".spdx.json", sbom}} {
		if err := os.WriteFile(filepath.Join(o.out, f.name), f.data, 0o644); err != nil {
			return nil, err
		}
		sums = append(sums, sumLine(f.name, f.data))
	}
	return sums, nil
}

// tarball 按规范化方式打包：目录与文件按路径排序，时间取提交时间，属主 0/0、不写用户名，gzip 不写文件名与时间。
func tarball(base string, files []entry, mtime time.Time) ([]byte, error) {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	dirs := map[string]bool{base + "/": true}
	for _, f := range files {
		for d := path.Dir(f.name); d != "."; d = path.Dir(d) {
			dirs[base+"/"+d+"/"] = true
		}
	}
	type item struct {
		name string
		e    *entry
	}
	var items []item
	for d := range dirs {
		items = append(items, item{name: d})
	}
	for i := range files {
		items = append(items, item{name: base + "/" + files[i].name, e: &files[i]})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].name < items[j].name })
	for _, it := range items {
		h := &tar.Header{Name: it.name, ModTime: mtime, Typeflag: tar.TypeDir, Mode: 0o755}
		if it.e != nil {
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, it.e.mode, int64(len(it.e.data))
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if it.e != nil {
			if _, err := tw.Write(it.e.data); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	zw, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(raw.Bytes()); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// SPDX 2.3 的 JSON 结构（只写用到的字段）。
type spdxDoc struct {
	SPDXVersion       string          `json:"spdxVersion"`
	DataLicense       string          `json:"dataLicense"`
	SPDXID            string          `json:"SPDXID"`
	Name              string          `json:"name"`
	DocumentNamespace string          `json:"documentNamespace"`
	CreationInfo      spdxCreation    `json:"creationInfo"`
	DocumentDescribes []string        `json:"documentDescribes"`
	Packages          []spdxPackage   `json:"packages"`
	Files             []spdxFile      `json:"files"`
	Relationships     []spdxRel       `json:"relationships"`
	Extracted         []spdxExtracted `json:"hasExtractedLicensingInfos,omitempty"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
	Comment  string   `json:"comment,omitempty"`
}

type spdxPackage struct {
	SPDXID           string         `json:"SPDXID"`
	Name             string         `json:"name"`
	VersionInfo      string         `json:"versionInfo,omitempty"`
	Supplier         string         `json:"supplier,omitempty"`
	DownloadLocation string         `json:"downloadLocation"`
	FilesAnalyzed    bool           `json:"filesAnalyzed"`
	VerificationCode *spdxVerifCode `json:"packageVerificationCode,omitempty"`
	LicenseConcluded string         `json:"licenseConcluded"`
	LicenseDeclared  string         `json:"licenseDeclared"`
	CopyrightText    string         `json:"copyrightText"`
	PrimaryPurpose   string         `json:"primaryPackagePurpose,omitempty"`
	ExternalRefs     []spdxExtRef   `json:"externalRefs,omitempty"`
	Comment          string         `json:"comment,omitempty"`
	HasFiles         []string       `json:"hasFiles,omitempty"`
}

type spdxVerifCode struct {
	Value string `json:"packageVerificationCodeValue"`
}

type spdxExtRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

type spdxFile struct {
	SPDXID           string         `json:"SPDXID"`
	FileName         string         `json:"fileName"`
	Checksums        []spdxChecksum `json:"checksums"`
	LicenseConcluded string         `json:"licenseConcluded"`
	CopyrightText    string         `json:"copyrightText"`
}

type spdxChecksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}

type spdxRel struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}

type spdxExtracted struct {
	LicenseID     string `json:"licenseId"`
	ExtractedText string `json:"extractedText"`
	Name          string `json:"name"`
}

var idUnsafe = regexp.MustCompile(`[^A-Za-z0-9.-]`)

func spdxID(kind, name string) string {
	return "SPDXRef-" + kind + "-" + idUnsafe.ReplaceAllString(name, "-")
}

// spdx 生成这个包的 SBOM：包内每个文件的摘要，每个程序静态链接的模块（带 go.sum 的 h1: 摘要），
// 工具链、提取的 Nebula、SQLite 引擎，以及由系统提供的运行依赖。
func (p *pkg) spdx(o options, created time.Time, tgz []byte) ([]byte, error) {
	sum := sha256.Sum256(tgz)
	root := spdxID("Package", p.comp.name)
	doc := spdxDoc{
		SPDXVersion: "SPDX-2.3", DataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT", Name: p.base,
		DocumentNamespace: "https://" + modulePath + "/spdx/" + p.base + "-" + hex.EncodeToString(sum[:8]),
		CreationInfo: spdxCreation{
			Created:  created.Format(time.RFC3339),
			Creators: []string{"Tool: qiao-relkit"},
			Comment:  "生成时间取提交时间（SOURCE_DATE_EPOCH），以便重建结果逐字节相同。包文件 " + p.base + ".tar.gz 的 SHA-256：" + hex.EncodeToString(sum[:]),
		},
		DocumentDescribes: []string{root},
	}
	var sha1s []string
	var fileIDs []string
	for _, f := range p.files {
		s1, s256 := sha1.Sum(f.data), sha256.Sum256(f.data)
		id := spdxID("File", f.name)
		fileIDs = append(fileIDs, id)
		sha1s = append(sha1s, hex.EncodeToString(s1[:]))
		lic := "NOASSERTION"
		if strings.HasPrefix(f.name, "bin/") || strings.HasPrefix(f.name, "systemd/") {
			lic = "Apache-2.0"
		}
		doc.Files = append(doc.Files, spdxFile{
			SPDXID: id, FileName: "./" + f.name, LicenseConcluded: lic, CopyrightText: "NOASSERTION",
			Checksums: []spdxChecksum{{"SHA1", hex.EncodeToString(s1[:])}, {"SHA256", hex.EncodeToString(s256[:])}},
		})
		doc.Relationships = append(doc.Relationships, spdxRel{root, "CONTAINS", id})
	}
	sort.Strings(sha1s)
	vc := sha1.Sum([]byte(strings.Join(sha1s, "")))
	doc.Packages = append(doc.Packages, spdxPackage{
		SPDXID: root, Name: p.comp.name, VersionInfo: o.version, Supplier: "Organization: qiao Authors",
		DownloadLocation: "NOASSERTION", FilesAnalyzed: true, VerificationCode: &spdxVerifCode{hex.EncodeToString(vc[:])},
		LicenseConcluded: "Apache-2.0", LicenseDeclared: "Apache-2.0", CopyrightText: "Copyright 2026 The qiao Authors",
		PrimaryPurpose: "APPLICATION", HasFiles: fileIDs,
		ExternalRefs: []spdxExtRef{{"PACKAGE-MANAGER", "purl", "pkg:golang/" + modulePath + "@" + o.version}},
		Comment:      "linux-" + p.arch + "，提交 " + o.commit + "。网站与托盘资源是本项目自有的，内嵌在程序里，不另列。",
	})
	goID := spdxID("Package", "go")
	doc.Packages = append(doc.Packages, spdxPackage{
		SPDXID: goID, Name: "go", VersionInfo: p.gover, DownloadLocation: "NOASSERTION",
		LicenseConcluded: "BSD-3-Clause", LicenseDeclared: "BSD-3-Clause", CopyrightText: "NOASSERTION",
		PrimaryPurpose: "LIBRARY", Comment: "Go 工具链与标准库，静态链接",
		ExternalRefs: []spdxExtRef{{"PACKAGE-MANAGER", "purl", "pkg:golang/stdlib@" + p.gover}},
	})
	if p.nebula {
		patches, err := patchDigests(o.repo)
		if err != nil {
			return nil, err
		}
		ver, err := upstreamVersion(o.repo)
		if err != nil {
			return nil, err
		}
		doc.Packages = append(doc.Packages, spdxPackage{
			SPDXID: spdxID("Package", "nebula"), Name: "github.com/slackhq/nebula", VersionInfo: ver,
			DownloadLocation: "NOASSERTION", LicenseConcluded: "MIT", LicenseDeclared: "MIT", CopyrightText: "NOASSERTION",
			PrimaryPurpose: "LIBRARY",
			ExternalRefs:   []spdxExtRef{{"PACKAGE-MANAGER", "purl", "pkg:golang/github.com/slackhq/nebula@" + ver}},
			Comment: "按 ADR 0009 裁剪提取在 third_party/nebula（属于本仓库主模块）。补丁、登记的上游回移（ADR 0024）与原子化补丁（ADR 0025）的 SHA-256：" + patches +
				"。改动清单见 third_party/nebula/CHANGES.md，与上游的关系由 make upstream-check 核对。",
		})
	}
	ids := map[string]string{goID: goID}
	for _, d := range p.modules {
		id := spdxID("Package", d.path)
		ids[d.path] = id
		comment := "go.sum " + d.sum
		lic := moduleLicenses[d.path]
		if d.path == "modernc.org/sqlite" {
			comment += "；内含由 C 转译的 SQLite " + sqliteVersion
		}
		doc.Packages = append(doc.Packages, spdxPackage{
			SPDXID: id, Name: d.path, VersionInfo: d.version, DownloadLocation: "NOASSERTION",
			LicenseConcluded: lic, LicenseDeclared: lic, CopyrightText: "NOASSERTION", PrimaryPurpose: "LIBRARY",
			ExternalRefs: []spdxExtRef{{"PACKAGE-MANAGER", "purl", "pkg:golang/" + d.path + "@" + d.version}},
			Comment:      comment,
		})
	}
	for _, cmd := range p.comp.cmds {
		fid := spdxID("File", "bin/"+cmd)
		doc.Relationships = append(doc.Relationships, spdxRel{fid, "STATIC_LINK", goID})
		for _, d := range p.links[cmd] {
			if d.path == nebulaPkg {
				doc.Relationships = append(doc.Relationships, spdxRel{fid, "STATIC_LINK", spdxID("Package", "nebula")})
				continue
			}
			doc.Relationships = append(doc.Relationships, spdxRel{fid, "STATIC_LINK", ids[d.path]})
		}
	}
	for _, x := range p.comp.runtime {
		id := spdxID("Package", "runtime-"+x.name)
		doc.Packages = append(doc.Packages, spdxPackage{
			SPDXID: id, Name: x.name, DownloadLocation: "NOASSERTION", LicenseConcluded: "NOASSERTION",
			LicenseDeclared: "NOASSERTION", CopyrightText: "NOASSERTION", Comment: x.comment,
		})
		doc.Relationships = append(doc.Relationships, spdxRel{root, "DEPENDS_ON", id})
	}
	if _, ok := ids["modernc.org/sqlite"]; ok {
		doc.Extracted = append(doc.Extracted, spdxExtracted{
			LicenseID: "LicenseRef-SQLite-public-domain", Name: "SQLite public domain dedication",
			ExtractedText: "SQLite Is Public Domain. All of the code and documentation in SQLite has been dedicated to the public domain by the authors. 全文见 THIRD_PARTY_LICENSES 中 modernc.org/sqlite 一节的 LICENSE-SQLITE。",
		})
	}
	doc.Relationships = append([]spdxRel{{"SPDXRef-DOCUMENT", "DESCRIBES", root}}, doc.Relationships...)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// patchDigests 列出 third_party/nebula/patches 下每个补丁文件的 SHA-256（按路径排序）。
func patchDigests(repo string) (string, error) {
	base := filepath.Join(repo, "third_party", "nebula", "patches")
	var parts []string
	err := filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, p)
		s := sha256.Sum256(data)
		parts = append(parts, filepath.ToSlash(rel)+" "+hex.EncodeToString(s[:]))
		return nil
	})
	if err != nil {
		return "", err
	}
	if len(parts) == 0 {
		return "", errors.New("third_party/nebula/patches 下没有补丁")
	}
	sort.Strings(parts)
	return strings.Join(parts, "；"), nil
}

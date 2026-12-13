package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// goModRequires 读出仓库 go.mod 里 require 的全部模块。
func goModRequires(t *testing.T) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	req := map[string]bool{}
	in := false
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 0:
		case f[0] == "require" && len(f) >= 2 && f[1] == "(":
			in = true
		case f[0] == "require" && len(f) >= 3:
			req[f[1]] = true
		case in && f[0] == ")":
			in = false
		case in:
			req[f[0]] = true
		}
	}
	if len(req) == 0 {
		t.Fatal("go.mod 里没有 require")
	}
	return req
}

// TestLicenseTable：go.mod 里每个模块都在许可证对照表里（新依赖须先认定许可证），表里也没有已不用的模块；
// 每个标识都有特征句。
func TestLicenseTable(t *testing.T) {
	req := goModRequires(t)
	for m := range req {
		if _, ok := moduleLicenses[m]; !ok {
			t.Errorf("go.mod 里的 %s 不在许可证对照表里", m)
		}
	}
	for m, expr := range moduleLicenses {
		if !req[m] {
			t.Errorf("对照表里的 %s 已不在 go.mod 里", m)
		}
		for _, id := range strings.Split(expr, " AND ") {
			if _, ok := licenseMarkers[id]; !ok {
				t.Errorf("%s 的标识 %q 没有特征句", m, id)
			}
		}
	}
}

func TestCheckMarkers(t *testing.T) {
	mit := []byte("Permission is hereby granted,\n  free of charge, to any person")
	bsd := []byte("Redistribution and use in source and binary forms ... Neither the name of x")
	if err := checkMarkers("MIT", mit); err != nil {
		t.Error(err)
	}
	if err := checkMarkers("MIT AND BSD-3-Clause", append(mit, bsd...)); err != nil {
		t.Error(err)
	}
	if checkMarkers("BSD-3-Clause", mit) == nil {
		t.Error("MIT 原文不应被认作 BSD-3-Clause")
	}
	if checkMarkers("MIT AND BSD-3-Clause", mit) == nil {
		t.Error("缺一种许可证的原文应失败")
	}
	if checkMarkers("GPL-3.0-only", mit) == nil {
		t.Error("没有特征句的标识应失败")
	}
}

// TestSQLiteVersion 用实际链接的驱动核对 SBOM 里写的 SQLite 引擎版本。
func TestSQLiteVersion(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v string
	if err := db.QueryRow("select sqlite_version()").Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != sqliteVersion {
		t.Errorf("链接的 SQLite 是 %s，licenses.go 写的是 %s", v, sqliteVersion)
	}
}

func TestEscapeModule(t *testing.T) {
	for in, want := range map[string]string{
		"github.com/DefinedNet/netlink": "github.com/!defined!net/netlink",
		"golang.org/x/sys":              "golang.org/x/sys",
	} {
		if got := escapeModule(in); got != want {
			t.Errorf("%s → %s，应为 %s", in, got, want)
		}
	}
}

func TestBundled(t *testing.T) {
	for rel, want := range map[string]bool{
		"golang.org/x/sys/@v/v0.49.0.zip":                         true,
		"golang.org/x/sys/@v/v0.49.0.mod":                         true,
		"golang.org/x/sys/@v/v0.49.0.info":                        true,
		"golang.org/x/sys/@v/v0.49.0.ziphash":                     false,
		"golang.org/x/sys/@v/v0.49.0.lock":                        false,
		"golang.org/x/sys/@v/list":                                false,
		"golang.org/toolchain/@v/v0.0.1-go1.27.4.linux-amd64.zip": true,
		"sumdb/sum.golang.org/latest":                             false,
		"golang.org/x/sys/@v/.zip":                                false,
	} {
		if got := bundled(rel); got != want {
			t.Errorf("%s：%v，应为 %v", rel, got, want)
		}
	}
}

// TestTarballCanonical：同样的输入两次打包逐字节相同；gzip 不带文件名与时间，tar 里时间一律为提交时间、属主 0、不写用户名。
func TestTarballCanonical(t *testing.T) {
	mtime := time.Unix(1765400000, 0).UTC()
	files := []entry{
		{name: "bin/qiaod", mode: 0o755, data: []byte("ELF")},
		{name: "LICENSE", mode: 0o644, data: []byte("Apache")},
		{name: "systemd/qiaod.service", mode: 0o644, data: []byte("[Unit]")},
	}
	a, err := tarball("qiao-client_v1.0.0_linux-amd64", files, mtime)
	if err != nil {
		t.Fatal(err)
	}
	// 输入顺序不同，结果也相同
	rev := []entry{files[2], files[0], files[1]}
	b, err := tarball("qiao-client_v1.0.0_linux-amd64", rev, mtime)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("同样的输入打出的包不同")
	}
	zr, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	if zr.Name != "" || !zr.ModTime.IsZero() {
		t.Errorf("gzip 头带了文件名 %q 或时间 %v", zr.Name, zr.ModTime)
	}
	tr := tar.NewReader(zr)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if !h.ModTime.Equal(mtime) || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s：时间 %v，属主 %d/%d %q/%q", h.Name, h.ModTime, h.Uid, h.Gid, h.Uname, h.Gname)
		}
	}
	want := []string{
		"qiao-client_v1.0.0_linux-amd64/", "qiao-client_v1.0.0_linux-amd64/LICENSE",
		"qiao-client_v1.0.0_linux-amd64/bin/", "qiao-client_v1.0.0_linux-amd64/bin/qiaod",
		"qiao-client_v1.0.0_linux-amd64/systemd/", "qiao-client_v1.0.0_linux-amd64/systemd/qiaod.service",
	}
	if strings.Join(names, "\n") != strings.Join(want, "\n") {
		t.Errorf("包内顺序：%v", names)
	}
}

func TestCheckBuild(t *testing.T) {
	o := options{version: "v1.0.0-rc.1", commit: strings.Repeat("a", 40)}
	good := func() *debug.BuildInfo {
		return &debug.BuildInfo{Path: modulePath + "/cmd/qiaod", Settings: []debug.BuildSetting{
			{Key: "CGO_ENABLED", Value: "0"}, {Key: "-trimpath", Value: "true"},
			{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "arm64"}, {Key: "GOARM64", Value: "v8.0"},
			{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: o.commit}, {Key: "vcs.modified", Value: "false"},
		}}
	}
	if err := checkBuild(good(), o, "arm64", "qiaod"); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*debug.BuildInfo){
		"开了 cgo":  func(b *debug.BuildInfo) { b.Settings[0].Value = "1" },
		"工作区有改动":  func(b *debug.BuildInfo) { b.Settings[7].Value = "true" },
		"别的提交":    func(b *debug.BuildInfo) { b.Settings[6].Value = strings.Repeat("b", 40) },
		"指令集级别更高": func(b *debug.BuildInfo) { b.Settings[4].Value = "v8.2" },
		"带故障注入": func(b *debug.BuildInfo) {
			b.Settings = append(b.Settings, debug.BuildSetting{Key: "-tags", Value: "qiaofault"})
		},
		"主包不对": func(b *debug.BuildInfo) { b.Path = modulePath + "/cmd/qiaoctl" },
	} {
		b := good()
		mut(b)
		if checkBuild(b, o, "arm64", "qiaod") == nil {
			t.Errorf("%s：应拒绝", name)
		}
	}
}

// TestSPDXShape：SBOM 的必填字段齐全，关系只指向文档里有的元素，SQLite 的自定许可证有原文说明。
func TestSPDXShape(t *testing.T) {
	p := &pkg{
		base: "qiao-client_v1.0.0_linux-amd64", comp: components[1], arch: "amd64", gover: "go1.27.4", nebula: true, repo: "../../..",
		files: []entry{
			{name: "LICENSE", mode: 0o644, data: []byte("a")},
			{name: "bin/qiaoctl", mode: 0o755, data: []byte("b")},
			{name: "bin/qiaod", mode: 0o755, data: []byte("c")},
			{name: "bin/qiao-install", mode: 0o755, data: []byte("d")},
		},
		modules: []dep{{"golang.org/x/sys", "v0.49.0", "h1:x"}, {"modernc.org/sqlite", "v1.64.0", "h1:y"}},
		links: map[string][]dep{
			"qiaod":   {{"golang.org/x/sys", "v0.49.0", "h1:x"}, {"modernc.org/sqlite", "v1.64.0", "h1:y"}, {path: nebulaPkg}},
			"qiaoctl": {{"golang.org/x/sys", "v0.49.0", "h1:x"}},
		},
	}
	raw, err := p.spdx(options{version: "v1.0.0", commit: strings.Repeat("a", 40), repo: "../../.."}, time.Unix(0, 0).UTC(), []byte("tgz"))
	if err != nil {
		t.Fatal(err)
	}
	var doc spdxDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SPDXVersion != "SPDX-2.3" || doc.DataLicense != "CC0-1.0" || doc.DocumentNamespace == "" || len(doc.CreationInfo.Creators) == 0 {
		t.Errorf("文档头不全：%+v", doc)
	}
	ids := map[string]bool{"SPDXRef-DOCUMENT": true}
	for _, x := range doc.Packages {
		ids[x.SPDXID] = true
		if x.Name == "" || x.DownloadLocation == "" || x.LicenseConcluded == "" || x.CopyrightText == "" {
			t.Errorf("包 %s 缺必填字段", x.SPDXID)
		}
	}
	for _, f := range doc.Files {
		ids[f.SPDXID] = true
		if len(f.Checksums) == 0 || f.Checksums[0].Algorithm != "SHA1" {
			t.Errorf("文件 %s 没有 SHA1", f.FileName)
		}
	}
	links := 0
	for _, r := range doc.Relationships {
		if !ids[r.Element] || !ids[r.Related] {
			t.Errorf("关系 %+v 指向文档里没有的元素", r)
		}
		if r.Type == "STATIC_LINK" {
			links++
		}
	}
	// qiaod：go + 2 个模块 + nebula；qiaoctl：go + 1；qiao-install：go
	if links != 4+2+1 {
		t.Errorf("静态链接关系 %d 条", links)
	}
	if len(doc.Extracted) != 1 || doc.Extracted[0].LicenseID != "LicenseRef-SQLite-public-domain" {
		t.Errorf("SQLite 的自定许可证：%+v", doc.Extracted)
	}
	again, _ := p.spdx(options{version: "v1.0.0", commit: strings.Repeat("a", 40), repo: "../../.."}, time.Unix(0, 0).UTC(), []byte("tgz"))
	if !bytes.Equal(raw, again) {
		t.Error("同样的输入生成的 SBOM 不同")
	}
}

// TestCheckUpstream：承载隧道的程序链接的上游包须与来源清单逐项一致；其余程序只许链接证书包（X01）。
func TestCheckUpstream(t *testing.T) {
	repo := filepath.Join("..", "..", "..")
	raw, err := os.ReadFile(filepath.Join(repo, "docs", "upstream", "linked-packages.txt"))
	if err != nil {
		t.Fatal(err)
	}
	full := strings.Fields(string(raw))
	if err := checkUpstream(repo, "qiaod", sorted(full)); err != nil {
		t.Error(err)
	}
	if err := checkUpstream(repo, "qiaoctl", []string{"nebula/cert", "nebula/cert/p256"}); err != nil {
		t.Error(err)
	}
	if err := checkUpstream(repo, "qiaoctl", nil); err != nil {
		t.Error(err)
	}
	for name, c := range map[string]struct {
		cmd  string
		pkgs []string
	}{
		"少一个包":      {"qiaod", sorted(full[1:])},
		"多出上游进程入口":  {"qiao-gateway", sorted(append(append([]string{}, full...), "nebula/cmd/nebula"))},
		"命令行工具链接隧道": {"qiaoctl", []string{"nebula/cert", "nebula/udp"}},
	} {
		if checkUpstream(repo, c.cmd, c.pkgs) == nil {
			t.Errorf("%s：应拒绝", name)
		}
	}
}

func sorted(x []string) []string {
	y := append([]string{}, x...)
	slices.Sort(y)
	return y
}

// TestCheckBinary：链接参数的效果从真实构建的二进制上核对（-trimpath 时构建信息里没有 -ldflags）。
func TestCheckBinary(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("没有 go 命令")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\ngo 1.21\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nvar V, C, R string\n\nfunc main() { println(V, C, R) }\n"), 0o644)
	o := options{version: "v1.0.0-rc.1", commit: "5f3c9a1e7b20" + strings.Repeat("c", 28)}
	build := func(name, ldflags string) []byte {
		out := filepath.Join(dir, name)
		c := exec.Command(gobin, "build", "-trimpath", "-ldflags", ldflags, "-o", out, ".")
		c.Dir = dir
		c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOFLAGS=", "GOWORK=off")
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("go build：%v\n%s", err, b)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	x := "-X main.V=" + o.version + " -X main.C=" + o.commit[:12]
	if err := checkBinary(build("good", "-s -w -buildid= "+x), o, "x"); err != nil {
		t.Fatal(err)
	}
	for name, ld := range map[string]string{
		"留了构建 ID": "-s -w " + x,
		"没有去掉符号表": "-buildid= " + x,
		"版本不对":    "-s -w -buildid= -X main.V=v1.0.0 -X main.C=" + o.commit[:12],
		"提交不对":    "-s -w -buildid= -X main.V=" + o.version + " -X main.C=bbbbbbbbbbbb",
		// 构建信息里本来就有的完整提交号与主模块版本号（这里用另一个变量模拟）不算数
		"只有完整提交号": "-s -w -buildid= -X main.V=" + o.version + " -X main.R=" + o.commit,
		"只有模块版本号": "-s -w -buildid= -X main.C=" + o.commit[:12] + " -X 'main.R=mod\tx\t" + o.version + "'",
	} {
		if checkBinary(build(name, ld), o, "x") == nil {
			t.Errorf("%s：应拒绝", name)
		}
	}
	if checkBinary([]byte("not elf"), o, "x") == nil {
		t.Error("不是 ELF 也通过了")
	}
}

// TestUpstreamVersion：SBOM 里上游的版本取自 third_party/nebula/UPSTREAM，不是写死的。
func TestUpstreamVersion(t *testing.T) {
	repo := t.TempDir()
	dir := filepath.Join(repo, "third_party", "nebula")
	if err := os.MkdirAll(filepath.Join(dir, "patches"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		if err := os.WriteFile(filepath.Join(dir, "UPSTREAM"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("github.com/slackhq/nebula v9.8.7 0123abcd h1:xyz=\n")
	if v, err := upstreamVersion(repo); err != nil || v != "v9.8.7" {
		t.Fatalf("upstreamVersion = %q, %v", v, err)
	}
	for _, bad := range []string{"", "github.com/other/mod v1.0.0 c h1:x=\n", "github.com/slackhq/nebula 1.0 c h1:x=\n", "github.com/slackhq/nebula v1.0.0\n"} {
		write(bad)
		if _, err := upstreamVersion(repo); err == nil {
			t.Errorf("%q：应拒绝", bad)
		}
	}
	// 仓库里实际登记的那一行读得出来，并进了 SBOM
	want, err := upstreamVersion("../../..")
	if err != nil {
		t.Fatal(err)
	}
	p := &pkg{base: "x", comp: components[1], arch: "amd64", gover: "go1.27.4", nebula: true, repo: "../../..",
		links: map[string][]dep{}}
	raw, err := p.spdx(options{version: "v1.0.0", commit: strings.Repeat("a", 40), repo: "../../.."}, time.Unix(0, 0).UTC(), []byte("tgz"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"pkg:golang/github.com/slackhq/nebula@`+want+`"`) {
		t.Errorf("SBOM 里没有上游版本 %s", want)
	}
}

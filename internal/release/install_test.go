package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type tarEntry struct {
	name string
	mode int64
	typ  byte
	data string
	link string
}

func mkTar(t *testing.T, ents []tarEntry) []byte {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range ents {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: typ, Linkname: e.link, ModTime: now}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.data))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(e.data))
		}
	}
	tw.Close()
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	zw.Write(raw.Bytes())
	zw.Close()
	return out.Bytes()
}

func goodTar(t *testing.T, base, marker string) []byte {
	return mkTar(t, []tarEntry{
		{name: base + "/", typ: tar.TypeDir, mode: 0o755},
		{name: base + "/LICENSE", mode: 0o644, data: "license"},
		{name: base + "/bin/", typ: tar.TypeDir, mode: 0o755},
		{name: base + "/bin/qiaoctl", mode: 0o755, data: "ctl " + marker},
		{name: base + "/bin/qiaod", mode: 0o755, data: "daemon " + marker},
		{name: base + "/systemd/", typ: tar.TypeDir, mode: 0o755},
		{name: base + "/systemd/qiaod.service", mode: 0o644, data: "[Unit]\n"},
	})
}

// signedDir 写出一个只含一个客户端包的发行目录，返回核对结果。
func signedDir(t *testing.T, version string, seq uint64, pkg []byte) *Verified {
	t.Helper()
	rk, lk := newKey(t), newKey(t)
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, RootsDir), 0o755)
	r := mkRoot(1, []testKey{rk}, 1, []testKey{lk}, 1)
	raw := encode(t, r)
	sig := sign(t, raw, rk)
	os.WriteFile(RootPath(dir, 1), raw, 0o644)
	os.WriteFile(RootPath(dir, 1)+SigSuffix, sig, 0o644)
	m := mkManifest(seq, version, version)
	m.Files[0].Size, m.Files[0].SHA256 = int64(len(pkg)), hexSum(pkg)
	mraw := encode(t, m)
	os.WriteFile(filepath.Join(dir, ManifestName), mraw, 0o644)
	os.WriteFile(filepath.Join(dir, ManifestName+SigSuffix), sign(t, mraw, lk), 0o644)
	os.WriteFile(filepath.Join(dir, m.Files[0].Name), pkg, 0o644)
	tr, err := FirstTrust(raw, sig, Fingerprint(raw))
	if err != nil {
		t.Fatal(err)
	}
	v, err := tr.OpenWith(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestInstall(t *testing.T) {
	root := t.TempDir()
	// 手工装过的旧程序：会被链接替换，并在结果里列出
	os.MkdirAll(filepath.Join(root, BinDir), 0o755)
	os.WriteFile(filepath.Join(root, BinDir, "qiaod"), []byte("old"), 0o755)

	v := signedDir(t, "v1.0.0", 1, goodTar(t, "qiao-client_v1.0.0_linux-amd64", "1"))
	res, err := Install(v, "qiao-client", "linux-amd64", root)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Commands, ",") != "qiaoctl,qiaod" || strings.Join(res.Units, ",") != "qiaod.service" || res.Previous != "" || res.Reused {
		t.Fatalf("结果 %+v", res)
	}
	if len(res.Replaced) != 1 || res.Replaced[0] != "/usr/local/bin/qiaod" {
		t.Errorf("替换记录 %v", res.Replaced)
	}
	if b, err := os.ReadFile(filepath.Join(root, BinDir, "qiaod")); err != nil || string(b) != "daemon 1" {
		t.Errorf("经链接读到 %q %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(root, BinDir, "qiaoctl")); fi == nil || fi.Mode().Perm() != 0o755 {
		t.Error("程序权限不对")
	}
	if l, _ := os.Readlink(filepath.Join(root, OptDir, "qiao-client", "current")); l != "releases/v1.0.0" {
		t.Errorf("current -> %q", l)
	}
	if b, _ := os.ReadFile(filepath.Join(root, UnitDir, "qiaod.service")); string(b) != "[Unit]\n" {
		t.Error("单元没装上")
	}
	if es, _ := filepath.Glob(filepath.Join(root, OptDir, "qiao-client", ".stage-*")); len(es) != 0 {
		t.Errorf("暂存目录没清掉：%v", es)
	}
	// 再装一次同一个包：沿用
	if res, err := Install(v, "qiao-client", "linux-amd64", root); err != nil || !res.Reused || res.Previous != "v1.0.0" || len(res.Replaced) != 0 {
		t.Fatalf("重装：%+v %v", res, err)
	}
	// 信任存取
	tr := (&Trust{Fingerprint: "SHA256:x"}).Accept(v)
	if err := tr.Save(root); err != nil {
		t.Fatal(err)
	}
	got, err := LoadTrust(root)
	if err != nil || got.State != v.State || got.Root.Version != 1 || got.Fingerprint != "SHA256:x" {
		t.Fatalf("读回的信任 %+v %v", got, err)
	}
	// 保存的根被换成别的内容：拒绝
	p := filepath.Join(root, TrustDir, TrustFile)
	b, _ := os.ReadFile(p)
	os.WriteFile(p, bytes.Replace(b, []byte(`"fingerprint": "SHA256:x"`), []byte(`"fingerprint": "SHA256:x", "extra": 1`), 1), 0o600)
	if _, err := LoadTrust(root); err == nil {
		t.Error("多了字段的信任文件应拒绝")
	}

	// 同版本、内容不同的包：拒装，current 不变
	v2 := signedDir(t, "v1.0.0", 2, goodTar(t, "qiao-client_v1.0.0_linux-amd64", "2"))
	if _, err := Install(v2, "qiao-client", "linux-amd64", root); err == nil {
		t.Fatal("同版本不同内容应拒装")
	}
	if b, _ := os.ReadFile(filepath.Join(root, BinDir, "qiaod")); string(b) != "daemon 1" {
		t.Error("拒装后程序变了")
	}
	// 新版本：切换 current，旧版本目录保留
	v3 := signedDir(t, "v1.1.0", 3, goodTar(t, "qiao-client_v1.1.0_linux-amd64", "3"))
	if res, err := Install(v3, "qiao-client", "linux-amd64", root); err != nil || res.Previous != "v1.0.0" {
		t.Fatalf("新版本：%+v %v", res, err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, BinDir, "qiaod")); string(b) != "daemon 3" {
		t.Error("切换后程序不对")
	}
	if _, err := os.Stat(filepath.Join(root, OptDir, "qiao-client", "releases", "v1.0.0", "bin", "qiaod")); err != nil {
		t.Error("旧版本目录应保留以便回退")
	}
	// 清单里没有的组件或平台
	if _, err := Install(v3, "qiao-gateway", "linux-amd64", root); !errors.Is(err, ErrFile) {
		t.Errorf("没有的组件：%v", err)
	}
	if _, err := Install(v3, "qiao-client", "linux-arm64", root); !errors.Is(err, ErrFile) {
		t.Errorf("没有的平台：%v", err)
	}
}

// TestInstallRejectsBadTar：签名正确、但包的内容不合规时（发布者出错或被攻破），一律拒装且不留下解开的文件。
func TestInstallRejectsBadTar(t *testing.T) {
	base := "qiao-client_v1.0.0_linux-amd64"
	ok := []tarEntry{{name: base + "/", typ: tar.TypeDir, mode: 0o755}, {name: base + "/bin/qiaod", mode: 0o755, data: "x"}}
	cases := map[string][]tarEntry{
		"符号链接":    append(ok, tarEntry{name: base + "/bin/sh", typ: tar.TypeSymlink, link: "/bin/sh", mode: 0o777}),
		"硬链接":     append(ok, tarEntry{name: base + "/bin/x", typ: tar.TypeLink, link: base + "/bin/qiaod"}),
		"越出包目录":   append(ok, tarEntry{name: base + "/../../etc/passwd", mode: 0o644, data: "x"}),
		"别的顶层目录":  append(ok, tarEntry{name: "other/bin/qiaod", mode: 0o755, data: "x"}),
		"绝对路径":    append(ok, tarEntry{name: "/" + base + "/bin/x", mode: 0o755, data: "x"}),
		"setuid":  append(ok, tarEntry{name: base + "/bin/su", mode: 0o4755, data: "x"}),
		"可写权限":    append(ok, tarEntry{name: base + "/bin/w", mode: 0o777, data: "x"}),
		"重复条目":    append(ok, tarEntry{name: base + "/bin/qiaod", mode: 0o755, data: "y"}),
		"设备":      append(ok, tarEntry{name: base + "/dev", typ: tar.TypeChar, mode: 0o644}),
		"没有程序":    {{name: base + "/LICENSE", mode: 0o644, data: "x"}},
		"点点目录":    append(ok, tarEntry{name: base + "/bin/../../x", mode: 0o644, data: "x"}),
		"空的相对路径段": append(ok, tarEntry{name: base + "//bin/y", mode: 0o755, data: "x"}),
	}
	for name, ents := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			v := signedDir(t, "v1.0.0", 1, mkTar(t, ents))
			_, err := Install(v, "qiao-client", "linux-amd64", root)
			if err == nil {
				t.Fatal("应拒装")
			}
			t.Log(err)
			left, _ := filepath.Glob(filepath.Join(root, OptDir, "qiao-client", "*", "*"))
			cur, _ := filepath.Glob(filepath.Join(root, OptDir, "qiao-client", ".stage-*"))
			bins, _ := filepath.Glob(filepath.Join(root, BinDir, "*"))
			if len(left)+len(cur)+len(bins) != 0 {
				t.Fatalf("留下了文件：%v %v %v", left, cur, bins)
			}
			if _, err := os.Lstat(filepath.Join(root, "opt")); err == nil {
				t.Fatal("留下了这次新建的空目录")
			}
			if _, err := os.Lstat(filepath.Join(root, "etc", "passwd")); err == nil {
				t.Fatal("写到了包目录之外")
			}
		})
	}
	// 篡改：包被换掉（大小相同），暂存时就失败
	root := t.TempDir()
	v := signedDir(t, "v1.0.0", 1, mkTar(t, ok))
	f := v.Manifest.Files[0]
	os.WriteFile(filepath.Join(v.Dir, f.Name), bytes.Repeat([]byte{0}, int(f.Size)), 0o644)
	if _, err := Install(v, "qiao-client", "linux-amd64", root); !errors.Is(err, ErrFile) {
		t.Fatalf("篡改的包：%v", err)
	}
	if err := v.Check(f); !errors.Is(err, ErrFile) {
		t.Fatalf("Check：%v", err)
	}
}

func TestFirstTrustNeedsVersion1(t *testing.T) {
	rk, lk := newKey(t), newKey(t)
	r := mkRoot(2, []testKey{rk}, 1, []testKey{lk}, 1)
	raw := encode(t, r)
	if _, err := FirstTrust(raw, sign(t, raw, rk), Fingerprint(raw)); err == nil {
		t.Fatal("首次安装从第 2 版根起步应拒绝")
	}
}

// 本机信任可供别的账户读（网关维护页显示发布根指纹）；锁目录与快照只有 root 能进。
// 早先建成 0700 的信任目录会被放宽到 0755，锁目录不受影响。
func TestTrustDirModes(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, TrustDir), 0o700)
	v := signedDir(t, "v1.0.0", 1, goodTar(t, "qiao-client_v1.0.0_linux-amd64", "1"))
	if err := (&Trust{Fingerprint: "SHA256:x"}).Accept(v).Save(root); err != nil {
		t.Fatal(err)
	}
	l, err := EnsureLockDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Snapshot(root, t.TempDir(), "qiao-client", "v1.0.0", now); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{
		filepath.Join(root, TrustDir):            0o755,
		filepath.Join(root, TrustDir, TrustFile): 0o644,
		l:                                        0o700,
		filepath.Join(root, SnapshotsDir):        0o700,
	} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Errorf("%s：%v", p, err)
		} else if fi.Mode().Perm() != want {
			t.Errorf("%s：%v，应为 %v", p, fi.Mode().Perm(), want)
		}
	}
}

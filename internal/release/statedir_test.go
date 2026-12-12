package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shippedUnit(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "systemd", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestValidStateDir(t *testing.T) {
	for _, ok := range []string{"/data/qiao/client", "/srv/qiao-2/c_1.d"} {
		if err := ValidStateDir(ok); err != nil {
			t.Errorf("%q：%v", ok, err)
		}
	}
	for _, bad := range []string{"", "data/qiao", "/data/qiao/", "/data//qiao", "/data/../etc", "/data/./x", "/da ta", "/a%h", `/a"b`, "/a\nb", "/a;b", "/a$b", "/"} {
		if err := ValidStateDir(bad); err == nil {
			t.Errorf("%q 应当拒绝", bad)
		}
	}
}

// 用仓库里真实的单元生成覆盖文件：提到默认目录的每条指令都被重写，没有漏下的；清空再重写时不丢同名的其他行。
func TestStateDirDropinShippedUnits(t *testing.T) {
	const dir = "/data/qiao/x"
	for unit, comp := range map[string]string{
		"qiao-guard.service": "qiao-client", "qiaod.service": "qiao-client",
		"qiao-gateway.service": "qiao-gateway", "qiao-signer.service": "qiao-admin",
	} {
		def := DefaultStateDirs[comp]
		src := shippedUnit(t, unit)
		got := string(stateDirDropin(src, def, dir))
		if !strings.Contains(got, dropinMarker+dir+"\n") {
			t.Fatalf("%s：没有记下状态目录\n%s", unit, got)
		}
		// 覆盖文件里除说明之外不再出现默认目录
		for _, l := range strings.Split(got, "\n") {
			if !strings.HasPrefix(l, "#") && strings.Contains(l, def) {
				t.Errorf("%s：覆盖文件里还有默认目录：%s", unit, l)
			}
		}
		// 单元里每一条提到默认目录的指令，换成新目录后都在覆盖文件里
		for _, l := range strings.Split(string(src), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || l[0] == '#' || !strings.Contains(l, def) {
				continue
			}
			want := strings.ReplaceAll(l, def, dir)
			if !strings.Contains(got, "\n"+want+"\n") {
				t.Errorf("%s：覆盖文件缺 %s\n%s", unit, want, got)
			}
		}
	}
	// 签名器单元有两条 ConditionPathExists，第二条说的是网关目录：清空之后两条都要在。
	got := string(stateDirDropin(shippedUnit(t, "qiao-signer.service"), DefaultStateDirs["qiao-admin"], dir))
	if !strings.Contains(got, "ConditionPathExists=\nConditionPathExists="+dir+"/trust.json\nConditionPathExists=!/var/lib/qiao/gateway/gateway.json\n") {
		t.Errorf("签名器的条件没有整组重写：\n%s", got)
	}
	// 出站保护：开机装入的规则文件、条件与 ExecStart 都指向新目录，ExecStart 先清空（oneshot 也只留一条）。
	got = string(stateDirDropin(shippedUnit(t, "qiao-guard.service"), DefaultStateDirs["qiao-client"], dir))
	for _, want := range []string{"[Unit]\n", "RequiresMountsFor=" + dir + "\n", "ConditionPathExists=\nConditionPathExists=" + dir + "/guard.nft\n",
		"[Service]\n", "ExecStart=\nExecStart=/usr/sbin/nft -f " + dir + "/guard.nft\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("qiao-guard 的覆盖文件缺 %q：\n%s", want, got)
		}
	}
}

func TestStateDirDropinEdges(t *testing.T) {
	if got := stateDirDropin([]byte("[Service]\nExecStart=/bin/true\n"), "/var/lib/qiao/client", "/d"); got != nil {
		t.Errorf("没提到默认目录的单元不该有覆盖文件：%s", got)
	}
	// 只是前缀相同的别的目录不换
	got := string(stateDirDropin([]byte("[Service]\nExecStart=/bin/x /var/lib/qiao/client2 /var/lib/qiao/client\n"), "/var/lib/qiao/client", "/d"))
	if !strings.Contains(got, "ExecStart=/bin/x /var/lib/qiao/client2 /d\n") {
		t.Errorf("前缀相同的目录被换了：%s", got)
	}
}

// 安装、换目录、升级（Activate 重新生成）、回到默认目录、卸载。
func TestSetStateDirLifecycle(t *testing.T) {
	root := t.TempDir()
	mk := func(version, exec string) *Installed {
		dir := filepath.Join(OptDir, "qiao-client", "releases", version)
		for p, body := range map[string]string{
			"bin/qiaod":             "x",
			"systemd/qiaod.service": "[Service]\nExecStart=" + exec + " --dir /var/lib/qiao/client\nReadWritePaths=/var/lib/qiao/client\n",
			"systemd/plain.service": "[Service]\nExecStart=/bin/true\n",
		} {
			f := filepath.Join(root, dir, p)
			if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return &Installed{Component: "qiao-client", Version: version, Dir: dir, Commands: []string{"qiaod"}, Units: []string{"plain.service", "qiaod.service"}}
	}
	v1 := mk("v1.0.0", "/usr/local/bin/qiaod")
	if err := Activate(root, v1); err != nil {
		t.Fatal(err)
	}
	drop := dropinPath(root, "qiaod.service")
	if _, err := os.Stat(drop); err == nil {
		t.Fatal("没给状态目录时不该有覆盖文件")
	}
	if _, err := SetStateDir(root, v1, "/da ta"); err == nil {
		t.Fatal("不合规的目录应当拒绝")
	}
	wrote, err := SetStateDir(root, v1, "/data/c")
	if err != nil || len(wrote) != 1 || wrote[0] != "qiaod.service" {
		t.Fatalf("wrote=%v err=%v", wrote, err)
	}
	read := func() string {
		b, err := os.ReadFile(drop)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if s := read(); !strings.Contains(s, "ExecStart=\nExecStart=/usr/local/bin/qiaod --dir /data/c\n") || !strings.Contains(s, "ReadWritePaths=\nReadWritePaths=/data/c\n") {
		t.Fatalf("覆盖文件不对：\n%s", s)
	}
	if _, err := os.Stat(dropinPath(root, "plain.service")); err == nil {
		t.Error("没提到默认目录的单元不该有覆盖文件")
	}
	if d, err := ConfiguredStateDir(root, "qiaod.service"); err != nil || d != "/data/c" {
		t.Fatalf("ConfiguredStateDir=%q %v", d, err)
	}
	// 包里的单元原样放着：卸载靠它认出自己放的单元
	if b, _ := os.ReadFile(filepath.Join(root, UnitDir, "qiaod.service")); !strings.Contains(string(b), "/var/lib/qiao/client") {
		t.Error("单元本身被改了")
	}
	// 升级：新版本的单元换了程序路径，覆盖文件跟着重新生成，目录不变
	v2 := mk("v1.0.1", "/usr/local/bin/qiaod --new")
	if err := Activate(root, v2); err != nil {
		t.Fatal(err)
	}
	if s := read(); !strings.Contains(s, "ExecStart=/usr/local/bin/qiaod --new --dir /data/c\n") {
		t.Fatalf("升级后覆盖文件没有跟着新单元：\n%s", s)
	}
	// 回退
	if err := Activate(root, v1); err != nil {
		t.Fatal(err)
	}
	if s := read(); strings.Contains(s, "--new") {
		t.Fatalf("回退后覆盖文件还是新版本的：\n%s", s)
	}
	// 被人改坏的覆盖文件：不猜，报错
	if err := os.WriteFile(drop, []byte("[Service]\nExecStart=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Activate(root, v2); err == nil {
		t.Fatal("没有标记行的覆盖文件应当报错")
	}
	if _, err := SetStateDir(root, v1, "/data/c"); err != nil {
		t.Fatal(err)
	}
	// 别人放的覆盖文件不动
	other := filepath.Join(filepath.Dir(drop), "50-admin.conf")
	if err := os.WriteFile(other, []byte("[Service]\nNice=5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 回到默认目录：删掉自己的覆盖文件
	if wrote, err := SetStateDir(root, v1, DefaultStateDirs["qiao-client"]); err != nil || len(wrote) != 0 {
		t.Fatalf("wrote=%v err=%v", wrote, err)
	}
	if _, err := os.Stat(drop); err == nil {
		t.Fatal("回到默认目录后覆盖文件还在")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("别人的覆盖文件被删了")
	}
	os.Remove(other)
	// 卸载：覆盖文件随单元删掉
	if _, err := SetStateDir(root, v1, "/data/c"); err != nil {
		t.Fatal(err)
	}
	if d, err := InstalledStateDir(root, "qiao-client"); err != nil || d != "/data/c" {
		t.Fatalf("InstalledStateDir=%q %v", d, err)
	}
	if d, err := InstalledStateDir(root, "qiao-gateway"); err != nil || d != "" {
		t.Fatalf("没装的组件：%q %v", d, err)
	}
	if _, err := Uninstall(root, "qiao-client", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(drop)); err == nil {
		t.Fatal("卸载后覆盖目录还在")
	}
}

package release

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// 卸载只删本组件的程序链接、与包里相同的单元和 opt/qiao/<组件>；要求留下的与改过的单元留下；
// 别的组件的链接、状态与本机信任不动（CL-06）。
func TestUninstall(t *testing.T) {
	root := t.TempDir()
	v := signedDir(t, "v1.0.0", 1, goodTar(t, "qiao-client_v1.0.0_linux-amd64", "1"))
	if _, err := Install(v, "qiao-client", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	if err := (&Trust{Fingerprint: "SHA256:x"}).Accept(v).Save(root); err != nil {
		t.Fatal(err)
	}
	// 别的组件的链接（指向网关包里的 qiao-install）与手工放的程序不动
	os.Symlink("../../../opt/qiao/qiao-gateway/current/bin/qiao-install", filepath.Join(root, BinDir, "qiao-install"))
	os.WriteFile(filepath.Join(root, BinDir, "tool"), []byte("x"), 0o755)
	state := filepath.Join(root, "var/lib/qiao/client")
	os.MkdirAll(state, 0o700)
	os.WriteFile(filepath.Join(state, "auth.key"), []byte("sealed"), 0o600)

	// 要求留下 qiaod.service
	res, err := Uninstall(root, "qiao-client", []string{"qiaod.service"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "v1.0.0" || !slices.Equal(res.Links, []string{"/usr/local/bin/qiaoctl", "/usr/local/bin/qiaod"}) ||
		len(res.Units) != 0 || !slices.Equal(res.KeptUnits, []string{"/etc/systemd/system/qiaod.service"}) {
		t.Fatalf("结果 %+v", res)
	}
	for _, p := range []string{BinDir + "/qiao-install", BinDir + "/tool", UnitDir + "/qiaod.service", "var/lib/qiao/client/auth.key"} {
		if _, err := os.Lstat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s 不该被删：%v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, OptDir, "qiao-client")); !errors.Is(err, os.ErrNotExist) {
		t.Error("组件目录还在")
	}
	if tr, err := LoadTrust(root); err != nil || tr == nil {
		t.Errorf("本机信任被动了：%v", err)
	}
	if _, err := Uninstall(root, "qiao-client", nil); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("再卸一次：%v", err)
	}

	// 重装后：没要求留下的单元与包里相同就删；改过的留下
	if _, err := Install(v, "qiao-client", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	if res, err := Uninstall(root, "qiao-client", nil); err != nil || !slices.Equal(res.Units, []string{"/etc/systemd/system/qiaod.service"}) {
		t.Fatalf("删单元：%+v %v", res, err)
	}
	if _, err := Install(v, "qiao-client", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, UnitDir, "qiaod.service"), []byte("[Unit]\n# 本机改过\n"), 0o644)
	if res, err := Uninstall(root, "qiao-client", nil); err != nil || len(res.Units) != 0 || len(res.KeptUnits) != 1 {
		t.Fatalf("改过的单元：%+v %v", res, err)
	}
	// 留下的改过的单元，重装也不覆盖（新单元在 .new）；后面的用例要包里的原样，这里先收走
	if res, err := Install(v, "qiao-client", "linux-amd64", root); err != nil || len(res.KeptUnits) != 1 {
		t.Fatalf("重装覆盖了改过的单元：%+v %v", res, err)
	}
	os.Remove(filepath.Join(root, UnitDir, "qiaod.service"))
	// 回退过：新版本新增的单元（这里是 qiao-guard.service）还在 etc/systemd/system，current 指向的旧版本里没有它；
	// 卸载照样算上它，要求留下时留下
	if _, err := Install(v, "qiao-client", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	newer := filepath.Join(root, OptDir, "qiao-client", "releases", "v1.1.0")
	os.MkdirAll(filepath.Join(newer, "bin"), 0o755)
	os.MkdirAll(filepath.Join(newer, "systemd"), 0o755)
	os.WriteFile(filepath.Join(newer, "bin", "qiaod"), []byte("daemon 2"), 0o755)
	os.WriteFile(filepath.Join(newer, "systemd", "qiao-guard.service"), []byte("[Unit]\n# guard\n"), 0o644)
	os.WriteFile(filepath.Join(root, UnitDir, "qiao-guard.service"), []byte("[Unit]\n# guard\n"), 0o644)
	if res, err := Uninstall(root, "qiao-client", []string{"qiao-guard.service"}); err != nil ||
		!slices.Equal(res.Units, []string{"/etc/systemd/system/qiaod.service"}) || !slices.Equal(res.KeptUnits, []string{"/etc/systemd/system/qiao-guard.service"}) {
		t.Fatalf("回退过的组件：%+v %v", res, err)
	}
	if _, err := Install(v, "qiao-client", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(newer, "bin"), 0o755)
	os.MkdirAll(filepath.Join(newer, "systemd"), 0o755)
	os.WriteFile(filepath.Join(newer, "bin", "qiaod"), []byte("daemon 2"), 0o755)
	os.WriteFile(filepath.Join(newer, "systemd", "qiao-guard.service"), []byte("[Unit]\n# guard\n"), 0o644)
	if res, err := Uninstall(root, "qiao-client", nil); err != nil ||
		!slices.Equal(res.Units, []string{"/etc/systemd/system/qiao-guard.service", "/etc/systemd/system/qiaod.service"}) {
		t.Fatalf("回退过的组件、不要求留下：%+v %v", res, err)
	}
	if _, err := os.Lstat(filepath.Join(root, UnitDir, "qiao-guard.service")); !errors.Is(err, os.ErrNotExist) {
		t.Error("新版本新增的单元没有删")
	}
	if _, err := Uninstall(root, "qiao-other", nil); err == nil {
		t.Error("不认识的组件应当拒绝")
	}
}

// 两个组件都带 qiao-install、链接指向被卸载的那个：卸载后链接改指向仍装着的组件，安装器不从 PATH 里消失。
func TestUninstallKeepsSharedCommand(t *testing.T) {
	root := t.TempDir()
	v := signedDir(t, "v1.0.0", 1, goodTar(t, "qiao-client_v1.0.0_linux-amd64", "1"))
	if _, err := Install(v, "qiao-client", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	gw := filepath.Join(root, OptDir, "qiao-gateway")
	if err := os.MkdirAll(filepath.Join(gw, "releases", "v1.0.0", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(gw, "releases", "v1.0.0", "bin", "qiao-install"), []byte("x"), 0o755)
	if err := os.Symlink("releases/v1.0.0", filepath.Join(gw, "current")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, BinDir, "qiao-install")
	os.Remove(link)
	if err := os.Symlink("../../../opt/qiao/qiao-client/current/bin/qiao-install", link); err != nil {
		t.Fatal(err)
	}
	if _, err := Uninstall(root, "qiao-client", nil); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(link); err != nil || got != "../../../opt/qiao/qiao-gateway/current/bin/qiao-install" {
		t.Fatalf("qiao-install 链接：%q %v", got, err)
	}
	if _, err := os.Stat(link); err != nil {
		t.Fatalf("链接指向的程序不在：%v", err)
	}
}

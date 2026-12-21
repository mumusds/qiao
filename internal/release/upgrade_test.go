package release

import (
	"archive/tar"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSnapshotRestore(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "var/lib/qiao/client")
	state := dir
	os.MkdirAll(filepath.Join(dir, "sub"), 0o700)
	os.WriteFile(filepath.Join(dir, "state.db"), []byte("v1"), 0o600)
	os.WriteFile(filepath.Join(dir, "sub", "key"), []byte("sealed"), 0o600)
	os.Symlink("state.db", filepath.Join(dir, "link"))
	if l, err := net.Listen("unix", filepath.Join(dir, "qiaod.sock")); err == nil { // 套接字不进快照
		defer l.Close()
	}
	now := time.Unix(1765400000, 0)
	snap, err := Snapshot(root, state, "qiao-client", "v1.0.0", now)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(root, SnapshotsDir)); fi == nil || fi.Mode().Perm() != 0o700 {
		t.Error("快照目录不是 0700")
	}
	if _, err := os.Lstat(filepath.Join(root, snap, "qiaod.sock")); err == nil {
		t.Error("套接字进了快照")
	}
	// 新版本改了状态：迁移数据库、加文件
	os.WriteFile(filepath.Join(dir, "state.db"), []byte("v2-migrated"), 0o600)
	os.WriteFile(filepath.Join(dir, "new"), []byte("x"), 0o600)
	if err := RestoreSnapshot(root, snap, state); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "state.db")); string(b) != "v1" {
		t.Errorf("恢复后 state.db = %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); err == nil {
		t.Error("恢复后还有新版本加的文件")
	}
	if l, _ := os.Readlink(filepath.Join(dir, "link")); l != "state.db" {
		t.Error("链接没有恢复")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "sub", "key")); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Error("权限没有保留")
	}
	if _, err := os.Stat(dir + ".replaced"); err == nil {
		t.Error("换下来的目录没删")
	}
	// 留最近两份
	for i := 1; i <= 3; i++ {
		if _, err := Snapshot(root, state, "qiao-client", "v1.0.0", now.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	other, _ := Snapshot(root, state, "qiao-gateway", "v1.0.0", now)
	if err := PruneSnapshots(root, "qiao-client", 2); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(filepath.Join(root, SnapshotsDir))
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	if strings.Join(names, " ") != "qiao-client-v1.0.0-1765407200000000000 qiao-client-v1.0.0-1765410800000000000 qiao-gateway-v1.0.0-1765400000000000000" {
		t.Errorf("清理后 %v", names)
	}
	if _, err := os.Stat(filepath.Join(root, other)); err != nil {
		t.Error("别的组件的快照被删了")
	}
	// 同一秒里的两份快照（中断恢复后紧接着再升级）不重名
	sec := now.Add(5 * time.Hour)
	if _, err := Snapshot(root, state, "qiao-client", "v1.0.0", sec); err != nil {
		t.Fatal(err)
	}
	if _, err := Snapshot(root, state, "qiao-client", "v1.0.0", sec.Add(time.Millisecond)); err != nil {
		t.Errorf("同一秒里的第二份快照：%v", err)
	}
}

func TestJournal(t *testing.T) {
	root := t.TempDir()
	if j, err := LoadJournal(root, "qiao-client"); j != nil || err != nil {
		t.Fatalf("没有日志：%v %v", j, err)
	}
	j := &Journal{Component: "qiao-client", From: "v1.0.0", To: "v1.1.0", Unit: "qiaod.service", StateDir: "var/lib/qiao/client", Snapshot: "x", Phase: PhaseSwitched,
		Enabled: []string{"qiao-guard.service"}}
	if err := j.Save(root); err != nil {
		t.Fatal(err)
	}
	got, err := LoadJournal(root, "qiao-client")
	if err != nil || !reflect.DeepEqual(got, j) {
		t.Fatalf("读回 %+v %v", got, err)
	}
	if j2, _ := LoadJournal(root, "qiao-gateway"); j2 != nil {
		t.Error("别的组件读到了这份日志")
	}
	j.Phase = "bogus"
	j.Save(root)
	if _, err := LoadJournal(root, "qiao-client"); err == nil {
		t.Error("阶段不对的日志应拒绝")
	}
	if err := j.Done(root); err != nil {
		t.Fatal(err)
	}
	if j, _ := LoadJournal(root, "qiao-client"); j != nil {
		t.Error("Done 之后还有日志")
	}
}

func TestActivateAndDescribe(t *testing.T) {
	root := t.TempDir()
	v1 := signedDir(t, "v1.0.0", 1, goodTar(t, "qiao-client_v1.0.0_linux-amd64", "1"))
	if _, err := Install(v1, "qiao-client", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	v2 := signedDir(t, "v1.1.0", 2, goodTar(t, "qiao-client_v1.1.0_linux-amd64", "2"))
	res, err := Prepare(v2, "qiao-client", "linux-amd64", root)
	if err != nil {
		t.Fatal(err)
	}
	if res.Previous != "v1.0.0" || CurrentVersion(root, "qiao-client") != "v1.0.0" {
		t.Fatal("Prepare 不该切换 current")
	}
	if b, _ := os.ReadFile(filepath.Join(root, BinDir, "qiaod")); string(b) != "daemon 1" {
		t.Error("Prepare 之后程序已经变了")
	}
	if err := Activate(root, res); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, BinDir, "qiaod")); string(b) != "daemon 2" {
		t.Error("Activate 之后程序没变")
	}
	old, err := Describe(root, "qiao-client", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := Activate(root, old); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, BinDir, "qiaod")); string(b) != "daemon 1" || CurrentVersion(root, "qiao-client") != "v1.0.0" {
		t.Error("切回旧版本失败")
	}
	if _, err := Describe(root, "qiao-client", "../x"); err == nil {
		t.Error("版本写法不对应拒绝")
	}
}

// 管理员改过的单元不被安装、升级、回退覆盖：新版本的单元写到旁边的 .new；没改过的照常替换。
func TestActivateKeepsModifiedUnit(t *testing.T) {
	root := t.TempDir()
	unitTar := func(ver, unit string) []byte {
		base := "qiao-client_" + ver + "_linux-amd64"
		return mkTar(t, []tarEntry{
			{name: base + "/", typ: tar.TypeDir, mode: 0o755},
			{name: base + "/bin/", typ: tar.TypeDir, mode: 0o755},
			{name: base + "/bin/qiaod", mode: 0o755, data: "daemon " + ver},
			{name: base + "/systemd/", typ: tar.TypeDir, mode: 0o755},
			{name: base + "/systemd/qiaod.service", mode: 0o644, data: unit},
		})
	}
	p := filepath.Join(root, UnitDir, "qiaod.service")
	read := func(path string) string { b, _ := os.ReadFile(path); return string(b) }
	if _, err := Install(signedDir(t, "v1.0.0", 1, unitTar("v1.0.0", "PACKAGED 1\n")), "qiao-client", "linux-amd64", root); err != nil {
		t.Fatal(err)
	}
	// 没改过：升级时换成新版本的
	res, err := Install(signedDir(t, "v1.1.0", 2, unitTar("v1.1.0", "PACKAGED 2\n")), "qiao-client", "linux-amd64", root)
	if err != nil || len(res.KeptUnits) != 0 || read(p) != "PACKAGED 2\n" {
		t.Fatalf("没改过的单元应替换：%v %v %q", err, res.KeptUnits, read(p))
	}
	// 改过：不覆盖，新单元在 .new，结果里说明
	os.WriteFile(p, []byte("EDITED BY ADMIN\n"), 0o644)
	res, err = Install(signedDir(t, "v1.2.0", 3, unitTar("v1.2.0", "PACKAGED 3\n")), "qiao-client", "linux-amd64", root)
	if err != nil {
		t.Fatal(err)
	}
	if read(p) != "EDITED BY ADMIN\n" || read(p+UnitNewSuffix) != "PACKAGED 3\n" || len(res.KeptUnits) != 1 || res.KeptUnits[0] != "/etc/systemd/system/qiaod.service" {
		t.Fatalf("改过的单元被覆盖或没有说明：%q %q %v", read(p), read(p+UnitNewSuffix), res.KeptUnits)
	}
	// 回退同样不覆盖
	old, err := Describe(root, "qiao-client", "v1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := Activate(root, old); err != nil || read(p) != "EDITED BY ADMIN\n" || read(p+UnitNewSuffix) != "PACKAGED 2\n" || len(old.KeptUnits) != 1 {
		t.Fatalf("回退覆盖了改过的单元：%v %q %q", err, read(p), read(p+UnitNewSuffix))
	}
	// 管理员把它改回与包里一致：.new 收走
	os.WriteFile(p, []byte("PACKAGED 2\n"), 0o644)
	if err := Activate(root, old); err != nil || len(old.KeptUnits) != 0 {
		t.Fatal(err, old.KeptUnits)
	}
	if _, err := os.Stat(p + UnitNewSuffix); err == nil {
		t.Error(".new 没有收走")
	}
}

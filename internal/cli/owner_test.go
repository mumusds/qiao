package cli

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// root 在归别的账户的状态目录里新建的文件，命令结束时交还给目录属主；目录归 root 时不动；不跟随符号链接。
func TestHandBack(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root")
	}
	owner := func(p string) int {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return int(fi.Sys().(*syscall.Stat_t).Uid)
	}
	dir := filepath.Join(t.TempDir(), "admin")
	outside := filepath.Join(t.TempDir(), "outside")
	os.MkdirAll(filepath.Join(dir, "sub"), 0o700)
	os.WriteFile(outside, []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "sub", "new.db-wal"), []byte("x"), 0o600)
	os.Symlink(outside, filepath.Join(dir, "link"))

	if err := HandBack(dir); err != nil || owner(filepath.Join(dir, "sub", "new.db-wal")) != 0 {
		t.Fatalf("目录归 root 时不该改属主：%v", err)
	}
	if err := os.Chown(dir, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	if err := HandBack(dir); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"sub", "sub/new.db-wal", "link"} {
		if owner(filepath.Join(dir, p)) != 12345 {
			t.Errorf("%s 没有交还", p)
		}
	}
	if owner(outside) != 0 {
		t.Error("跟随符号链接改了目录外的文件")
	}
	if err := HandBack(filepath.Join(dir, "none")); err != nil {
		t.Errorf("目录不存在：%v", err)
	}
}

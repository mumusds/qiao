package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUnlockSources(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	// 没有指定来源：拒绝，不悄悄生成弱保护的秘密。
	if _, _, err := Unlock(dir, "", false); !errors.Is(err, ErrNoUnlock) {
		t.Fatalf("得到 %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("被拒时不应创建目录")
	}
	// 显式选择本地模式：生成一次，之后复用同一份。
	s1, local, err := Unlock(dir, "", true)
	if err != nil || !local || len(s1) < 32 {
		t.Fatalf("%v %v %d", err, local, len(s1))
	}
	s2, local, err := Unlock(dir, "", false)
	if err != nil || !local || !bytes.Equal(s1, s2) {
		t.Fatalf("复用本地秘密: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, LocalUnlockFile)); fi.Mode().Perm() != 0o600 {
		t.Errorf("本地秘密文件权限 %v", fi.Mode().Perm())
	}
	// 指定文件优先；权限过宽的文件被拒。
	f := filepath.Join(t.TempDir(), "u")
	os.WriteFile(f, []byte("from-file"), 0o600)
	s3, local, err := Unlock(dir, f, false)
	if err != nil || local || string(s3) != "from-file" {
		t.Fatalf("%q %v %v", s3, local, err)
	}
	os.Chmod(f, 0o644)
	if _, _, err := Unlock(dir, f, false); err == nil {
		t.Error("其他用户可读的秘密文件被接受")
	}
}

func TestWriteSecretFileDoesNotOverwrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "invite")
	if err := WriteSecretFile(p, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := WriteSecretFile(p, []byte("b")); err == nil {
		t.Error("覆盖了已有文件")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("权限 %v", fi.Mode().Perm())
	}
}

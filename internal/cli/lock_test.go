package cli

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLockDir(t *testing.T) {
	busy := t.TempDir()
	f, err := os.Open(busy)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := LockDir(busy); !errors.Is(err, ErrBusy) {
		t.Fatalf("别人锁住时应报 ErrBusy：%v", err)
	}
	free := t.TempDir()
	if err := LockDir(free); err != nil {
		t.Fatal(err)
	}
	if err := LockDir(free); err != nil {
		t.Fatalf("同一进程重复加锁应直接返回：%v", err)
	}
	if err := LockDir(free + "/none"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("目录不存在：%v", err)
	}
}

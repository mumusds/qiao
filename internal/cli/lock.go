package cli

import (
	"errors"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// ErrBusy 表示状态目录已被另一个进程锁住。
var ErrBusy = errors.New("另一个安装正在进行（状态目录已被锁住）；等它结束后再运行")

var (
	lockMu sync.Mutex
	locked = map[string]*os.File{}
)

// LockDir 给已存在的状态目录加独占锁（flock），防止两个安装同时改同一个目录（OPS-01）。
// 锁随进程结束释放；同一进程对同一目录重复调用直接返回。
func LockDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	lockMu.Lock()
	defer lockMu.Unlock()
	if locked[abs] != nil {
		return nil
	}
	f, err := os.Open(abs)
	if err != nil {
		return err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return ErrBusy
		}
		return err
	}
	locked[abs] = f
	return nil
}

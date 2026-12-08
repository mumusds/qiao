package hostnet

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// OpenTUN 创建（或附着到）一个三层隧道接口并返回其文件。
// 接口不持久：持有它的进程退出或被杀后，内核立即删除接口及其上的路由。
// 这正是出站保护要覆盖的情形，见 guard.go。
func OpenTUN(name string) (*os.File, error) {
	if !ifNameRE.MatchString(name) {
		return nil, fmt.Errorf("%w: %q", ErrBadIfName, name)
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("hostnet: 打开 /dev/net/tun: %w", err)
	}
	var req struct {
		name  [unix.IFNAMSIZ]byte
		flags uint16
		_     [22]byte
	}
	copy(req.name[:], name)
	req.flags = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&req))); errno != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("hostnet: TUNSETIFF %s: %w", name, errno)
	}
	// 非阻塞模式让运行时用轮询器读它：这样关闭文件能唤醒正在读的协程，服务才能干净停止。
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("hostnet: 设置非阻塞: %w", err)
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

package hostnet

import (
	"errors"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// MinMTU 与 MaxMTU 是隧道接口 MTU 的可接受范围。
const (
	MinMTU = 1280
	MaxMTU = 9000
	// DefaultMTU 给底层 1500 的链路留出隧道头部开销。
	DefaultMTU = 1300
	// TxQueueLen 是隧道接口的发送队列长度，取上游 tun.tx_queue 的默认值（overlay/tun_linux.go）。
	// 隧道接口由本包创建，不经上游，内核给的默认只有 500：应用突发发包时，上游来不及读的包在这里就被丢掉
	// （M3-A 第九批规模实验：每台 500 个 UDP 包同时发出时，约一半丢在发送方的这个队列与接收方的套接字上）。
	TxQueueLen = 5000
)

// ErrBadAddr 表示给隧道接口的地址不在组网网段内，或网段不是 IPv4。
var ErrBadAddr = errors.New("hostnet: 隧道地址与组网网段不符")

type ifreqAddr struct {
	name [unix.IFNAMSIZ]byte
	addr unix.RawSockaddrInet4
	_    [8]byte
}

type ifreqInt struct {
	name [unix.IFNAMSIZ]byte
	val  int32
	_    [20]byte
}

type ifreqFlags struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	_     [22]byte
}

func ioctl(fd int, req uint, arg unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

// ConfigureTUN 给隧道接口配上本机的组网地址与掩码、设置 MTU 与发送队列长度并启用。
//
// 启用后内核只会产生一条指向该接口的组网网段直连路由。这里不添加默认路由，
// 不改 DNS，不碰其他接口（CL-01：互联网、DNS、IPv6 默认路由维持原路径）。
// 重复调用结果相同。
func ConfigureTUN(name string, addr netip.Addr, overlay netip.Prefix, mtu int) error {
	if !ifNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrBadIfName, name)
	}
	overlay = overlay.Masked()
	if !addr.Is4() || !overlay.Addr().Is4() || !overlay.Contains(addr) || overlay.Bits() > 30 {
		return fmt.Errorf("%w: %s 不在 %s 内", ErrBadAddr, addr, overlay)
	}
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < MinMTU || mtu > MaxMTU {
		return fmt.Errorf("hostnet: MTU %d 超出范围 %d～%d", mtu, MinMTU, MaxMTU)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("hostnet: 打开配置套接字: %w", err)
	}
	defer unix.Close(fd)

	var a ifreqAddr
	copy(a.name[:], name)
	a.addr.Family = unix.AF_INET
	a.addr.Addr = addr.As4()
	if err := ioctl(fd, unix.SIOCSIFADDR, unsafe.Pointer(&a)); err != nil {
		return fmt.Errorf("hostnet: 设置 %s 地址: %w", name, err)
	}
	bits := overlay.Bits()
	mask := ^uint32(0) << (32 - bits)
	a.addr.Addr = [4]byte{byte(mask >> 24), byte(mask >> 16), byte(mask >> 8), byte(mask)}
	if err := ioctl(fd, unix.SIOCSIFNETMASK, unsafe.Pointer(&a)); err != nil {
		return fmt.Errorf("hostnet: 设置 %s 掩码: %w", name, err)
	}
	var m ifreqInt
	copy(m.name[:], name)
	m.val = int32(mtu)
	if err := ioctl(fd, unix.SIOCSIFMTU, unsafe.Pointer(&m)); err != nil {
		return fmt.Errorf("hostnet: 设置 %s MTU: %w", name, err)
	}
	m.val = TxQueueLen
	if err := ioctl(fd, unix.SIOCSIFTXQLEN, unsafe.Pointer(&m)); err != nil {
		return fmt.Errorf("hostnet: 设置 %s 发送队列长度: %w", name, err)
	}
	var f ifreqFlags
	copy(f.name[:], name)
	if err := ioctl(fd, unix.SIOCGIFFLAGS, unsafe.Pointer(&f)); err != nil {
		return fmt.Errorf("hostnet: 读取 %s 标志: %w", name, err)
	}
	f.flags |= unix.IFF_UP | unix.IFF_RUNNING
	if err := ioctl(fd, unix.SIOCSIFFLAGS, unsafe.Pointer(&f)); err != nil {
		return fmt.Errorf("hostnet: 启用 %s: %w", name, err)
	}
	// 设置后从内核读回核验（docs/dev/09）：地址、掩码、MTU 与启用标志任何一项不符都算失败。
	var ra, rm ifreqAddr
	copy(ra.name[:], name)
	copy(rm.name[:], name)
	var rmtu ifreqInt
	copy(rmtu.name[:], name)
	var rf ifreqFlags
	copy(rf.name[:], name)
	for _, q := range []struct {
		req uint
		arg unsafe.Pointer
	}{{unix.SIOCGIFADDR, unsafe.Pointer(&ra)}, {unix.SIOCGIFNETMASK, unsafe.Pointer(&rm)}, {unix.SIOCGIFMTU, unsafe.Pointer(&rmtu)}, {unix.SIOCGIFFLAGS, unsafe.Pointer(&rf)}} {
		if err := ioctl(fd, q.req, q.arg); err != nil {
			return fmt.Errorf("hostnet: 读回 %s 的配置: %w", name, err)
		}
	}
	if ra.addr.Addr != addr.As4() || rm.addr.Addr != a.addr.Addr || int(rmtu.val) != mtu || rf.flags&unix.IFF_UP == 0 {
		return fmt.Errorf("hostnet: %s 的配置读回与设置不符（地址 %v、掩码 %v、MTU %d、标志 %#x）", name, ra.addr.Addr, rm.addr.Addr, rmtu.val, rf.flags)
	}
	return nil
}

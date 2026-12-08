package hostnet

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func bindToDevice(name string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
		}); err != nil {
			return err
		}
		return serr
	}
}

// ListenTCPOnDevice 在隧道接口上监听一个 TCP 端口，套接字绑定到该接口（SO_BINDTODEVICE）。
//
// 这样进来的连接只可能是经隧道解密交付的包：其他接口上伪造组网源地址的连接到不了这个套接字，
// 所以连接的对端地址可以当作隧道已验证的对端身份使用（GW-01：控制消息不走明文路径）。
func ListenTCPOnDevice(ctx context.Context, name string, addr netip.AddrPort) (net.Listener, error) {
	if !ifNameRE.MatchString(name) {
		return nil, fmt.Errorf("%w: %q", ErrBadIfName, name)
	}
	lc := net.ListenConfig{Control: bindToDevice(name)}
	return lc.Listen(ctx, "tcp4", addr.String())
}

// DialTCPOnDevice 从隧道接口、以本机组网地址为源发起 TCP 连接。绑定接口保证连接不会走别的路径。
func DialTCPOnDevice(ctx context.Context, name string, self netip.Addr, to netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	if !ifNameRE.MatchString(name) {
		return nil, fmt.Errorf("%w: %q", ErrBadIfName, name)
	}
	d := net.Dialer{Timeout: timeout, Control: bindToDevice(name), LocalAddr: &net.TCPAddr{IP: self.AsSlice()}}
	return d.DialContext(ctx, "tcp4", to.String())
}

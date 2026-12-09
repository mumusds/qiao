package hostnet

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// PeerCred 是内核在连接建立时记录的对端进程凭据（SO_PEERCRED）。调用方无法伪造。
type PeerCred struct {
	UID, GID uint32
	PID      int32
}

// ErrNotUnix 表示连接不是 Unix 域套接字，取不到调用者凭据。
var ErrNotUnix = errors.New("hostnet: 不是 Unix 域套接字连接")

// UnixPeerCred 取本机接口连接另一端的进程凭据（CL-03、OPS-02）。取不到一律当作失败，由调用方拒绝。
func UnixPeerCred(c net.Conn) (PeerCred, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return PeerCred{}, ErrNotUnix
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return PeerCred{}, err
	}
	if serr != nil {
		return PeerCred{}, serr
	}
	return PeerCred{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
}

// ListenUnix 在 path 上建立本机接口的 Unix 流套接字。
//
// 套接字文件对所有本机用户可连接（0666）：鉴权不靠文件权限，而靠每个连接的内核凭据，
// 这样无权账户的尝试会被服务端拒绝并留痕，而不是悄悄停在文件系统一层（T24）。
// 上级目录不存在时创建为 0755；已有的同名套接字（上次运行留下的）先删除，其他类型的文件不动。
func ListenUnix(path string) (net.Listener, error) {
	if len(path) >= 100 {
		return nil, fmt.Errorf("hostnet: 套接字路径过长: %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("hostnet: %s 已存在且不是套接字", path)
		}
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, fmt.Errorf("hostnet: %s 上已有服务在运行", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

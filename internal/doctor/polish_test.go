package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/ipc"
)

// 网关关着中继时只给一条 data-path 结论；到网关隧道不通（且并非只通 HTTPS）时给的是那一条专门的诊断。
func TestDataPathOneVerdict(t *testing.T) {
	peers := []ipc.Peer{{IP: "10.77.0.3", Related: true, Path: "none"}}
	r := &Report{}
	r.checkDataPath(&ipc.Status{Gateway: "connected", Relay: ipc.RelayOff, Peers: peers})
	if len(r.Checks) != 1 || !strings.Contains(r.Checks[0].Detail, "网关没有开启中继") || strings.Contains(r.Checks[0].Detail, "到网关隧道的会话也不通") {
		t.Fatalf("中继关闭：%+v", r.Checks)
	}
	r = &Report{}
	r.checkDataPath(&ipc.Status{Gateway: "unreachable", Relay: ipc.RelayUnreachable, Peers: peers})
	if len(r.Checks) != 1 || !strings.Contains(r.Checks[0].Detail, "到网关隧道的会话也不通") {
		t.Fatalf("到网关隧道不通：%+v", r.Checks)
	}
}

// 列不出状态目录时不能报“0 个秘密文件仅属主可访问”为通过。
func TestCheckPermsUnreadableDirIsNotPass(t *testing.T) {
	if os.Geteuid() == 0 {
		// root 不受目录权限限制：用一个不是目录的路径代替“列不出来”
		f := filepath.Join(t.TempDir(), "file")
		os.WriteFile(f, nil, 0o600)
		r := &Report{}
		r.checkPerms(f)
		if c := r.Checks[0]; c.Status == Pass {
			t.Fatalf("列不出来却通过：%+v", c)
		}
		return
	}
	d := filepath.Join(t.TempDir(), "state")
	os.Mkdir(d, 0o700)
	os.Chmod(d, 0o000)
	defer os.Chmod(d, 0o700)
	r := &Report{}
	r.checkPerms(d)
	if c := r.Checks[0]; c.Status == Pass {
		t.Fatalf("列不出来却通过：%+v", c)
	}
}

// 当前账户读不了状态目录：说清原因与办法，不说“尚未入网”，也不叫人去重新安装。
func TestRunForbidden(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 不受目录权限限制")
	}
	d := filepath.Join(t.TempDir(), "state")
	os.Mkdir(d, 0o700)
	os.Chmod(d, 0o000)
	defer os.Chmod(d, 0o700)
	r := Run(context.Background(), Options{Dir: d})
	if !r.Forbidden || r.OK || strings.Contains(r.Checks[0].Detail, "尚未入网") || strings.Contains(r.Checks[0].Fix, "qiao-install") {
		t.Fatalf("%+v", r)
	}
}

package endpoint

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/keystore"
)

// 续证（T19、ADR 0019）：签发端为同一设备签了新证书，网关随同步把它交给设备自己。
// 本机按续证规则复核后落盘；运行中的 qiaod 等对端得知新证书指纹后再热换（见 cmd/qiaod）。

// fileRenew 是续证落盘的日志：新绑定与新证书先整份写进它，再分别替换 binding.cbor 与 cert.pem，最后删除它。
// 中途崩溃时两份文件可能新旧不一；载入时有它就用它，下一次同步把替换做完。
const fileRenew = "renew.cbor"

type renewFile struct {
	Binding []byte `cbor:"1,keyasint"`
	CertPEM []byte `cbor:"2,keyasint"`
}

// acceptSelf 复核网关给出的本机绑定与证书，是续证就落盘。只在本轮状态证明已通过时调用：
// 新绑定必须正是成员快照为本机登记的那一份，否则对端也不会认，不换。
// 返回是否换了。复核不过不是错误：本机继续用原来的证书，直到它过期。
func acceptSelf(dir string, trust *core.TrustBundle, resp *control.SyncResponse, st *freshness.State, now time.Time) (bool, error) {
	if resp.SelfBinding == nil || st == nil {
		return false, nil
	}
	cur, err := loadPair(dir, now)
	if err != nil {
		return false, err
	}
	if bytes.Equal(cur.bindingRaw, resp.SelfBinding) {
		return false, finishRenew(dir)
	}
	want := identity.DeviceKeys{Tunnel: cur.binding.TunnelPublicKey, Auth: cur.binding.AuthPublicKey, Audit: cur.binding.AuditPublicKey}
	nb, _, err := identity.VerifyIssued(trust, resp.SelfBinding, []byte(resp.SelfCert), want, now)
	if err != nil {
		return false, nil
	}
	if identity.CheckRenewal(*cur.binding, *nb) != nil {
		return false, nil
	}
	d := core.Digest(resp.SelfBinding)
	listed := false
	for _, m := range st.Membership.Members {
		if m.DeviceID == nb.DeviceID && bytes.Equal(m.BindingDigest, d[:]) {
			listed = true
		}
	}
	if !listed {
		return false, nil
	}
	enc, err := cbor.Marshal(renewFile{Binding: resp.SelfBinding, CertPEM: []byte(resp.SelfCert)})
	if err != nil {
		return false, err
	}
	if err := writeAtomic(filepath.Join(dir, fileRenew), enc, 0o644); err != nil {
		return false, err
	}
	return true, finishRenew(dir)
}

// finishRenew 把续证日志里的一对文件换上，然后删除日志。没有日志时什么都不做。
func finishRenew(dir string) error {
	data, err := os.ReadFile(filepath.Join(dir, fileRenew))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rf renewFile
	if err := cbor.Unmarshal(data, &rf); err != nil {
		return os.Remove(filepath.Join(dir, fileRenew)) // 损坏的日志不用：载入时也不会采用它
	}
	if err := writeAtomic(filepath.Join(dir, fileBinding), rf.Binding, 0o644); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, fileCert), rf.CertPEM, 0o644); err != nil {
		return err
	}
	return os.Remove(filepath.Join(dir, fileRenew))
}

type pair struct {
	bindingRaw, certPEM []byte
	binding             *core.DeviceBinding
}

// loadPair 读出本机当前的绑定与证书并验证：签名、证书与绑定一致、对应本机三把密钥。
// 有续证日志且它验证通过、是现有绑定的续证时，用日志里的一对（替换做到一半时文件可能新旧不一）。
func loadPair(dir string, now time.Time) (*pair, error) {
	boot, err := loadBootstrap(dir)
	if err != nil {
		return nil, err
	}
	var want identity.DeviceKeys
	for file, dst := range map[string]*[]byte{fileAuth: &want.Auth, fileAudit: &want.Audit, fileTunnel: &want.Tunnel} {
		_, pub, err := keystore.PublicOf(filepath.Join(dir, file))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		*dst = pub
	}
	bindingRaw, berr := os.ReadFile(filepath.Join(dir, fileBinding))
	certPEM, cerr := os.ReadFile(filepath.Join(dir, fileCert))
	var p *pair
	if berr == nil && cerr == nil {
		if b, _, err := identity.VerifyIssued(&boot.Trust, bindingRaw, certPEM, want, now); err == nil {
			p = &pair{bindingRaw: bindingRaw, certPEM: certPEM, binding: b}
		} else {
			berr = err
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, fileRenew)); err == nil {
		var rf renewFile
		if cbor.Unmarshal(data, &rf) == nil {
			if b, _, err := identity.VerifyIssued(&boot.Trust, rf.Binding, rf.CertPEM, want, now); err == nil {
				if p == nil || identity.CheckRenewal(*p.binding, *b) == nil {
					return &pair{bindingRaw: rf.Binding, certPEM: rf.CertPEM, binding: b}, nil
				}
			}
		}
	}
	if p == nil {
		if berr == nil {
			berr = cerr
		}
		return nil, berr
	}
	return p, nil
}

package sync_test

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// 续证、改名与名称回收在网关上的部分（T19、UX-01、GW-04；ADR 0019）。

func (w *world) peerRaw(resp *control.SyncResponse, d *device) []byte {
	for _, raw := range append(append([][]byte{}, resp.Peers...), resp.Directory...) {
		var b core.DeviceBinding
		if core.Verify(raw, w.trust.NetworkID, w.trust.Resolver(), &b) == nil && b.DeviceID == d.id {
			return raw
		}
	}
	return nil
}

// issuerKey 取出签发密钥：测试用它签一份绕过签发端判重的名称对象。
func (w *world) issuerKey() *keystore.Key {
	w.t.Helper()
	k, err := keystore.Load(filepath.Join(w.adminDir, "issuer.key"), secret, core.PurposeIdentityIssue)
	if err != nil {
		w.t.Fatal(err)
	}
	return k
}

// 续证结果到了网关，但签名器还没推来新的成员快照：同步仍给旧绑定（各端按旧快照核对）；
// 新快照到了才给新的，设备自己也由 SelfBinding 领到新证书。
func TestRenewFollowsMembership(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	sg := w.signer()
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if ra := w.sync(a); !bytes.Equal(ra.SelfBinding, a.raw) || ra.SelfCert == "" {
		t.Fatal("同步没有给出设备自己的绑定与证书")
	}

	w.now = w.now.Add(time.Hour)
	ren, err := w.adm.Renew(ctx, b.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.enr.Renew(ctx, ren.Binding, ren.CertPEM); err != nil {
		t.Fatal(err)
	}
	if err := w.enr.Renew(ctx, ren.Binding, ren.CertPEM); err != nil {
		t.Errorf("同一续证结果重复提交应幂等: %v", err)
	}
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := w.peerRaw(w.sync(a), b); !bytes.Equal(got, b.raw) {
		t.Error("新成员快照到达前，网关应继续下发旧绑定")
	}
	if rb := w.sync(b); !bytes.Equal(rb.SelfBinding, b.raw) {
		t.Error("新成员快照到达前，设备自己也应拿到旧绑定")
	}

	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if got := w.peerRaw(w.sync(a), b); !bytes.Equal(got, ren.Binding) {
		t.Error("新成员快照到达后，网关应下发新绑定")
	}
	rb := w.sync(b)
	if !bytes.Equal(rb.SelfBinding, ren.Binding) || rb.SelfCert != string(ren.CertPEM) {
		t.Error("新成员快照到达后，设备应领到新绑定与新证书")
	}
	if !w.syn.Allowed(a.ip, b.ip) {
		t.Error("续证后乙不应失去成员身份")
	}
}

// 网关只收真正的续证：换了密钥、换了地址、版本不升、或者不是签发密钥签的，一律拒绝。
func TestGatewayRenewRefused(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	ren, err := w.adm.Renew(ctx, a.id)
	if err != nil {
		t.Fatal(err)
	}
	// 拿乙的证书配甲的绑定：证书与绑定对不上。
	other, err := w.adm.Renew(ctx, b.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.enr.Renew(ctx, ren.Binding, other.CertPEM); !errors.Is(err, identity.ErrIssuedMismatch) {
		t.Errorf("证书与绑定不配套: %v", err)
	}
	// 旧绑定原样再交一次：版本没有升高。
	var cur core.DeviceBinding
	if err := core.Verify(a.raw, w.trust.NetworkID, w.trust.Resolver(), &cur); err != nil {
		t.Fatal(err)
	}
	if err := w.enr.Renew(ctx, ren.Binding, ren.CertPEM); err != nil {
		t.Fatal(err)
	}
	if err := w.enr.Renew(ctx, a.raw, nil); err == nil {
		t.Error("网关接受了版本更低的绑定")
	}
	// 被撤销的设备不收续证。
	if err := w.adm.Revoke(ctx, b.id); err != nil {
		t.Fatal(err)
	}
	if _, err := w.syn.PushState(ctx, w.issue(w.signer())); err != nil && !errors.Is(err, admin.ErrNoState) {
		t.Fatal(err)
	}
	if err := w.enr.Renew(ctx, other.Binding, other.CertPEM); !errors.Is(err, enroll.ErrState) {
		t.Errorf("被撤销的设备续证: %v", err)
	}
}

// 改名：网关验签、判重；名称版本不回退；撤销后名称释放给新设备，地址不回收。
func TestGatewayRenameAndRecycle(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("开发笔记本"), w.enrollDevice("推理机")
	w.adminPolicy(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	sg := w.signer()
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	raw, err := w.adm.Rename(ctx, a.id, "财务终端")
	if err != nil {
		t.Fatal(err)
	}
	old, err := w.enr.Rename(ctx, raw)
	if err != nil || old != "开发笔记本" {
		t.Fatalf("改名: 旧名 %q, %v", old, err)
	}
	if old, err := w.enr.Rename(ctx, raw); err != nil || old != "" {
		t.Errorf("同一名称对象重复提交应幂等: %q %v", old, err)
	}
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := names(w, w.sync(b)); got[a.id] != "财务终端" {
		t.Errorf("对端看到的名称 %v", got)
	}
	if got := names(w, w.sync(a)); got[a.id] != "财务终端" {
		t.Errorf("本机看到的自己的名称 %v", got)
	}
	// 签发端绕过自己的判重（直接签一份与乙同名的对象）：网关仍拒绝并给出候选。
	dup, err := core.Sign(w.issuerKey(), core.DeviceName{NetworkID: w.trust.NetworkID, DeviceID: a.id, Name: "推理机", NameVersion: 9, IssuedAt: w.now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	var nt *enroll.NameTakenError
	if _, err := w.enr.Rename(ctx, dup); !errors.As(err, &nt) || nt.Suggestion == "" {
		t.Errorf("重名: %v", err)
	}
	// 撤销乙之后，“推理机”可以给新设备用；乙的地址不回收。
	if err := w.adm.Revoke(ctx, b.id); err != nil {
		t.Fatal(err)
	}
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	c, e, _ := w.request("推理机")
	if e.Name != "推理机" {
		t.Errorf("撤销后名称没有释放：新设备得到 %q", e.Name)
	}
	if c.ip == b.ip {
		t.Error("撤销设备的地址被回收给了新设备")
	}
}

// 第 7 版迁移重建入网表：旧库里的登记原样保留，且之后可以记“已撤销”。
func TestMigrationV7KeepsEnrollments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.db")
	old := gwsync.Migrations[:len(gwsync.Migrations)-1]
	db, err := store.Open(ctx, path, old)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`insert into invites(token_hash, created_at, expires_at, used_by) values(x'01', 1, 2, x'aa')`); err != nil {
			return err
		}
		_, err := tx.Exec(`insert into enrollments(id, auth_key, invite_hash, request, name, name_key, candidate_ip, state, binding, cert_pem, created_at, updated_at, name_obj)
			values('enr-1', x'aa', x'01', x'00', '甲', '甲', '10.77.0.2', 'issued', x'b0', 'PEM', 1, 1, x'c0')`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = store.Open(ctx, path, gwsync.Migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	err = db.Update(ctx, func(tx *sql.Tx) error {
		var name, state, pem string
		var nobj []byte
		if err := tx.QueryRow(`select name, state, cert_pem, name_obj from enrollments where id = 'enr-1'`).Scan(&name, &state, &pem, &nobj); err != nil {
			return err
		}
		if name != "甲" || state != "issued" || pem != "PEM" || !bytes.Equal(nobj, []byte{0xc0}) {
			t.Errorf("迁移后 %q %q %q %x", name, state, pem, nobj)
		}
		_, err := tx.Exec(`update enrollments set state = 'revoked' where id = 'enr-1'`)
		return err
	})
	if err != nil {
		t.Fatalf("迁移后不能记已撤销: %v", err)
	}
}

package m1b

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/endpoint"
)

// 续证与改名走真实的控制接口（M2-A 第二批；T19、UX-01；ADR 0019）：签发端续证 → 交给网关 →
// 签名器推新成员快照 → 设备同步领到新证书、对端看到新绑定；改名后各端显示新名，本机名取签名的名称对象。
// 数据面的热换与重叠窗口在 m2a/renew_lab.sh。

func (w *world) renew(n *node) *admin.Issued {
	w.t.Helper()
	iss, err := w.adm.Renew(ctx, n.id)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.gw.Renew(ctx, w.adm, control.RenewPayload{Binding: iss.Binding, CertPEM: string(iss.CertPEM)}); err != nil {
		w.t.Fatalf("交给网关: %v", err)
	}
	return iss
}

func TestRenewOverControlAPI(t *testing.T) {
	w := newWorld(t)
	a, b := w.enroll("甲"), w.enroll("乙")
	w.publish(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	w.prove()
	w.sync(a)
	w.sync(b)
	oldFP := b.en.Binding.CertFingerprint

	w.now = w.now.Add(time.Minute)
	iss := w.renew(b)

	// 签名器还没推新快照：乙同步后不换（新绑定还没被成员快照登记，对端也不会认）。
	w.sync(b)
	if en, err := endpoint.LoadEnrolled(b.dir, w.now); err != nil || en.Binding.BindingVersion != 1 {
		t.Fatalf("新快照之前乙就换了证书: %v", err)
	}
	if l := w.sync(a); len(l.Peers) != 1 || l.Peers[0].CertFingerprint != oldFP {
		t.Fatalf("新快照之前甲看到的乙: %+v", l.Peers)
	}

	w.prove()
	w.sync(b)
	en, err := endpoint.LoadEnrolled(b.dir, w.now)
	if err != nil {
		t.Fatal(err)
	}
	if en.Binding.BindingVersion != 2 || !bytes.Equal(en.CertPEM, iss.CertPEM) {
		t.Fatalf("乙没有领到新证书：绑定第 %d 版", en.Binding.BindingVersion)
	}
	if en.Binding.DeviceID != b.id || core.KeyFingerprint(en.Binding.AuthPublicKey) != core.KeyFingerprint(b.en.Binding.AuthPublicKey) {
		t.Error("续证改变了身份")
	}
	if _, err := os.Stat(filepath.Join(b.dir, "renew.cbor")); !os.IsNotExist(err) {
		t.Error("续证日志没有清理")
	}
	l := w.sync(a)
	if len(l.Peers) != 1 || l.Peers[0].CertFingerprint == oldFP || l.Peers[0].CertFingerprint != en.Binding.CertFingerprint {
		t.Fatalf("甲看到的乙证书指纹没有更新: %+v", l.Peers)
	}
	if l.Peers[0].Fingerprint != core.KeyFingerprint(b.en.Binding.AuthPublicKey) {
		t.Error("续证后身份指纹变了")
	}
	// 用旧身份（内存里的 b.en）继续同步与载入世界都照常：编号与密钥没变。
	if lb := w.sync(b); lb.ProofProblem != "" {
		t.Errorf("续证后乙的状态证明: %s", lb.ProofProblem)
	}
}

// 网关给的“本机绑定”不是本机的续证（换了密钥），或者成员快照没有登记它：本机不换。
func TestSelfBindingMustBeRenewalAndListed(t *testing.T) {
	w := newWorld(t)
	a, b := w.enroll("甲"), w.enroll("乙")
	w.publish(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	w.prove()
	resp := w.pull(a)
	// 把乙的绑定与证书当成甲的交给甲。
	rb := w.pull(b)
	resp.SelfBinding, resp.SelfCert = rb.SelfBinding, rb.SelfCert
	if err := endpoint.Accept(a.dir, a.en, resp, w.now); err != nil {
		t.Fatal(err)
	}
	if en, err := endpoint.LoadEnrolled(a.dir, w.now); err != nil || en.Binding.DeviceID != a.id {
		t.Fatalf("甲换成了别人的身份: %v", err)
	}
	// 真续证，但网关提前给出（成员快照仍登记旧的）。
	iss := w.renew(a)
	resp = w.pull(a)
	resp.SelfBinding, resp.SelfCert = iss.Binding, string(iss.CertPEM)
	if err := endpoint.Accept(a.dir, a.en, resp, w.now); err != nil {
		t.Fatal(err)
	}
	if en, _ := endpoint.LoadEnrolled(a.dir, w.now); en.Binding.BindingVersion != 1 {
		t.Error("成员快照没有登记的新绑定被采用了")
	}
}

// 换到一半崩溃：binding.cbor 已是新的、cert.pem 还是旧的。载入时用续证日志里的一对，下一次同步补完。
func TestRenewJournalRecovers(t *testing.T) {
	w := newWorld(t)
	a := w.enroll("甲")
	w.publish(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	w.prove()
	w.sync(a)
	w.now = w.now.Add(time.Minute) // 时间不动时新证书与旧证书逐字节相同（签名是确定的）
	iss := w.renew(a)
	w.prove()
	// 先正常领取一次，再把磁盘摆成“半途”的样子。
	w.sync(a)
	if en, err := endpoint.LoadEnrolled(a.dir, w.now); err != nil || en.Binding.BindingVersion != 2 {
		t.Fatalf("没有领到新证书: %v", err)
	}
	if err := os.WriteFile(filepath.Join(a.dir, "cert.pem"), []byte(a.en.CertPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.LoadEnrolled(a.dir, w.now); err == nil {
		t.Fatal("构造半途状态失败：新绑定配旧证书居然验得过")
	}
	// 续证日志的磁盘格式：CBOR，键 1 是绑定原文，键 2 是证书 PEM（internal/endpoint/renew.go）。
	journal, err := cbor.Marshal(struct {
		Binding []byte `cbor:"1,keyasint"`
		CertPEM []byte `cbor:"2,keyasint"`
	}{iss.Binding, iss.CertPEM})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.dir, "renew.cbor"), journal, 0o644); err != nil {
		t.Fatal(err)
	}
	en, err := endpoint.LoadEnrolled(a.dir, w.now)
	if err != nil || en.Binding.BindingVersion != 2 {
		t.Fatalf("有续证日志时应载入新的一对: %v", err)
	}
	w.sync(a)
	if _, err := os.Stat(filepath.Join(a.dir, "renew.cbor")); !os.IsNotExist(err) {
		t.Error("同步后续证日志应已清理")
	}
	if c, _ := os.ReadFile(filepath.Join(a.dir, "cert.pem")); !bytes.Equal(c, iss.CertPEM) {
		t.Error("同步后 cert.pem 应是新证书")
	}
}

// 改名：经控制接口交给网关；对端与本机都按签名的名称对象显示新名；签发端历史里有旧名。
func TestRenameOverControlAPI(t *testing.T) {
	w := newWorld(t)
	a, b := w.enroll("甲"), w.enroll("乙")
	w.publish(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	w.prove()
	raw, err := w.adm.Rename(ctx, b.id, "推理机")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.gw.Rename(ctx, w.adm, control.NamePayload{Name: raw}); err != nil {
		t.Fatal(err)
	}
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if l := w.sync(a); l.Names[b.id] != "推理机" {
		t.Errorf("甲看到的乙: %q", l.Names[b.id])
	}
	if l := w.sync(b); l.Names[b.id] != "推理机" {
		t.Errorf("乙看到的自己: %q", l.Names[b.id])
	}
	hs, err := w.adm.History(ctx, b.id)
	if err != nil || len(hs) != 1 || hs[0].Name != "乙" {
		t.Errorf("历史 %+v %v", hs, err)
	}
}

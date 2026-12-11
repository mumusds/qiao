// Package m1b 把可信管理端、状态签名器、网关（入网服务 + 同步服务）、设备端接在一起，经真实的 TLS 控制接口
// 走完“签署策略 → 发布到网关 → 设备同步 → 重新验证出本机的中央状态”的流程，并验证未授权的发布、伪造的凭据、
// 被改写或拼凑的状态证明、以及回退都被拒绝（GW-02、GW-03、POL-03、POL-05、POL-07；规格 3.1“中央策略只是上限”）。
// 数据面（隧道、闸门）与逐端口授权不在这里，见 paths_lab.sh 与 test/integration/m1c。
package m1b

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

var (
	ctx     = context.Background()
	kdf     = keystore.KDFParams{Time: 1, MemKiB: 19 << 10, Threads: 1}
	secret  = []byte("unlock-for-tests")
	overlay = netip.MustParsePrefix("10.77.0.0/24")
)

type world struct {
	t        *testing.T
	adminDir string
	adm      *admin.Admin
	enr      *enroll.Service
	syn      *gwsync.Service
	srv      *httptest.Server
	boot     *core.Bootstrap
	gw       *control.Client
	now      time.Time
	clock    func() time.Time
	sg       *admin.Signer // 状态签名器：与管理端同一个状态目录、另一把密钥；用到时才打开
}

// node 是一台走完入网的设备：数据目录、验证过的身份、解锁后的授权密钥。
type node struct {
	dir  string
	en   *endpoint.Enrolled
	auth *keystore.Key
	id   string
	ip   netip.Addr
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, now: time.Now().Truncate(time.Second), adminDir: t.TempDir()}
	w.clock = func() time.Time { return w.now }
	trust, err := admin.Init(ctx, w.adminDir, overlay, secret, kdf, w.clock)
	if err != nil {
		t.Fatal(err)
	}
	if w.adm, err = admin.Open(ctx, w.adminDir, secret, w.clock); err != nil {
		t.Fatal(err)
	}
	gwDir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(gwDir, "gateway.db"), gwsync.Migrations)
	if err != nil {
		t.Fatal(err)
	}
	if w.enr, err = enroll.NewService(db, trust, w.clock); err != nil {
		t.Fatal(err)
	}
	if w.syn, err = gwsync.NewService(ctx, db, trust, w.clock); err != nil {
		t.Fatal(err)
	}
	cert, pin, err := keystore.EnsureServerTLS(gwDir, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	// 与 cmd/qiao-gateway 相同的接法：入网服务的 mux 上再挂同步服务，管理凭据由入网服务校验。
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := w.enr.Mux(log)
	w.syn.Register(mux, log, w.enr.CheckAdmin)
	w.srv = httptest.NewUnstartedServer(mux)
	w.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	w.srv.StartTLS()
	w.boot = &core.Bootstrap{Trust: *trust, GatewayURL: w.srv.URL, GatewayPin: pin}
	if w.gw, err = control.NewClient(w.srv.URL, pin); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.srv.Close(); w.adm.Close(); db.Close() })
	return w
}

// enroll 让一台新设备走完入网：提交申请、签发端按指纹批准并回传、设备领取并验证。
func (w *world) enroll(name string) *node {
	w.t.Helper()
	n := &node{dir: w.t.TempDir()}
	invite, _, err := w.enr.CreateInvite(ctx, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	opts := endpoint.Options{Dir: n.dir, Bootstrap: w.boot, ExpectTrustFP: w.boot.Trust.Fingerprint(), Invite: invite, Name: name, Secret: secret, KDF: kdf, Now: w.clock}
	st, err := endpoint.Enroll(ctx, opts)
	if err != nil || st.Phase != endpoint.PhasePending {
		w.t.Fatalf("%s 提交申请: %v", name, err)
	}
	items, err := w.gw.Pending(ctx, w.adm)
	if err != nil {
		w.t.Fatal(err)
	}
	approved := false
	for _, it := range items {
		rv, err := w.adm.Inspect(it.Request, it.CandidateIP)
		if err != nil || !core.EqualFingerprint(rv.Fingerprint, st.Fingerprint) {
			continue
		}
		iss, err := w.adm.Approve(ctx, it.Request, it.CandidateIP, st.Fingerprint)
		if err != nil {
			w.t.Fatal(err)
		}
		if err := w.gw.Issue(ctx, w.adm, control.IssuePayload{EnrollmentID: it.EnrollmentID, Binding: iss.Binding, CertPEM: string(iss.CertPEM), Name: iss.Name}); err != nil {
			w.t.Fatal(err)
		}
		approved = true
	}
	if !approved {
		w.t.Fatalf("待批列表里没有 %s 的申请", name)
	}
	if st, err = endpoint.Enroll(ctx, opts); err != nil || st.Phase != endpoint.PhaseEnrolled {
		w.t.Fatalf("%s 领取签发结果: %v", name, err)
	}
	if n.en, err = endpoint.LoadEnrolled(n.dir, w.now); err != nil {
		w.t.Fatal(err)
	}
	if n.auth, err = keystore.Load(filepath.Join(n.dir, "auth.key"), secret, core.PurposeDeviceAuth); err != nil {
		w.t.Fatal(err)
	}
	n.id, n.ip = n.en.Binding.DeviceID, netip.MustParseAddr(n.en.Binding.VirtualIP)
	return n
}

// publish 模拟 qiao-admin policy publish：签署策略文件并经控制接口交给网关。
func (w *world) publish(rules ...admin.PolicyRule) (raw []byte, version uint64) {
	w.t.Helper()
	raw, version, err := w.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: rules})
	if err != nil {
		w.t.Fatalf("签署策略: %v", err)
	}
	if err := w.gw.PublishPolicy(ctx, w.adm, raw); err != nil {
		w.t.Fatalf("发布策略: %v", err)
	}
	// 端点只经签名器的一组拿到自己的视图与证明（ADR 0026）：发布之后签名器跑一轮。
	w.prove()
	return raw, version
}

// sync 模拟 qiaod 的一次同步，返回同步后本机重新验证出的中央状态。
func (w *world) sync(n *node) *endpoint.Loaded {
	w.t.Helper()
	if err := endpoint.Sync(ctx, n.dir, n.en, n.auth, w.gw, nil, w.now); err != nil {
		w.t.Fatalf("同步: %v", err)
	}
	return w.load(n)
}

func (w *world) load(n *node) *endpoint.Loaded {
	w.t.Helper()
	l, err := endpoint.LoadWorld(n.dir, n.en, w.now)
	if err != nil {
		w.t.Fatalf("LoadWorld: %v", err)
	}
	return l
}

// pull 直接取网关给这台设备的原始同步数据。
func (w *world) pull(n *node) *control.SyncResponse {
	w.t.Helper()
	auth, err := endpoint.SignSync(n.auth, n.en.Binding.NetworkID, n.id, w.now)
	if err != nil {
		w.t.Fatal(err)
	}
	resp, err := w.gw.Sync(ctx, auth)
	if err != nil {
		w.t.Fatalf("拉取同步数据: %v", err)
	}
	return resp
}

// curVer 是管理端当前的策略版本。每签发或撤销一台设备，策略都会随成员快照出一个新版本（POL-07），
// 所以版本号的断言都相对它来写。
func (w *world) curVer() uint64 {
	w.t.Helper()
	raw, err := w.adm.CurrentPolicy(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	if raw == nil {
		return 0
	}
	var p core.PolicySnapshot
	if err := core.Verify(raw, w.boot.Trust.NetworkID, w.boot.Trust.Resolver(), &p); err != nil {
		w.t.Fatal(err)
	}
	return p.Version
}

// issue 模拟 qiao-admin 的状态签名器跑一轮：读登记簿里的当前状态，签一份全网证明，并为每台设备签一份证明、附上它的视图。
// 签名器用与管理端相同的口令解锁同一目录下的 freshness.key。
func (w *world) issue() control.StateBundle {
	w.t.Helper()
	if w.sg == nil {
		sg, err := admin.OpenSigner(ctx, w.adminDir, secret, w.clock, freshness.DefaultMaxProofLifetime)
		if err != nil {
			w.t.Fatalf("打开状态签名器: %v", err)
		}
		w.sg = sg
		w.t.Cleanup(func() { sg.Close() })
	}
	b, err := w.sg.Issue(ctx, freshness.DefaultMaxProofLifetime)
	if err != nil {
		w.t.Fatalf("签发状态证明: %v", err)
	}
	out := control.StateBundle{Proof: b.Proof, Policy: b.Policy, Membership: b.Membership, Revocation: b.Revocation}
	for _, v := range b.Views {
		out.Views = append(out.Views, control.StateView{DeviceID: v.DeviceID, Proof: v.Proof, Policy: v.Policy})
	}
	return out
}

// forDev 把签名器的一组换成网关给设备 n 的那一份：它自己的证明与策略视图，成员与撤销不变（ADR 0026）。
func forDev(t *testing.T, b control.StateBundle, n *node) control.StateBundle {
	t.Helper()
	for _, v := range b.Views {
		if v.DeviceID == n.id {
			b.Proof, b.Policy, b.Views = v.Proof, v.Policy, nil
			return b
		}
	}
	t.Fatalf("这一组里没有 %s 的视图", n.id)
	return b
}

// prove 签一份证明并经控制接口交给网关。
func (w *world) prove() control.StateBundle {
	w.t.Helper()
	b := w.issue()
	if _, err := w.gw.PushState(ctx, b); err != nil {
		w.t.Fatalf("上传状态证明: %v", err)
	}
	return b
}

func apiCode(err error) string {
	var ae *control.APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return fmt.Sprint(err)
}

// rk 是策略里的一条规则，用设备编号表示。
type rk struct {
	src, dst, proto string
	port            uint16
}

func rules(rs ...rk) []rk { return append([]rk{}, rs...) }

func allow(src, dst *node, proto string, port uint16) rk { return rk{src.id, dst.id, proto, port} }

func policyRules(l *endpoint.Loaded) []rk {
	out := []rk{}
	if l.World.Policy == nil {
		return out
	}
	for _, r := range l.World.Policy.Rules {
		out = append(out, rk{r.SrcDeviceID, r.DstDeviceID, r.Proto, r.DstPort})
	}
	return out
}

func sortRules(rs []rk) []rk {
	out := append([]rk{}, rs...)
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]) < fmt.Sprint(out[j]) })
	return out
}

func peerIDs(l *endpoint.Loaded) []string {
	out := []string{}
	for _, p := range l.Peers {
		out = append(out, p.DeviceID)
	}
	return out
}

// expectWorld 核对一台设备重新验证出的中央状态：策略版本、对端（按地址排序）、它的策略视图里的规则。
// want 是全量策略的规则；设备只收到其中来源或目的是它、或写了 * 的那些（ADR 0026），这里按同样的口径筛。
// 对端只含与本机之间有规则的设备；World.Peers 与 Peers 必须是同一批设备。
func expectWorld(t *testing.T, who string, l *endpoint.Loaded, version uint64, peers []string, want []rk) {
	t.Helper()
	self := l.World.Self.DeviceID
	var mine []rk
	for _, r := range want {
		if r.src == self || r.dst == self || r.src == core.AnyDevice || r.dst == core.AnyDevice {
			mine = append(mine, r)
		}
	}
	want = mine
	if l.PolicyVersion != version {
		t.Errorf("%s: 策略版本 %d，预期 %d", who, l.PolicyVersion, version)
	}
	if !reflect.DeepEqual(peerIDs(l), peers) {
		t.Errorf("%s: 对端 %v，预期 %v", who, peerIDs(l), peers)
	}
	if len(l.World.Peers) != len(l.Peers) {
		t.Errorf("%s: World.Peers 有 %d 台，Peers 有 %d 台", who, len(l.World.Peers), len(l.Peers))
	}
	for _, p := range l.Peers {
		if b, ok := l.World.Peers[p.DeviceID]; !ok || b.VirtualIP != p.IP.String() {
			t.Errorf("%s: 对端 %s 不在 World.Peers 里或地址不符", who, p.DeviceID)
		}
	}
	if got := sortRules(policyRules(l)); !reflect.DeepEqual(got, sortRules(want)) {
		t.Errorf("%s: 策略规则 %v，预期 %v", who, got, sortRules(want))
	}
}

// expectNoProof 断言没有可用的状态证明：业务规则一条都不生效，并说明了原因。
func expectNoProof(t *testing.T, who string, l *endpoint.Loaded) {
	t.Helper()
	if !l.World.ValidUntil.IsZero() || l.ProofProblem == "" {
		t.Errorf("%s: 没有可用证明时 ValidUntil 应为零并给出原因: %s %q", who, l.World.ValidUntil, l.ProofProblem)
	}
}

// expectProof 断言状态证明可用，提交序号与截止时刻如预期。
func expectProof(t *testing.T, who string, l *endpoint.Loaded, seq uint64, until time.Time) {
	t.Helper()
	if l.ProofProblem != "" || l.ProofSequence != seq || !l.World.ValidUntil.Equal(until) {
		t.Errorf("%s: 证明序号 %d（预期 %d）截止 %s（预期 %s）问题 %q", who, l.ProofSequence, seq, l.World.ValidUntil, until, l.ProofProblem)
	}
}

func TestPolicyPublishSyncFlow(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enroll("甲"), w.enroll("乙"), w.enroll("丙")
	v0 := w.curVer()

	// 发布前：身份都在，但网关没有策略，谁也看不到谁。
	for name, n := range map[string]*node{"甲": a, "乙": b, "丙": c} {
		l := w.sync(n)
		expectWorld(t, name+"（发布前）", l, 0, []string{}, rules())
		expectNoProof(t, name+"（发布前）", l)
		if l.World.Policy != nil {
			t.Errorf("%s: 发布前就有策略", name)
		}
	}
	if w.syn.Allowed(a.ip, b.ip) {
		t.Error("发布前网关就允许甲发现乙")
	}

	// 甲可以访问乙的 tcp/22 与 udp/53；丙没有任何规则。规则文件按名称和编号混写。
	raw1, v1 := w.publish(
		admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22},
		admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "udp", Port: 53},
	)
	if v1 != v0+1 {
		t.Fatalf("首个发布的版本号 %d，预期 %d", v1, v0+1)
	}
	set1 := rules(allow(a, b, "tcp", 22), allow(a, b, "udp", 53))

	// 网关给甲的数据：甲自己的证明与策略视图（不是全量策略原文），以及只有乙的绑定。
	respA := w.pull(a)
	if bytes.Equal(respA.Policy, raw1) || respA.Proof == nil || len(respA.Peers) != 1 || !bytes.Equal(respA.Peers[0], bindingOf(t, b)) {
		t.Fatalf("网关给甲的数据不对: 对端 %d 个", len(respA.Peers))
	}
	// 没有规则的丙：拿得到自己的视图（它也要知道版本），视图里没有甲→乙，也拿不到任何对端。
	respC := w.pull(c)
	var vc core.PolicyView
	if err := core.Verify(respC.Policy, w.boot.Trust.NetworkID, w.boot.Trust.Resolver(), &vc); err != nil || vc.DeviceID != c.id || vc.Version != v1 || len(vc.Rules) != 0 ||
		respC.Peers == nil || len(respC.Peers) != 0 {
		t.Errorf("网关给丙的数据不对: 视图 %+v 对端 %d 个 %v", vc, len(respC.Peers), err)
	}

	la, lb, lc := w.sync(a), w.sync(b), w.sync(c)
	expectWorld(t, "甲", la, v1, []string{b.id}, set1)
	expectWorld(t, "乙", lb, v1, []string{a.id}, set1)
	expectWorld(t, "丙", lc, v1, []string{}, set1)
	if la.Peers[0].Fingerprint != core.KeyFingerprint(b.en.Binding.AuthPublicKey) || lb.Peers[0].Fingerprint != core.KeyFingerprint(a.en.Binding.AuthPublicKey) {
		t.Error("对端指纹不是对方授权公钥的指纹")
	}
	if la.Peers[0].IP != b.ip || la.Peers[0].CertFingerprint != b.en.Binding.CertFingerprint {
		t.Error("对端的地址或证书指纹不是对方绑定里的值")
	}
	// 中央策略只是上限：每条规则带着规则编号与授权世代，供本机逐条批准时引用。
	for _, r := range la.World.Policy.Rules {
		if r.RuleID == "" || r.GrantGeneration != 1 {
			t.Errorf("规则缺少编号或授权世代: %+v", r)
		}
	}
	// 发布之后签名器跑过一轮：三台设备的证明都可用。
	for name, l := range map[string]*endpoint.Loaded{"甲": la, "乙": lb, "丙": lc} {
		if l.ProofProblem != "" || l.World.ValidUntil.IsZero() {
			t.Errorf("%s: 证明不可用: %q", name, l.ProofProblem)
		}
	}
	if la.World.Self.DeviceID != a.id || la.World.NetworkID != w.boot.Trust.NetworkID {
		t.Error("World 里的本机身份不对")
	}

	// 网关的发现判定与策略一致：有规则的一对双向可见，丙对谁都不可见。
	for _, tc := range []struct {
		q, target *node
		want      bool
	}{{a, b, true}, {b, a, true}, {a, c, false}, {c, a, false}, {b, c, false}, {c, b, false}, {a, a, false}} {
		if got := w.syn.Allowed(tc.q.ip, tc.target.ip); got != tc.want {
			t.Errorf("Allowed(%s, %s) = %v，预期 %v", tc.q.ip, tc.target.ip, got, tc.want)
		}
	}

	// 规则未变再发布一次：不产生新版本，网关幂等接受。
	raw1b, v1b := w.publish(
		admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "udp", Port: 53},
		admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22},
	)
	if v1b != v1 || !bytes.Equal(raw1b, raw1) {
		t.Errorf("规则未变却产生了版本 %d", v1b)
	}

	// 第二版：收回甲→乙的 udp/53，新增丙→甲 tcp/443。
	_, v2 := w.publish(
		admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22},
		admin.PolicyRule{Src: "丙", Dst: "甲", Proto: "tcp", Port: 443},
	)
	if v2 != v1+1 {
		t.Fatalf("第二个版本号 %d", v2)
	}
	set2 := rules(allow(a, b, "tcp", 22), allow(c, a, "tcp", 443))
	expectWorld(t, "甲 v2", w.sync(a), v2, []string{b.id, c.id}, set2)
	expectWorld(t, "乙 v2", w.sync(b), v2, []string{a.id}, set2)
	expectWorld(t, "丙 v2", w.sync(c), v2, []string{a.id}, set2)

	// 清空策略：所有设备回到没有规则、没有对端。
	if _, v3 := w.publish(); v3 != v2+1 {
		t.Fatalf("第三个版本号 %d", v3)
	}
	for name, n := range map[string]*node{"甲": a, "乙": b, "丙": c} {
		expectWorld(t, name+" v3", w.sync(n), v2+1, []string{}, rules())
		if resp := w.pull(n); len(resp.Peers) != 0 {
			t.Errorf("%s: 策略清空后网关仍给出 %d 个对端", name, len(resp.Peers))
		}
	}
	if w.syn.Allowed(a.ip, b.ip) || w.syn.Allowed(c.ip, a.ip) {
		t.Error("策略清空后网关仍允许发现")
	}

	// 删除后重建的规则：授权世代加一，设备看到的就是新世代（旧的本地同意不能复用，T30）。
	_, v4 := w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22})
	l := w.sync(b)
	expectWorld(t, "乙 v4", l, v4, []string{a.id}, rules(allow(a, b, "tcp", 22)))
	if g := l.World.Policy.Rules[0].GrantGeneration; g != 2 {
		t.Errorf("删除后重建的规则授权世代是 %d，预期 2", g)
	}
}

// 各种冒充签发端的 Signer。
type signerFunc func(action string, body []byte) ([]byte, error)

func (f signerFunc) SignRequest(action string, body []byte) ([]byte, error) { return f(action, body) }

func TestUnauthorizedPublishRefused(t *testing.T) {
	w := newWorld(t)
	a, b := w.enroll("甲"), w.enroll("乙")
	base, baseVer := w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22})

	policyKey, err := keystore.Load(filepath.Join(w.adminDir, "policy.key"), secret, core.PurposePolicy)
	if err != nil {
		t.Fatal(err)
	}
	wider := core.PolicySnapshot{StateHeader: core.StateHeader{NetworkID: w.boot.Trust.NetworkID, Generation: w.boot.Trust.Generation, Version: baseVer + 1, IssuedAt: w.now.Unix()},
		Rules: []core.Rule{
			{RuleID: "r-1", GrantGeneration: 1, SrcDeviceID: a.id, DstDeviceID: b.id, Proto: "tcp", DstPort: 22},
			{RuleID: "r-2", GrantGeneration: 1, SrcDeviceID: b.id, DstDeviceID: a.id, Proto: "tcp", DstPort: 22},
		}}
	// 真策略密钥签的、版本更高的快照：内容本身是有效的，下面的失败只能来自调用凭据。
	validNext, err := core.Sign(policyKey, wider)
	if err != nil {
		t.Fatal(err)
	}
	// 签发密钥只用来构造“真密钥签的、但时间不对”的凭据。
	issuerKey, err := keystore.Load(filepath.Join(w.adminDir, "issuer.key"), secret, core.PurposeIdentityIssue)
	if err != nil {
		t.Fatal(err)
	}
	otherIssuer, err := keystore.Generate(core.PurposeIdentityIssue)
	if err != nil {
		t.Fatal(err)
	}
	otherPolicy, err := keystore.Generate(core.PurposePolicy)
	if err != nil {
		t.Fatal(err)
	}
	issuerReq := func(action string, body []byte, at time.Time) core.IssuerRequest {
		d := core.Digest(body)
		return core.IssuerRequest{NetworkID: w.boot.Trust.NetworkID, Action: action, Nonce: bytes.Repeat([]byte{0x5a}, 16), IssuedAt: at.Unix(), BodyDigest: d[:]}
	}

	authCases := []struct {
		name   string
		signer control.Signer
	}{
		{"没有凭据", signerFunc(func(string, []byte) ([]byte, error) { return nil, nil })},
		{"凭据是乱码", signerFunc(func(string, []byte) ([]byte, error) { return []byte("let me in"), nil })},
		{"另一把签发密钥签的凭据", signerFunc(func(action string, body []byte) ([]byte, error) {
			return core.Sign(otherIssuer, issuerReq(action, body, w.now))
		})},
		{"设备用授权密钥签的同步凭据", signerFunc(func(string, []byte) ([]byte, error) {
			return endpoint.SignSync(a.auth, w.boot.Trust.NetworkID, a.id, w.now)
		})},
		{"真凭据但是给别的动作的", signerFunc(func(_ string, body []byte) ([]byte, error) {
			return w.adm.SignRequest(control.ActionPending, body)
		})},
		{"真凭据但是给别的正文的", signerFunc(func(action string, _ []byte) ([]byte, error) {
			return w.adm.SignRequest(action, []byte(`{"policy":null}`))
		})},
		{"过期的真凭据", signerFunc(func(action string, body []byte) ([]byte, error) {
			at := w.now.Add(-enroll.AdminRequestSkew - time.Second)
			return core.Sign(issuerKey, issuerReq(action, body, at))
		})},
		{"来自未来的真凭据", signerFunc(func(action string, body []byte) ([]byte, error) {
			at := w.now.Add(enroll.AdminRequestSkew + time.Second)
			return core.Sign(issuerKey, issuerReq(action, body, at))
		})},
		{"真凭据被改了一位", signerFunc(func(action string, body []byte) ([]byte, error) {
			raw, err := w.adm.SignRequest(action, body)
			if err == nil {
				raw[len(raw)-1] ^= 0x01
			}
			return raw, err
		})},
	}
	for _, tc := range authCases {
		t.Run(tc.name, func(t *testing.T) {
			err := w.gw.PublishPolicy(ctx, tc.signer, validNext)
			var ae *control.APIError
			if !errors.As(err, &ae) || ae.Code != control.CodeAdminAuth || ae.Status != 401 {
				t.Errorf("得到 %v，预期 401 %s", err, control.CodeAdminAuth)
			}
		})
	}

	t.Run("截获的真凭据重放", func(t *testing.T) {
		// 攻击者截获了一次合法发布的请求（凭据与正文都是真的），原样再发。
		var captured []byte
		record := signerFunc(func(action string, body []byte) ([]byte, error) {
			raw, err := w.adm.SignRequest(action, body)
			captured = raw
			return raw, err
		})
		if err := w.gw.PublishPolicy(ctx, record, base); err != nil { // 同版本同原文，幂等成功
			t.Fatalf("合法的重复发布: %v", err)
		}
		replay := signerFunc(func(string, []byte) ([]byte, error) { return captured, nil })
		if err := w.gw.PublishPolicy(ctx, replay, base); apiCode(err) != control.CodeAdminAuth {
			t.Errorf("重放: %v", err)
		}
	})

	// 调用凭据是真的，但策略本身不是策略密钥签的 / 是回退：签发端被冒用也发布不了。
	lower := wider
	lower.Version = baseVer // 与已有版本同号、内容更宽
	lowerRaw, err := core.Sign(policyKey, lower)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := core.Sign(otherPolicy, wider)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(validNext)
	tampered[len(tampered)-1] ^= 0x01
	contentCases := []struct {
		name string
		raw  []byte
		code string
	}{
		{"另一把策略密钥签的策略", forged, control.CodeBadRequest},
		{"签名被改的策略", tampered, control.CodeBadRequest},
		{"空策略原文", nil, control.CodeBadRequest},
		{"设备绑定冒充策略", bindingOf(t, a), control.CodeBadRequest},
		{"版本不高于已有版本", lowerRaw, control.CodeStale},
	}
	for _, tc := range contentCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := w.gw.PublishPolicy(ctx, w.adm, tc.raw); apiCode(err) != tc.code {
				t.Errorf("得到 %v，预期 %s", err, tc.code)
			}
		})
	}

	// 以上全部被拒之后，网关的仍是原来那一版，设备看到的规则没有变宽。
	if v, err := w.syn.PublishedVersion(ctx); err != nil || v != baseVer {
		t.Errorf("被拒绝的发布改动了网关的策略: 版本 %d %v", v, err)
	}
	_ = base
	expectWorld(t, "乙", w.sync(b), baseVer, []string{a.id}, rules(allow(a, b, "tcp", 22)))
	expectWorld(t, "甲", w.sync(a), baseVer, []string{b.id}, rules(allow(a, b, "tcp", 22)))

	// 对照：同一份 validNext 用真凭据发布是成功的（证明上面的拒绝不是因为内容）。
	if err := w.gw.PublishPolicy(ctx, w.adm, validNext); err != nil {
		t.Fatalf("真凭据发布有效策略: %v", err)
	}
	// 设备拿到的版本跟着签名器的一组走（ADR 0026），这里不看；下面的回退被拒说明网关已收下这一版。
	// 之后旧版本经真凭据也回不去。
	if err := w.gw.PublishPolicy(ctx, w.adm, base); apiCode(err) != control.CodeStale {
		t.Errorf("回退到旧版本: %v", err)
	}
}

// 经 HTTP 的设备同步凭据：重放、冒名、过期、没入网的密钥都得到 401 device_auth，拿不到任何数据。
func TestSyncCredentialsOverHTTP(t *testing.T) {
	w := newWorld(t)
	a, b := w.enroll("甲"), w.enroll("乙")
	w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22})

	valid, err := endpoint.SignSync(a.auth, w.boot.Trust.NetworkID, a.id, w.now)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := w.gw.Sync(ctx, valid); err != nil || len(resp.Peers) != 1 {
		t.Fatalf("合法同步: %v", err)
	}
	stranger, err := keystore.Generate(core.PurposeDeviceAuth)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(k *keystore.Key, id string, at time.Time) []byte {
		raw, err := endpoint.SignSync(k, w.boot.Trust.NetworkID, id, at)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	adminAuth, err := w.adm.SignRequest(control.ActionSync, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"重放":           valid,
		"没入网的密钥自称是甲":   sign(stranger, a.id, w.now),
		"甲的密钥自称是乙":     sign(a.auth, b.id, w.now),
		"时间早于窗口":       sign(a.auth, a.id, w.now.Add(-gwsync.RequestSkew-time.Second)),
		"时间晚于窗口":       sign(a.auth, a.id, w.now.Add(gwsync.RequestSkew+time.Second)),
		"签发端的管理凭据冒充设备": adminAuth,
		"没有凭据":         nil,
	}
	for name, auth := range cases {
		t.Run(name, func(t *testing.T) {
			resp, err := w.gw.Sync(ctx, auth)
			var ae *control.APIError
			if !errors.As(err, &ae) || ae.Code != control.CodeDeviceAuth || ae.Status != 401 {
				t.Errorf("得到 %v，预期 401 %s", err, control.CodeDeviceAuth)
			}
			if resp != nil && (resp.Policy != nil || len(resp.Peers) != 0 || resp.Proof != nil || resp.Membership != nil || resp.Revocation != nil) {
				t.Error("拒绝时仍返回了数据")
			}
		})
	}
	// 设备端：同步失败时本机已接受的状态不动。
	before := w.sync(a)
	w.now = w.now.Add(time.Hour) // 网关时钟走了一小时，设备却拿一小时前的时间签
	if err := endpoint.Sync(ctx, a.dir, a.en, a.auth, w.gw, nil, w.now.Add(-time.Hour)); apiCode(err) != control.CodeDeviceAuth {
		t.Errorf("时钟偏差过大的同步: %v", err)
	}
	after, err := endpoint.LoadWorld(a.dir, a.en, w.now.Add(-time.Hour)) // 与 before 同一时刻比较（证明有效期按时刻算）
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Errorf("失败的同步改动了本机状态: %v", err)
	}
	if len(after.Peers) != 1 || after.Peers[0].DeviceID != b.id {
		t.Errorf("本机已接受的对端: %v", peerIDs(after))
	}
}

// 被控制的网关（或中间人拿到了 TLS 私钥）改写同步数据：设备逐项验证，不采用。
type tamperingGateway struct {
	inner  *control.Client
	mutate func(*control.SyncResponse)
}

func (g tamperingGateway) SyncAck(ctx context.Context, auth, ack []byte) (*control.SyncResponse, error) {
	resp, err := g.inner.SyncAck(ctx, auth, ack)
	if err == nil {
		g.mutate(resp)
	}
	return resp, err
}

func TestDeviceRejectsTamperedSyncData(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enroll("甲"), w.enroll("乙"), w.enroll("丙")
	w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22})
	view1 := w.pull(a).Policy // 甲的第一版视图
	w.sync(a)
	_, v2 := w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22}, admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 80})
	want := w.sync(a) // 甲已接受第二版
	expectWorld(t, "甲（前提）", want, v2, []string{b.id}, rules(allow(a, b, "tcp", 22), allow(a, b, "tcp", 80)))

	// 另一个网络的可信管理端签出的“策略”和“绑定”：签名本身有效，但不是本网络的信任根。
	evil := newWorld(t)
	ea, eb := evil.enroll("甲"), evil.enroll("乙")
	evil.publish(admin.PolicyRule{Src: ea.id, Dst: eb.id, Proto: "tcp", Port: 22})
	evilResp := evil.pull(ea)
	evilPolicy, evilBinding := evilResp.Policy, evilResp.Peers[0]
	cBinding := bindingOf(t, c)

	cases := []struct {
		name   string
		mutate func(*control.SyncResponse)
		want   error // nil 表示只要求报错
	}{
		{"换回旧版本策略", func(r *control.SyncResponse) { r.Policy = view1 }, endpoint.ErrPolicyRollback},
		{"声称没有策略", func(r *control.SyncResponse) { r.Policy = nil }, endpoint.ErrNoState},
		{"策略改一位", func(r *control.SyncResponse) { r.Policy[len(r.Policy)-1] ^= 0x01 }, nil},
		{"换成别的网络签的策略", func(r *control.SyncResponse) { r.Policy = evilPolicy }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := endpoint.Sync(ctx, a.dir, a.en, a.auth, tamperingGateway{w.gw, tc.mutate}, nil, w.now)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("得到 %v", err)
			}
			got, err := endpoint.LoadWorld(a.dir, a.en, w.now)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("被篡改的同步改动了本机状态: %+v %v", got, err)
			}
		})
	}

	// 对端绑定被调包：别的网络签的绑定不采用；多塞进来的真绑定（丙）没有规则，不成为对端。
	t.Run("对端绑定被调包或多塞", func(t *testing.T) {
		swap := tamperingGateway{w.gw, func(r *control.SyncResponse) { r.Peers = [][]byte{evilBinding, cBinding} }}
		if err := endpoint.Sync(ctx, a.dir, a.en, a.auth, swap, nil, w.now); err != nil {
			t.Fatalf("同步: %v", err)
		}
		// 乙的真绑定被网关扣下了：到乙的规则找不到对端（失败关闭），也不会指向别的设备。
		expectWorld(t, "甲", w.load(a), v2, []string{}, rules(allow(a, b, "tcp", 22), allow(a, b, "tcp", 80)))
	})
}

// bindingOf 取一台设备由签发端签署的绑定原文（设备本机保存的那份）。
func bindingOf(t *testing.T, n *node) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(n.dir, "binding.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ---------- 状态证明（POL-05、POL-07） ----------

// 策略发布到网关之后，还要有状态签名器对“策略 + 成员 + 撤销”整组签发的短期证明，设备才放行业务。
// 这里走完：签名器签发 → 网关验证后转发 → 设备整组验证、记高水位 → 设备交回应用确认。
func TestStateProofFlow(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enroll("甲"), w.enroll("乙"), w.enroll("丙")
	// 只签署并发布、签名器还没跑：端点拿不到任何策略（只收签名器为它签的视图，ADR 0026），业务一律拒绝。
	raw1, v1, err := w.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22}, {Src: "丙", Dst: "甲", Proto: "tcp", Port: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.gw.PublishPolicy(ctx, w.adm, raw1); err != nil {
		t.Fatal(err)
	}
	set1 := rules(allow(a, b, "tcp", 22), allow(c, a, "tcp", 443))
	l := w.sync(a)
	expectNoProof(t, "甲（无证明）", l)
	if l.PolicyVersion != 0 || l.World.Policy != nil || len(l.Peers) != 0 {
		t.Errorf("签名器没跑就拿到了策略: 版本 %d 对端 %v", l.PolicyVersion, peerIDs(l))
	}

	// 签名器签发并上传。网关给设备的四份对象取自同一组：它自己的证明与视图，同一组的成员与撤销。
	b1 := w.prove()
	if !bytes.Equal(b1.Policy, raw1) {
		t.Fatal("签名器证明的不是管理端当前的策略")
	}
	resp := w.pull(a)
	if mine := forDev(t, b1, a); !bytes.Equal(resp.Proof, mine.Proof) || !bytes.Equal(resp.Policy, mine.Policy) || !bytes.Equal(resp.Membership, b1.Membership) || !bytes.Equal(resp.Revocation, b1.Revocation) {
		t.Error("网关给设备的不是签名器交来的那一组对象")
	}
	if len(resp.Peers) != 2 {
		t.Errorf("网关给甲 %d 个对端", len(resp.Peers))
	}
	until1 := w.now.Add(freshness.DefaultMaxProofLifetime)
	for name, n := range map[string]*node{"甲": a, "乙": b, "丙": c} {
		l := w.sync(n)
		expectProof(t, name, l, 1, until1)
		if l.PolicyVersion != v1 {
			t.Errorf("%s: 策略版本 %d", name, l.PolicyVersion)
		}
	}
	expectWorld(t, "甲", w.load(a), v1, []string{b.id, c.id}, set1)

	// 设备交回“已在本机生效”的签名确认；网关的三态只从这份确认里取“已生效”。
	ack, err := endpoint.SignAck(a.auth, w.boot.Trust.NetworkID, a.id, v1, 0, true, "", w.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := endpoint.Sync(ctx, a.dir, a.en, a.auth, w.gw, ack, w.now); err != nil {
		t.Fatalf("带确认的同步: %v", err)
	}
	// 乙拿甲的确认来交：同步成功，确认不算数。
	if err := endpoint.Sync(ctx, b.dir, b.en, b.auth, w.gw, ack, w.now); err != nil {
		t.Fatalf("乙带着别人的确认同步: %v", err)
	}
	status, err := w.syn.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]gwsync.DeviceStatus{}
	for _, s := range status {
		seen[s.DeviceID] = s
	}
	if s := seen[a.id]; s.Published != v1 || s.Delivered != v1 || s.AckVersion != v1 || !s.AckApplied {
		t.Errorf("甲的三态: %+v", s)
	}
	if s := seen[b.id]; s.Published != v1 || s.Delivered != v1 || s.AckVersion != 0 || s.AckApplied {
		t.Errorf("乙的三态（没有交过自己的确认）: %+v", s)
	}

	// 续签：状态没变，序号不变，截止时刻后延。
	w.now = w.now.Add(5 * time.Minute)
	w.prove()
	expectProof(t, "甲（续签）", w.sync(a), 1, w.now.Add(freshness.DefaultMaxProofLifetime))

	// 策略变了：签名器的提交序号前进，设备拿到的是新的一组。
	_, v2 := w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22})
	w.prove()
	l = w.sync(a)
	expectWorld(t, "甲 v2", l, v2, []string{b.id}, rules(allow(a, b, "tcp", 22)))
	expectProof(t, "甲 v2", l, 2, w.now.Add(freshness.DefaultMaxProofLifetime))

	// 签名器停了：证明到期后业务全部拒绝；对端仍列出（拒绝与撤回通知还送得出去）。到期前一秒仍可用。
	until := l.World.ValidUntil
	w.now = until.Add(-time.Second)
	expectProof(t, "甲（到期前一秒）", w.load(a), 2, until)
	w.now = until
	// 网关手里只有到期的那份：设备不接受它，也不因此丢掉已有的策略与对端。
	if err := endpoint.Sync(ctx, a.dir, a.en, a.auth, w.gw, nil, w.now); !errors.Is(err, freshness.ErrExpired) {
		t.Errorf("网关给出到期的证明: 得到 %v，预期 freshness.ErrExpired", err)
	}
	l = w.load(a)
	expectNoProof(t, "甲（证明到期）", l)
	expectWorld(t, "甲（证明到期）", l, v2, []string{b.id}, rules(allow(a, b, "tcp", 22)))
	// 签名器恢复后一轮同步即可恢复。
	w.prove()
	expectProof(t, "甲（恢复）", w.sync(a), 2, w.now.Add(freshness.DefaultMaxProofLifetime))
}

// 被控制的网关改写、拼凑状态证明的各份对象，或把旧的一组整个放回来：设备整组拒绝，
// 继续按上一份已接受的状态执行；高水位保证旧组在本机对象被删掉之后也回不来。
func TestDeviceRejectsTamperedOrOldProof(t *testing.T) {
	w := newWorld(t)
	a, b := w.enroll("甲"), w.enroll("乙")
	r22 := admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22}
	_, v1 := w.publish(r22, admin.PolicyRule{Src: "乙", Dst: "甲", Proto: "tcp", Port: 22}) // 第一组：双向都开
	b1 := w.prove()
	w.sync(a)
	_, v2 := w.publish(r22) // 第二组：收回乙→甲
	b2 := w.prove()
	want := w.sync(a) // 甲已接受第二组
	expectWorld(t, "甲（前提）", want, v2, []string{b.id}, rules(allow(a, b, "tcp", 22)))
	expectProof(t, "甲（前提）", want, 2, w.now.Add(freshness.DefaultMaxProofLifetime))
	_, v3 := w.publish(r22, admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "udp", Port: 53}) // 第三组在网关上，甲还没同步
	b3 := w.prove()

	// 另一个网络的签名器出的整组对象：每份签名都有效，但不是本网络的信任根。
	evil := newWorld(t)
	ea, eb := evil.enroll("甲"), evil.enroll("乙")
	evil.publish(admin.PolicyRule{Src: ea.id, Dst: eb.id, Proto: "tcp", Port: 22})
	e := forDev(t, evil.prove(), ea)
	a1, a2 := forDev(t, b1, a), forDev(t, b2, a) // 网关给甲的那一份

	flip := func(raw []byte) []byte {
		out := bytes.Clone(raw)
		out[len(out)-1] ^= 0x01
		return out
	}
	cases := []struct {
		name   string
		mutate func(*control.SyncResponse)
		want   error // nil 表示只要求报错
	}{
		{"证明换成上一组的（绑定的是另一份策略）", func(r *control.SyncResponse) { r.Proof = a2.Proof }, freshness.ErrMismatch},
		{"策略换成上一版、证明仍是新的", func(r *control.SyncResponse) { r.Policy = a2.Policy }, freshness.ErrMismatch},
		{"证明换成全网的", func(r *control.SyncResponse) { r.Proof = b3.Proof }, freshness.ErrWrongScope},
		{"证明与视图换成乙的", func(r *control.SyncResponse) { m := forDev(t, b3, b); r.Proof, r.Policy = m.Proof, m.Policy }, nil},
		{"视图换成全量策略", func(r *control.SyncResponse) { r.Policy = b3.Policy }, nil},
		{"缺成员快照", func(r *control.SyncResponse) { r.Membership = nil }, freshness.ErrMismatch},
		{"缺撤销状态", func(r *control.SyncResponse) { r.Revocation = nil }, freshness.ErrMismatch},
		{"成员与撤销对调", func(r *control.SyncResponse) { r.Membership, r.Revocation = r.Revocation, r.Membership }, nil},
		{"证明改一位", func(r *control.SyncResponse) { r.Proof = flip(r.Proof) }, nil},
		{"成员快照改一位", func(r *control.SyncResponse) { r.Membership = flip(r.Membership) }, nil},
		{"撤销状态改一位", func(r *control.SyncResponse) { r.Revocation = flip(r.Revocation) }, nil},
		{"别的网络签名器的证明", func(r *control.SyncResponse) { r.Proof = e.Proof }, nil},
		{"别的网络的成员快照", func(r *control.SyncResponse) { r.Membership = e.Membership }, nil},
		{"整组换成别的网络的", func(r *control.SyncResponse) {
			r.Proof, r.Policy, r.Membership, r.Revocation = e.Proof, e.Policy, e.Membership, e.Revocation
		}, nil},
		{"策略密钥签的对象冒充证明", func(r *control.SyncResponse) { r.Proof = r.Policy }, nil},
		// 回退：旧的一组每份签名都有效、证明也没过期。第一组比现状更宽（乙→甲还开着）。
		{"整组换回上一组（就是本机现有的那组之前的）", func(r *control.SyncResponse) {
			r.Proof, r.Policy, r.Membership, r.Revocation = a1.Proof, a1.Policy, a1.Membership, a1.Revocation
		}, endpoint.ErrPolicyRollback},
		{"新策略配第一组的证明", func(r *control.SyncResponse) { r.Proof = a1.Proof }, freshness.ErrMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := endpoint.Sync(ctx, a.dir, a.en, a.auth, tamperingGateway{w.gw, tc.mutate}, nil, w.now)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("得到 %v", err)
			}
			got, err := endpoint.LoadWorld(a.dir, a.en, w.now)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("被拒绝的同步改动了本机状态: %v", err)
			}
		})
	}

	// 网关自己也不接受旧的或验不过的一组。
	if _, err := w.gw.PushState(ctx, b2); apiCode(err) != control.CodeRollback {
		t.Errorf("向网关上传旧的一组: %v", err)
	}
	forged := b3
	forged.Proof = flip(b3.Proof)
	mixed := b3
	mixed.Policy = b2.Policy
	for name, bad := range map[string]control.StateBundle{"证明签名被改": forged, "证明与策略不是同一组": mixed, "别的网络的整组": e, "空": {}} {
		if _, err := w.gw.PushState(ctx, bad); apiCode(err) != control.CodeBadRequest {
			t.Errorf("向网关上传%s的一组: %v", name, err)
		}
	}
	if resp, a3 := w.pull(a), forDev(t, b3, a); !bytes.Equal(resp.Proof, a3.Proof) || !bytes.Equal(resp.Policy, a3.Policy) {
		t.Error("被拒绝的上传改动了网关转发的对象")
	}

	// 高水位：本机已接受的对象被删掉（只剩高水位），旧的两组也回不来——不会被当作全新设备。
	t.Run("对象被删后旧组仍回不来", func(t *testing.T) {
		for _, name := range []string{"policy.cbor", "peers.cbor", "proof.cbor", "membership.cbor", "revocation.cbor"} {
			if err := os.Remove(filepath.Join(a.dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := os.Stat(filepath.Join(a.dir, "highwater.cbor")); err != nil {
			t.Fatalf("高水位文件: %v", err)
		}
		replay := tamperingGateway{w.gw, func(r *control.SyncResponse) {
			r.Proof, r.Policy, r.Membership, r.Revocation = a1.Proof, a1.Policy, a1.Membership, a1.Revocation
		}}
		if err := endpoint.Sync(ctx, a.dir, a.en, a.auth, replay, nil, w.now); !errors.Is(err, freshness.ErrRollback) {
			t.Errorf("得到 %v，预期 freshness.ErrRollback", err)
		}
		l := w.load(a)
		expectNoProof(t, "甲（第一组重放后）", l)
		if l.PolicyVersion != 0 || l.World.Policy != nil {
			t.Errorf("旧策略版本 %d 被写回了本机（第一组的版本是 %d）", l.PolicyVersion, v1)
		}
	})

	// 对照：网关如实给出第三组时，设备照常前进。
	l := w.sync(a)
	expectWorld(t, "甲 v3", l, v3, []string{b.id}, rules(allow(a, b, "tcp", 22), allow(a, b, "udp", 53)))
	expectProof(t, "甲 v3", l, 3, w.now.Add(freshness.DefaultMaxProofLifetime))
}

// 撤销随下一份证明下发：其余设备不再把它当对端，它的规则从策略里消失；被撤销的设备自己也不再放行任何业务。
func TestRevocationReachesDevices(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enroll("甲"), w.enroll("乙"), w.enroll("丙")
	_, v1 := w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22}, admin.PolicyRule{Src: "丙", Dst: "甲", Proto: "tcp", Port: 443})
	b1 := w.prove()
	until := w.now.Add(freshness.DefaultMaxProofLifetime)
	for name, n := range map[string]*node{"甲": a, "乙": b, "丙": c} {
		expectProof(t, name, w.sync(n), 1, until)
	}
	expectWorld(t, "甲", w.load(a), v1, []string{b.id, c.id}, rules(allow(a, b, "tcp", 22), allow(c, a, "tcp", 443)))

	// 撤销丙。管理端不需要另外发布策略：成员、撤销、策略在同一事务里重签，由签名器的下一份证明带给网关。
	if err := w.adm.Revoke(ctx, c.id); err != nil {
		t.Fatal(err)
	}
	v2 := w.curVer()
	if v2 != v1+1 {
		t.Fatalf("撤销后策略版本 %d，预期 %d", v2, v1+1)
	}
	// 签名器还没跑之前，设备仍按上一份状态执行，直到它的截止时刻（不会更久）。
	if l := w.sync(a); l.PolicyVersion != v1 || !l.World.ValidUntil.Equal(until) {
		t.Errorf("新证明到达前: 版本 %d 截止 %s", l.PolicyVersion, l.World.ValidUntil)
	}
	w.now = w.now.Add(time.Minute)
	w.prove()

	la := w.sync(a)
	expectWorld(t, "甲（撤销后）", la, v2, []string{b.id}, rules(allow(a, b, "tcp", 22)))
	expectProof(t, "甲（撤销后）", la, 2, w.now.Add(freshness.DefaultMaxProofLifetime))
	if _, ok := la.World.Peers[c.id]; ok {
		t.Error("被撤销的设备仍在甲的 World.Peers 里")
	}
	expectProof(t, "乙（撤销后）", w.sync(b), 2, w.now.Add(freshness.DefaultMaxProofLifetime))
	// 网关不再让任何人发现丙，也不把丙的绑定给甲。
	if w.syn.Allowed(c.ip, a.ip) || w.syn.Allowed(a.ip, c.ip) {
		t.Error("撤销后网关仍允许丙与甲互相发现")
	}
	if resp := w.pull(a); len(resp.Peers) != 1 || !bytes.Equal(resp.Peers[0], bindingOf(t, b)) {
		t.Errorf("撤销后网关给甲 %d 个对端", len(resp.Peers))
	}
	// 被撤销的丙自己：拿到的对象都验得过，但它不在成员名单里、在撤销名单上——业务一律拒绝，也没有对端。
	lc := w.sync(c)
	expectNoProof(t, "丙（被撤销）", lc)
	expectWorld(t, "丙（被撤销）", lc, v2, []string{}, rules(allow(a, b, "tcp", 22)))

	// 网关想让丙回来：把撤销前的那组对象（丙还是成员，证明也还没过期）整个放回来，
	// 或者扣下证明、把丙的绑定塞回对端列表。甲都不会再把丙当对端，已接受的状态不变。
	t.Run("被撤销的设备回不来", func(t *testing.T) {
		before := w.load(a)
		cases := map[string]struct {
			mutate func(*control.SyncResponse)
			want   error // nil 表示只要求报错
		}{
			"整组换回撤销前的": {func(r *control.SyncResponse) {
				a1 := forDev(t, b1, a)
				r.Proof, r.Policy, r.Membership, r.Revocation = a1.Proof, a1.Policy, a1.Membership, a1.Revocation
				r.Peers = append(r.Peers, bindingOf(t, c))
			}, endpoint.ErrPolicyRollback},
			"声称没有策略": {func(r *control.SyncResponse) { *r = control.SyncResponse{Peers: [][]byte{}} }, endpoint.ErrNoState},
			// 没有证明的视图不用（ADR 0026）：整个同步被拒，塞回的绑定也不落盘。
			"证明被扣下、对端里塞回丙的绑定": {func(r *control.SyncResponse) {
				r.Proof, r.Membership, r.Revocation = nil, nil, nil
				r.Peers = append(r.Peers, bindingOf(t, c))
			}, nil},
		}
		for name, tc := range cases {
			err := endpoint.Sync(ctx, a.dir, a.en, a.auth, tamperingGateway{w.gw, tc.mutate}, nil, w.now)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("%s: 得到 %v，预期 %v", name, err, tc.want)
			}
			l := w.load(a)
			if _, ok := l.World.Peers[c.id]; ok || !reflect.DeepEqual(peerIDs(l), []string{b.id}) {
				t.Errorf("%s: 被撤销的丙回到了甲的对端里: %v", name, peerIDs(l))
			}
			if l.PolicyVersion != before.PolicyVersion || l.ProofSequence != before.ProofSequence || !l.World.ValidUntil.Equal(before.World.ValidUntil) {
				t.Errorf("%s: 甲的状态变了: 版本 %d 序号 %d 截止 %s", name, l.PolicyVersion, l.ProofSequence, l.World.ValidUntil)
			}
		}
	})
}

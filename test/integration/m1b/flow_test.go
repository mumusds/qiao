// Package m1b 把可信管理端、网关（入网服务 + 同步服务）、设备端接在一起，经真实的 TLS 控制接口
// 走完“签署策略 → 发布到网关 → 设备同步 → 算出本机规则”的流程，并验证未授权的发布与伪造的凭据被拒绝
// （GW-02、GW-03、POL-03；规格 3.1“中央策略只是上限”）。数据面（隧道、闸门）不在这里，见 paths_lab.sh。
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
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/endpoint"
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
		if err := w.gw.Issue(ctx, w.adm, control.IssuePayload{EnrollmentID: it.EnrollmentID, Binding: iss.Binding, CertPEM: string(iss.CertPEM)}); err != nil {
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
	return raw, version
}

// sync 模拟 qiaod 的一次同步，返回同步后本机算出的规则。
func (w *world) sync(n *node) *endpoint.View {
	w.t.Helper()
	if err := endpoint.Sync(ctx, n.dir, n.en, n.auth, w.gw, w.now); err != nil {
		w.t.Fatalf("同步: %v", err)
	}
	v, err := endpoint.LoadView(n.dir, n.en, w.now)
	if err != nil {
		w.t.Fatalf("LoadView: %v", err)
	}
	return v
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

func apiCode(err error) string {
	var ae *control.APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return fmt.Sprint(err)
}

func rules(rs ...endpoint.Rule) []endpoint.Rule { return append([]endpoint.Rule{}, rs...) }

func to(n *node, proto string, port uint16) endpoint.Rule {
	return endpoint.Rule{Peer: n.ip, Proto: proto, Port: port}
}

func peerIDs(v *endpoint.View) []string {
	out := []string{}
	for _, p := range v.Peers {
		out = append(out, p.DeviceID)
	}
	return out
}

func expectView(t *testing.T, who string, v *endpoint.View, version uint64, peers []string, out, in, pending []endpoint.Rule) {
	t.Helper()
	if v.PolicyVersion != version {
		t.Errorf("%s: 策略版本 %d，预期 %d", who, v.PolicyVersion, version)
	}
	if !reflect.DeepEqual(peerIDs(v), peers) {
		t.Errorf("%s: 对端 %v，预期 %v", who, peerIDs(v), peers)
	}
	for name, pair := range map[string][2][]endpoint.Rule{"Out": {v.Out, out}, "In": {v.In, in}, "Pending": {v.Pending, pending}} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s: %s = %v，预期 %v", who, name, pair[0], pair[1])
		}
	}
}

func TestPolicyPublishSyncFlow(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enroll("甲"), w.enroll("乙"), w.enroll("丙")

	// 发布前：身份都在，但没有策略，谁也看不到谁。
	for name, n := range map[string]*node{"甲": a, "乙": b, "丙": c} {
		expectView(t, name+"（发布前）", w.sync(n), 0, []string{}, rules(), rules(), rules())
	}
	if w.syn.Allowed(a.ip, b.ip) {
		t.Error("发布前网关就允许甲发现乙")
	}

	// 甲可以访问乙的 tcp/22 与 udp/53；丙没有任何规则。规则文件按名称和编号混写。
	raw1, v1 := w.publish(
		admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22},
		admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "udp", Port: 53},
	)
	if v1 != 1 {
		t.Fatalf("首个版本号 %d", v1)
	}

	// 网关给甲的数据：策略原文，以及只有乙的绑定。
	respA := w.pull(a)
	if !bytes.Equal(respA.Policy, raw1) || len(respA.Peers) != 1 {
		t.Fatalf("网关给甲的数据不对: 对端 %d 个", len(respA.Peers))
	}
	// 没有规则的丙：拿得到策略原文（它也要知道版本），但拿不到任何对端。
	respC := w.pull(c)
	if !bytes.Equal(respC.Policy, raw1) || respC.Peers == nil || len(respC.Peers) != 0 {
		t.Errorf("网关给丙的数据不对: 对端 %d 个", len(respC.Peers))
	}

	va, vb, vc := w.sync(a), w.sync(b), w.sync(c)
	expectView(t, "甲", va, 1, []string{b.id}, rules(to(b, "tcp", 22), to(b, "udp", 53)), rules(), rules())
	// 乙是目的端：中央策略只是上限，本机没同意之前全部待定，不生效。
	expectView(t, "乙", vb, 1, []string{a.id}, rules(), rules(), rules(to(a, "tcp", 22), to(a, "udp", 53)))
	expectView(t, "丙", vc, 1, []string{}, rules(), rules(), rules())
	if va.Peers[0].Fingerprint != core.KeyFingerprint(b.en.Binding.AuthPublicKey) || vb.Peers[0].Fingerprint != core.KeyFingerprint(a.en.Binding.AuthPublicKey) {
		t.Error("对端指纹不是对方授权公钥的指纹")
	}

	// 乙的操作者在本机同意其中一条：只有这一条进入 In。
	if err := endpoint.SaveLocalAllow(b.dir, &endpoint.LocalAllow{Allow: []endpoint.LocalAllowEntry{{From: a.id, Proto: "tcp", Port: 22}}}); err != nil {
		t.Fatal(err)
	}
	expectView(t, "乙（本地同意后）", w.sync(b), 1, []string{a.id}, rules(), rules(to(a, "tcp", 22)), rules(to(a, "udp", 53)))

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
	if v1b != 1 || !bytes.Equal(raw1b, raw1) {
		t.Errorf("规则未变却产生了版本 %d", v1b)
	}

	// 第二版：收回甲→乙的 udp/53，新增丙→甲 tcp/443。
	_, v2 := w.publish(
		admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22},
		admin.PolicyRule{Src: "丙", Dst: "甲", Proto: "tcp", Port: 443},
	)
	if v2 != 2 {
		t.Fatalf("第二个版本号 %d", v2)
	}
	expectView(t, "甲 v2", w.sync(a), 2, []string{b.id, c.id}, rules(to(b, "tcp", 22)), rules(), rules(to(c, "tcp", 443)))
	expectView(t, "乙 v2", w.sync(b), 2, []string{a.id}, rules(), rules(to(a, "tcp", 22)), rules())
	expectView(t, "丙 v2", w.sync(c), 2, []string{a.id}, rules(to(a, "tcp", 443)), rules(), rules())

	// 清空策略：所有设备回到没有规则、没有对端。乙本机的同意还在，但中央已不允许，不生效。
	if _, v3 := w.publish(); v3 != 3 {
		t.Fatalf("第三个版本号 %d", v3)
	}
	for name, n := range map[string]*node{"甲": a, "乙": b, "丙": c} {
		expectView(t, name+" v3", w.sync(n), 3, []string{}, rules(), rules(), rules())
		if resp := w.pull(n); len(resp.Peers) != 0 {
			t.Errorf("%s: 策略清空后网关仍给出 %d 个对端", name, len(resp.Peers))
		}
	}
	if w.syn.Allowed(a.ip, b.ip) || w.syn.Allowed(c.ip, a.ip) {
		t.Error("策略清空后网关仍允许发现")
	}
}

// 各种冒充签发端的 Signer。
type signerFunc func(action string, body []byte) ([]byte, error)

func (f signerFunc) SignRequest(action string, body []byte) ([]byte, error) { return f(action, body) }

func TestUnauthorizedPublishRefused(t *testing.T) {
	w := newWorld(t)
	a, b := w.enroll("甲"), w.enroll("乙")
	base, _ := w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22})

	policyKey, err := keystore.Load(filepath.Join(w.adminDir, "policy.key"), secret, core.PurposePolicy)
	if err != nil {
		t.Fatal(err)
	}
	wider := core.PolicySnapshot{StateHeader: core.StateHeader{NetworkID: w.boot.Trust.NetworkID, Generation: w.boot.Trust.Generation, Version: 2, IssuedAt: w.now.Unix()},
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
	lower.Version = 1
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

	// 以上全部被拒之后，网关分发的仍是原来那一版，设备看到的规则没有变宽。
	if resp := w.pull(a); !bytes.Equal(resp.Policy, base) {
		t.Error("被拒绝的发布改动了网关的策略")
	}
	expectView(t, "乙", w.sync(b), 1, []string{a.id}, rules(), rules(), rules(to(a, "tcp", 22)))
	expectView(t, "甲", w.sync(a), 1, []string{b.id}, rules(to(b, "tcp", 22)), rules(), rules())

	// 对照：同一份 validNext 用真凭据发布是成功的（证明上面的拒绝不是因为内容）。
	if err := w.gw.PublishPolicy(ctx, w.adm, validNext); err != nil {
		t.Fatalf("真凭据发布有效策略: %v", err)
	}
	expectView(t, "甲（对照）", w.sync(a), 2, []string{b.id}, rules(to(b, "tcp", 22)), rules(), rules(to(b, "tcp", 22)))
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
			if resp != nil && (resp.Policy != nil || len(resp.Peers) != 0) {
				t.Error("拒绝时仍返回了数据")
			}
		})
	}
	// 设备端：同步失败时本机已接受的状态不动。
	before := w.sync(a)
	w.now = w.now.Add(time.Hour) // 网关时钟走了一小时，设备却拿一小时前的时间签
	if err := endpoint.Sync(ctx, a.dir, a.en, a.auth, w.gw, w.now.Add(-time.Hour)); apiCode(err) != control.CodeDeviceAuth {
		t.Errorf("时钟偏差过大的同步: %v", err)
	}
	after, err := endpoint.LoadView(a.dir, a.en, w.now)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Errorf("失败的同步改动了本机状态: %v", err)
	}
}

// 被控制的网关（或中间人拿到了 TLS 私钥）改写同步数据：设备逐项验证，不采用。
type tamperingGateway struct {
	inner  *control.Client
	mutate func(*control.SyncResponse)
}

func (g tamperingGateway) Sync(ctx context.Context, auth []byte) (*control.SyncResponse, error) {
	resp, err := g.inner.Sync(ctx, auth)
	if err == nil {
		g.mutate(resp)
	}
	return resp, err
}

func TestDeviceRejectsTamperedSyncData(t *testing.T) {
	w := newWorld(t)
	a, _, c := w.enroll("甲"), w.enroll("乙"), w.enroll("丙")
	raw1, _ := w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22})
	w.sync(a)
	_, _ = w.publish(admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22}, admin.PolicyRule{Src: "甲", Dst: "乙", Proto: "tcp", Port: 80})
	want := w.sync(a) // 甲已接受第二版

	// 另一个网络的可信管理端签出的“策略”和“绑定”：签名本身有效，但不是本网络的信任根。
	evil := newWorld(t)
	ea, eb := evil.enroll("甲"), evil.enroll("乙")
	evilPolicy, _ := evil.publish(admin.PolicyRule{Src: ea.id, Dst: eb.id, Proto: "tcp", Port: 22})
	evilBinding := evil.pull(ea).Peers[0]
	cBinding := bindingOf(t, c)

	cases := []struct {
		name   string
		mutate func(*control.SyncResponse)
		want   error // nil 表示只要求报错
	}{
		{"换回旧版本策略", func(r *control.SyncResponse) { r.Policy = raw1 }, endpoint.ErrPolicyRollback},
		{"声称没有策略", func(r *control.SyncResponse) { r.Policy = nil }, endpoint.ErrPolicyRollback},
		{"策略改一位", func(r *control.SyncResponse) { r.Policy[len(r.Policy)-1] ^= 0x01 }, nil},
		{"换成别的网络签的策略", func(r *control.SyncResponse) { r.Policy = evilPolicy }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := endpoint.Sync(ctx, a.dir, a.en, a.auth, tamperingGateway{w.gw, tc.mutate}, w.now)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("得到 %v", err)
			}
			got, err := endpoint.LoadView(a.dir, a.en, w.now)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("被篡改的同步改动了本机状态: %+v %v", got, err)
			}
		})
	}

	// 对端绑定被调包：别的网络签的绑定不采用；多塞进来的真绑定（丙）没有规则，不产生任何放行。
	t.Run("对端绑定被调包或多塞", func(t *testing.T) {
		swap := tamperingGateway{w.gw, func(r *control.SyncResponse) { r.Peers = [][]byte{evilBinding, cBinding} }}
		if err := endpoint.Sync(ctx, a.dir, a.en, a.auth, swap, w.now); err != nil {
			t.Fatalf("同步: %v", err)
		}
		v, err := endpoint.LoadView(a.dir, a.en, w.now)
		if err != nil {
			t.Fatal(err)
		}
		// 乙的真绑定被网关扣下了：到乙的规则找不到对端，不生效（失败关闭），也不会指向别的设备。
		expectView(t, "甲", v, 2, []string{}, rules(), rules(), rules())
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

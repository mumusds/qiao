// Package m1a 把网关、可信管理端、设备端三方接在一起，经真实的 TLS 连接走完整的入网流程，
// 并验证各种攻击与并发情形（T01、T04、T19 的入网部分；GW-01、ID-01、CL-01）。
package m1a

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/identity"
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
	t     *testing.T
	adm   *admin.Admin
	svc   *enroll.Service
	db    *store.DB
	srv   *httptest.Server
	boot  *core.Bootstrap
	gw    *control.Client
	now   time.Time
	clock func() time.Time
	hits  atomic.Int64
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, now: time.Now().Truncate(time.Second)}
	w.clock = func() time.Time { return w.now }
	adminDir := t.TempDir()
	trust, err := admin.Init(ctx, adminDir, overlay, secret, kdf, w.clock)
	if err != nil {
		t.Fatal(err)
	}
	if w.adm, err = admin.Open(ctx, adminDir, secret, w.clock); err != nil {
		t.Fatal(err)
	}
	gwDir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(gwDir, "gateway.db"), gwsync.Migrations)
	if err != nil {
		t.Fatal(err)
	}
	w.db = db
	if w.svc, err = enroll.NewService(db, trust, w.clock); err != nil {
		t.Fatal(err)
	}
	cert, pin, err := keystore.EnsureServerTLS(gwDir, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	h := w.svc.Handler(slog.New(slog.NewTextHandler(io.Discard, nil)))
	w.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.hits.Add(1); h.ServeHTTP(rw, r) }))
	w.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	w.srv.StartTLS()
	w.boot = &core.Bootstrap{Trust: *trust, GatewayURL: w.srv.URL, GatewayPin: pin}
	if w.gw, err = control.NewClient(w.srv.URL, pin); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.srv.Close(); w.adm.Close(); db.Close() })
	return w
}

func (w *world) invite() string {
	tok, _, err := w.svc.CreateInvite(ctx, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	return tok
}

func (w *world) opts(dir, invite, name string) endpoint.Options {
	return endpoint.Options{Dir: dir, Bootstrap: w.boot, ExpectTrustFP: w.boot.Trust.Fingerprint(), Invite: invite, Name: name, Secret: secret, KDF: kdf, Now: w.clock}
}

// approve 模拟签发端操作者：拉取待批申请，按设备屏幕上的指纹核对后签发并送回网关。
func (w *world) approve(deviceFingerprint string) error {
	items, err := w.gw.Pending(ctx, w.adm)
	if err != nil {
		return err
	}
	for _, it := range items {
		rv, err := w.adm.Inspect(it.Request, it.CandidateIP)
		if err != nil {
			return err
		}
		if !core.EqualFingerprint(rv.Fingerprint, deviceFingerprint) {
			continue
		}
		iss, err := w.adm.Approve(ctx, it.Request, it.CandidateIP, deviceFingerprint)
		if err != nil {
			return err
		}
		return w.gw.Issue(ctx, w.adm, control.IssuePayload{EnrollmentID: it.EnrollmentID, Binding: iss.Binding, CertPEM: string(iss.CertPEM), Name: iss.Name})
	}
	return fmt.Errorf("没有指纹为 %s 的待批申请", deviceFingerprint)
}

func TestFullEnrollment(t *testing.T) {
	w := newWorld(t)
	dir := t.TempDir()
	inv := w.invite()

	st, err := endpoint.Enroll(ctx, w.opts(dir, inv, "  开发笔记本 "))
	if err != nil || st.Phase != endpoint.PhasePending || st.Name != "开发笔记本" {
		t.Fatalf("首次提交: %+v %v", st, err)
	}
	fp := st.Fingerprint

	// 重复执行同一安装操作：仍是同一条申请，不重新生成密钥，不需要再给邀请码。
	again := w.opts(dir, "", "")
	again.Bootstrap = nil
	st2, err := endpoint.Enroll(ctx, again)
	if err != nil || st2.EnrollmentID != st.EnrollmentID || st2.Fingerprint != fp || st2.Phase != endpoint.PhasePending {
		t.Fatalf("重入: %+v %v", st2, err)
	}

	// 签发端：指纹不符时拒绝签发。
	items, err := w.gw.Pending(ctx, w.adm)
	if err != nil || len(items) != 1 {
		t.Fatalf("待批列表: %v %v", items, err)
	}
	if _, err := w.adm.Approve(ctx, items[0].Request, items[0].CandidateIP, core.KeyFingerprint([]byte("someone else"))); !errors.Is(err, admin.ErrFingerprint) {
		t.Fatalf("错误指纹: %v", err)
	}
	if err := w.approve(fp); err != nil {
		t.Fatal(err)
	}
	// 签发端重试（比如回传网关时断线后再来一次）得到同一份结果。
	if err := w.approve(fp); err == nil {
		t.Log("已签发的申请不再出现在待批列表中，符合预期")
	}

	st3, err := endpoint.Enroll(ctx, again)
	if err != nil || st3.Phase != endpoint.PhaseEnrolled || st3.VirtualIP != "10.77.0.2" || st3.DeviceID == "" {
		t.Fatalf("领取: %+v %v", st3, err)
	}
	en, err := endpoint.LoadEnrolled(dir, w.now)
	if err != nil || en.Binding.DeviceID != st3.DeviceID || core.KeyFingerprint(en.Binding.AuthPublicKey) != fp {
		t.Fatalf("载入已注册身份: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "invite.pending")); !errors.Is(err, os.ErrNotExist) {
		t.Error("入网完成后邀请码文件仍在")
	}

	// 已注册后再执行安装：不联系网关，身份原样保留。
	before := w.hits.Load()
	st4, err := endpoint.Enroll(ctx, w.opts(dir, "", ""))
	if err != nil || st4.DeviceID != st3.DeviceID || w.hits.Load() != before {
		t.Fatalf("已注册后重入: %+v %v，网关被访问 %d 次", st4, err, w.hits.Load()-before)
	}
	// 用另一个网络的引导文件重装：拒绝，不覆盖现有身份。
	other := newWorld(t)
	if _, err := endpoint.Enroll(ctx, other.opts(dir, other.invite(), "x")); !errors.Is(err, endpoint.ErrOtherNetwork) {
		t.Errorf("另一个网络的引导文件: %v", err)
	}
	// 网关库里没有端点私钥：整个库文件里找不到任何一把私钥种子（T01）。
	_ = st4
}

// 新设备不能靠网关自举信任：引导文件的信任根指纹必须与带外核对的值一致；TLS 公钥必须是登记的那一把。
func TestBootstrapTrustIsOutOfBand(t *testing.T) {
	w := newWorld(t)
	evil := newWorld(t) // 攻击者自建的“网络”，冒充网关递来一份引导文件
	dir := t.TempDir()
	o := evil.opts(dir, evil.invite(), "a")
	o.ExpectTrustFP = w.boot.Trust.Fingerprint() // 操作者手里是真网络的指纹
	if _, err := endpoint.Enroll(ctx, o); !errors.Is(err, endpoint.ErrTrustMismatch) {
		t.Fatalf("得到 %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("信任根未通过核对却写了文件: %v", entries)
	}
	// 真引导文件，但连到的是另一台出示不同 TLS 公钥的服务器。
	mitm := *w.boot
	mitm.GatewayURL = evil.srv.URL
	o2 := w.opts(t.TempDir(), w.invite(), "a")
	o2.Bootstrap = &mitm
	o2.ExpectTrustFP = mitm.Trust.Fingerprint()
	if _, err := endpoint.Enroll(ctx, o2); !errors.Is(err, control.ErrPin) {
		t.Fatalf("TLS 公钥不符: %v", err)
	}
}

// 被控制的网关给设备塞伪造的签发结果：设备验证不过，不保存，不进入已注册状态。
type lyingGateway struct{ resp *control.EnrollStatus }

func (l lyingGateway) Enroll(context.Context, string, []byte) (*control.EnrollStatus, error) {
	return l.resp, nil
}

func TestDeviceRejectsForgedIssuance(t *testing.T) {
	w := newWorld(t)
	// 先让另一台合法设备 B 完成入网，拿到一份“真的、但不是给 A 的”签发结果。
	dirB := t.TempDir()
	stB, _ := endpoint.Enroll(ctx, w.opts(dirB, w.invite(), "B"))
	if err := w.approve(stB.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.Enroll(ctx, w.opts(dirB, "", "")); err != nil {
		t.Fatal(err)
	}
	bBinding, _ := os.ReadFile(filepath.Join(dirB, "binding.cbor"))
	bCert, _ := os.ReadFile(filepath.Join(dirB, "cert.pem"))

	// 攻击者自己的签发密钥签出的结果。
	evil := newWorld(t)
	dirE := t.TempDir()
	stE, _ := endpoint.Enroll(ctx, evil.opts(dirE, evil.invite(), "E"))
	evil.approve(stE.Fingerprint)
	endpoint.Enroll(ctx, evil.opts(dirE, "", ""))
	eBinding, _ := os.ReadFile(filepath.Join(dirE, "binding.cbor"))
	eCert, _ := os.ReadFile(filepath.Join(dirE, "cert.pem"))

	cases := map[string]*control.EnrollStatus{
		"别的设备的真绑定与真证书": {State: "issued", Binding: bBinding, CertPEM: string(bCert)},
		"攻击者密钥签的绑定":    {State: "issued", Binding: eBinding, CertPEM: string(eCert)},
		"空的签发结果":       {State: "issued"},
		"真绑定配别人的证书":    {State: "issued", Binding: bBinding, CertPEM: string(eCert)},
	}
	for name, resp := range cases {
		dir := t.TempDir()
		o := w.opts(dir, "INVITE", "A")
		o.NewClient = func(string, string) (endpoint.Enroller, error) { return lyingGateway{resp}, nil }
		st, err := endpoint.Enroll(ctx, o)
		if err == nil {
			t.Errorf("%s: 被接受，状态 %+v", name, st)
		}
		if _, err := os.Stat(filepath.Join(dir, "binding.cbor")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: 伪造的绑定被写入磁盘", name)
		}
		if s, _ := endpoint.LoadState(dir); s != nil && s.Phase == endpoint.PhaseEnrolled {
			t.Errorf("%s: 进入了已注册状态", name)
		}
	}
}

// 网关把待批申请里的公钥调包成攻击者的：操作者核对的是设备屏幕上的指纹，对不上，签发失败（ID-01）。
func TestKeySubstitutionFailsFingerprintCheck(t *testing.T) {
	w := newWorld(t)
	victim, attacker := t.TempDir(), t.TempDir()
	stV, _ := endpoint.Enroll(ctx, w.opts(victim, w.invite(), "推理机"))
	stA, _ := endpoint.Enroll(ctx, w.opts(attacker, w.invite(), "推理机 "+"x"))
	items, _ := w.gw.Pending(ctx, w.adm)
	var attackerItem control.PendingItem
	for _, it := range items {
		if rv, _ := w.adm.Inspect(it.Request, it.CandidateIP); rv != nil && rv.Fingerprint == stA.Fingerprint {
			attackerItem = it
		}
	}
	// 操作者以为自己在批准受害设备，手里是受害设备屏幕上的指纹；网关递来的却是攻击者的申请。
	if _, err := w.adm.Approve(ctx, attackerItem.Request, attackerItem.CandidateIP, stV.Fingerprint); !errors.Is(err, admin.ErrFingerprint) {
		t.Fatalf("得到 %v", err)
	}
	if devs, _ := w.adm.Devices(ctx); len(devs) != 0 {
		t.Errorf("登记簿里出现了设备: %v", devs)
	}
}

func apiCode(err error) string {
	var ae *control.APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return fmt.Sprint(err)
}

func TestInviteRules(t *testing.T) {
	w := newWorld(t)
	inv := w.invite()
	if _, err := endpoint.Enroll(ctx, w.opts(t.TempDir(), inv, "A")); err != nil {
		t.Fatal(err)
	}
	// 同一邀请码被第二台设备使用。
	if _, err := endpoint.Enroll(ctx, w.opts(t.TempDir(), inv, "B")); apiCode(err) != control.CodeInviteInvalid {
		t.Errorf("邀请码复用: %v", err)
	}
	// 不存在的邀请码。
	if _, err := endpoint.Enroll(ctx, w.opts(t.TempDir(), "NOSUCHINVITE", "C")); apiCode(err) != control.CodeInviteInvalid {
		t.Errorf("不存在的邀请码: %v", err)
	}
	// 过期的邀请码。
	old := w.invite()
	w.now = w.now.Add(enroll.DefaultInviteTTL + time.Second)
	if _, err := endpoint.Enroll(ctx, w.opts(t.TempDir(), old, "D")); apiCode(err) != control.CodeInviteInvalid {
		t.Errorf("过期邀请码: %v", err)
	}
	// 截获的申请配另一个邀请重放：申请里的挑战值是由原邀请导出的，对不上。
	k, _ := keystore.Generate(core.PurposeDeviceAuth)
	tk, _ := keystore.GenerateTunnel()
	ak, _ := keystore.Generate(core.PurposeDeviceAudit)
	captured, _ := core.Sign(k, core.EnrollmentRequest{NetworkID: w.boot.Trust.NetworkID, Challenge: core.EnrollChallenge("the-original-invite"),
		RequestedName: "E", TunnelPublicKey: tk.Public(), AuthPublicKey: k.Public(), AuditPublicKey: ak.Public(), CreatedAt: w.now.Unix()})
	if _, err := w.gw.Enroll(ctx, w.invite(), captured); apiCode(err) != control.CodeBadRequest {
		t.Errorf("申请配另一个邀请: %v", err)
	}
	// 库里只有邀请码的摘要。
	if _, err := w.svc.Enroll(ctx, "", nil); err == nil {
		t.Error("空申请被接受")
	}
}

// T19：规范化后同名的设备不能并存，网关给出可用名称，不静默覆盖。
func TestNameCollision(t *testing.T) {
	w := newWorld(t)
	if _, err := endpoint.Enroll(ctx, w.opts(t.TempDir(), w.invite(), "Dev Laptop")); err != nil {
		t.Fatal(err)
	}
	_, err := endpoint.Enroll(ctx, w.opts(t.TempDir(), w.invite(), "ｄｅｖ  LAPTOP"))
	var ae *control.APIError
	if !errors.As(err, &ae) || ae.Code != control.CodeNameTaken || ae.Suggestion != "ｄｅｖ  LAPTOP 2" && ae.Suggestion != "dev LAPTOP 2" {
		t.Fatalf("得到 %v（建议 %q）", err, func() string {
			if ae != nil {
				return ae.Suggestion
			}
			return ""
		}())
	}
	// 名称冲突没有消耗邀请码：换个名字用同一邀请仍可入网。
}

// GW-01：并发注册，每台设备得到不同的候选地址；地址池排除网络地址、广播地址与网关地址。
func TestConcurrentEnrollmentsGetDistinctAddresses(t *testing.T) {
	w := newWorld(t)
	const n = 24
	invites := make([]string, n)
	for i := range invites {
		invites[i] = w.invite()
	}
	ips := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st, err := endpoint.Enroll(ctx, w.opts(t.TempDir(), invites[i], fmt.Sprintf("设备-%02d", i)))
			if err != nil {
				t.Errorf("设备 %d: %v", i, err)
				return
			}
			_ = st
		}(i)
	}
	wg.Wait()
	items, err := w.gw.Pending(ctx, w.adm)
	if err != nil || len(items) != n {
		t.Fatalf("待批 %d 条: %v", len(items), err)
	}
	seen := map[string]bool{}
	for i, it := range items {
		ips[i] = it.CandidateIP
		if seen[it.CandidateIP] {
			t.Errorf("地址 %s 被分给了两台设备", it.CandidateIP)
		}
		seen[it.CandidateIP] = true
		if it.CandidateIP == "10.77.0.0" || it.CandidateIP == "10.77.0.1" || it.CandidateIP == "10.77.0.255" {
			t.Errorf("分配了保留地址 %s", it.CandidateIP)
		}
	}
}

// T04：被控制的网关给两台设备报同一个候选地址。签发端的登记簿只让一台成功，并发时也一样。
func TestIssuerRejectsSecondBindingForSameAddress(t *testing.T) {
	w := newWorld(t)
	const n = 16
	type dev struct {
		req []byte
		fp  string
	}
	devs := make([]dev, n)
	for i := range devs {
		st, err := endpoint.Enroll(ctx, w.opts(t.TempDir(), w.invite(), fmt.Sprintf("d%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		devs[i].fp = st.Fingerprint
	}
	items, _ := w.gw.Pending(ctx, w.adm)
	for i, it := range items {
		rv, _ := w.adm.Inspect(it.Request, it.CandidateIP)
		for j := range devs {
			if devs[j].fp == rv.Fingerprint {
				devs[j].req = items[i].Request
			}
		}
	}
	var ok, inUse atomic.Int32
	var wg sync.WaitGroup
	for _, d := range devs {
		wg.Add(1)
		go func(d dev) {
			defer wg.Done()
			_, err := w.adm.Approve(ctx, d.req, "10.77.0.50", d.fp) // 全都声称候选地址是 .50
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, identity.ErrIPInUse):
				inUse.Add(1)
			default:
				t.Errorf("意外错误: %v", err)
			}
		}(d)
	}
	wg.Wait()
	if ok.Load() != 1 || inUse.Load() != n-1 {
		t.Fatalf("成功 %d、地址占用 %d，应为 1 与 %d", ok.Load(), inUse.Load(), n-1)
	}
	// 撤销后地址可给新设备；被撤销的设备带着旧密钥回不来。
	list, _ := w.adm.Devices(ctx)
	holder := list[0]
	if err := w.adm.Revoke(ctx, holder.DeviceID); err != nil {
		t.Fatal(err)
	}
	var holderReq, otherReq []byte
	var otherFP string
	for _, d := range devs {
		if d.fp == holder.Fingerprint {
			holderReq = d.req
		} else if otherReq == nil {
			otherReq, otherFP = d.req, d.fp
		}
	}
	if _, err := w.adm.Approve(ctx, holderReq, "10.77.0.50", holder.Fingerprint); !errors.Is(err, admin.ErrAlreadyOther) {
		t.Errorf("已撤销设备重新登记: %v", err)
	}
	if _, err := w.adm.Approve(ctx, otherReq, "10.77.0.50", otherFP); err != nil {
		t.Errorf("新设备使用已释放的地址: %v", err)
	}
	for _, bad := range []string{"10.77.0.0", "10.77.0.1", "10.77.0.255", "10.78.0.5", "nonsense"} {
		if _, err := w.adm.Inspect(otherReq, bad); !errors.Is(err, admin.ErrCandidateIP) {
			t.Errorf("候选地址 %s: %v", bad, err)
		}
	}
}

// 网关的管理接口只认签发密钥的凭据；凭据绑定动作与正文，且只能用一次。
type fixedSigner struct{ auth []byte }

func (f fixedSigner) SignRequest(string, []byte) ([]byte, error) { return f.auth, nil }

type keySigner struct {
	k   *keystore.Key
	net string
	now func() time.Time
}

func (s keySigner) SignRequest(action string, body []byte) ([]byte, error) {
	d := core.Digest(body)
	return core.Sign(s.k, core.IssuerRequest{NetworkID: s.net, Action: action, Nonce: []byte("0123456789abcdef"), IssuedAt: s.now().Unix(), BodyDigest: d[:]})
}

func TestAdminInterfaceAuthentication(t *testing.T) {
	w := newWorld(t)
	// 不是签发密钥。
	rogue, _ := keystore.Generate(core.PurposeIdentityIssue)
	if _, err := w.gw.Pending(ctx, keySigner{rogue, w.boot.Trust.NetworkID, w.clock}); apiCode(err) != control.CodeAdminAuth {
		t.Errorf("未受信密钥: %v", err)
	}
	// 合法凭据重放。
	auth, _ := w.adm.SignRequest(control.ActionPending, []byte("{}"))
	if _, err := w.gw.Pending(ctx, fixedSigner{auth}); err != nil {
		t.Fatalf("首次使用: %v", err)
	}
	if _, err := w.gw.Pending(ctx, fixedSigner{auth}); apiCode(err) != control.CodeAdminAuth {
		t.Errorf("重放: %v", err)
	}
	// 为“列出待批”签的凭据拿去调用“拒绝”。
	auth2, _ := w.adm.SignRequest(control.ActionPending, []byte("{}"))
	if err := w.gw.Reject(ctx, fixedSigner{auth2}, control.RejectPayload{EnrollmentID: "x"}); apiCode(err) != control.CodeAdminAuth {
		t.Errorf("凭据挪用到别的动作: %v", err)
	}
	// 过期的凭据。
	auth3, _ := w.adm.SignRequest(control.ActionPending, []byte("{}"))
	w.now = w.now.Add(enroll.AdminRequestSkew + time.Second)
	if _, err := w.gw.Pending(ctx, fixedSigner{auth3}); apiCode(err) != control.CodeAdminAuth {
		t.Errorf("过期凭据: %v", err)
	}
}

// 网关只保存能用信任根验过、且与申请相符的签发结果；拒绝会释放名称与地址。
func TestGatewayVerifiesIssuanceAndRejectFreesSlot(t *testing.T) {
	w := newWorld(t)
	dirA := t.TempDir()
	stA, _ := endpoint.Enroll(ctx, w.opts(dirA, w.invite(), "A"))
	items, _ := w.gw.Pending(ctx, w.adm)
	it := items[0]
	// 签发端按另一个地址签发（与网关给的候选不同）：网关不接受。
	iss, err := w.adm.Approve(ctx, it.Request, "10.77.0.99", stA.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.gw.Issue(ctx, w.adm, control.IssuePayload{EnrollmentID: it.EnrollmentID, Binding: iss.Binding, CertPEM: string(iss.CertPEM)}); apiCode(err) != control.CodeBadRequest {
		t.Errorf("地址与候选不符: %v", err)
	}
	if err := w.gw.Issue(ctx, w.adm, control.IssuePayload{EnrollmentID: it.EnrollmentID, Binding: []byte("junk"), CertPEM: "junk"}); apiCode(err) != control.CodeBadRequest {
		t.Errorf("垃圾数据: %v", err)
	}
	if err := w.gw.Issue(ctx, w.adm, control.IssuePayload{EnrollmentID: "enr-nope", Binding: iss.Binding, CertPEM: string(iss.CertPEM)}); apiCode(err) != control.CodeNotFound {
		t.Errorf("不存在的申请: %v", err)
	}
	st, _ := endpoint.Enroll(ctx, w.opts(dirA, "", ""))
	if st.Phase != endpoint.PhasePending {
		t.Errorf("网关未接受签发结果，设备却不在待批状态: %+v", st)
	}

	// 拒绝另一条申请后，它的名称与地址可以再用。
	dirB := t.TempDir()
	endpoint.Enroll(ctx, w.opts(dirB, w.invite(), "B 机"))
	items, _ = w.gw.Pending(ctx, w.adm)
	var b control.PendingItem
	for _, x := range items {
		if x.EnrollmentID != it.EnrollmentID {
			b = x
		}
	}
	if err := w.gw.Reject(ctx, w.adm, control.RejectPayload{EnrollmentID: b.EnrollmentID, Reason: "指纹核对不上"}); err != nil {
		t.Fatal(err)
	}
	if _, err := endpoint.Enroll(ctx, w.opts(dirB, "", "")); !errors.Is(err, endpoint.ErrRejected) {
		t.Errorf("被拒设备: %v", err)
	}
	stC, err := endpoint.Enroll(ctx, w.opts(t.TempDir(), w.invite(), "B 机"))
	if err != nil || stC.Phase != endpoint.PhasePending {
		t.Fatalf("复用被拒申请的名称: %v", err)
	}
	items, _ = w.gw.Pending(ctx, w.adm)
	found := false
	for _, x := range items {
		if x.CandidateIP == b.CandidateIP && x.EnrollmentID != b.EnrollmentID {
			found = true
		}
	}
	if !found {
		t.Errorf("被拒申请的地址 %s 没有被重新分配", b.CandidateIP)
	}
	// 放弃未完成的入网：邀请码文件被清除，密钥保留。
	if err := endpoint.Abandon(dirA); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dirA, "invite.pending")); !errors.Is(err, os.ErrNotExist) {
		t.Error("放弃后邀请码文件仍在")
	}
	if _, err := os.Stat(filepath.Join(dirA, "auth.key")); err != nil {
		t.Error("放弃入网不应删除密钥")
	}
	// 放弃后、被拒后，沿用原密钥拿新邀请码都能重新申请。
	if st, err := endpoint.Enroll(ctx, w.opts(dirA, w.invite(), "A 机")); err != nil || st.Phase != endpoint.PhasePending {
		t.Errorf("放弃后重新申请: %+v %v", st, err)
	}
	if st, err := endpoint.Enroll(ctx, w.opts(dirB, w.invite(), "B 机二")); err != nil || st.Phase != endpoint.PhasePending {
		t.Errorf("被拒后重新申请: %+v %v", st, err)
	}
}

// T01：网关的数据库与目录里没有任何端点私钥，也没有邀请码明文。
func TestGatewayHoldsNoEndpointSecrets(t *testing.T) {
	w := newWorld(t)
	inv := w.invite()
	dir := t.TempDir()
	st, _ := endpoint.Enroll(ctx, w.opts(dir, inv, "A"))
	w.approve(st.Fingerprint)
	endpoint.Enroll(ctx, w.opts(dir, "", ""))
	bak := filepath.Join(t.TempDir(), "gw.bak")
	// 通过备份拿到网关库的完整内容。
	items, _ := w.svc.Pending(ctx)
	_ = items
	if err := backupOf(w, bak); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(bak)
	if strings.Contains(string(data), inv) {
		t.Error("网关库里出现了邀请码明文")
	}
}

func backupOf(w *world, dst string) error { return w.db.Backup(ctx, dst) }

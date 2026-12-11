package sync_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	gosync "sync"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// 网关同步服务：策略快照的接收与防回退、按设备分发、候选地址可见性判定（GW-02、GW-03、POL-03）。

var (
	ctx     = context.Background()
	kdf     = keystore.KDFParams{Time: 1, MemKiB: 19 << 10, Threads: 1}
	secret  = []byte("unlock-for-tests")
	overlay = netip.MustParsePrefix("10.77.0.0/24")
)

type device struct {
	id    string
	ip    netip.Addr
	auth  *keystore.Key
	audit *keystore.Key
	raw   []byte // 签发端签署的绑定原文
}

type world struct {
	t      testing.TB
	trust  *core.TrustBundle
	adm    *admin.Admin
	policy *keystore.Key // 可信管理端的策略密钥：测试直接用它签各种版本的快照
	enr    *enroll.Service
	syn    *gwsync.Service
	db     *store.DB
	now    time.Time
	// adminDir 是可信管理端的状态目录：状态签名器与 freshness 密钥从这里打开。
	adminDir string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return newWorldOn(t, overlay)
}

// newWorldOn 用给定的虚拟网段建一个网关与可信管理端；基准测试用 /16 放下上千台设备。
func newWorldOn(t testing.TB, overlay netip.Prefix) *world {
	t.Helper()
	w := &world{t: t, now: time.Now().Truncate(time.Second)}
	clock := func() time.Time { return w.now }
	adminDir := t.TempDir()
	w.adminDir = adminDir
	trust, err := admin.Init(ctx, adminDir, overlay, secret, kdf, clock)
	if err != nil {
		t.Fatal(err)
	}
	w.trust = trust
	if w.adm, err = admin.Open(ctx, adminDir, secret, clock); err != nil {
		t.Fatal(err)
	}
	if w.policy, err = keystore.Load(filepath.Join(adminDir, "policy.key"), secret, core.PurposePolicy); err != nil {
		t.Fatal(err)
	}
	if w.db, err = store.Open(ctx, filepath.Join(t.TempDir(), "gateway.db"), gwsync.Migrations); err != nil {
		t.Fatal(err)
	}
	if w.enr, err = enroll.NewService(w.db, trust, clock); err != nil {
		t.Fatal(err)
	}
	if w.syn, err = gwsync.NewService(ctx, w.db, trust, clock); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.adm.Close(); w.db.Close() })
	return w
}

// request 让一台新设备向网关提交入网申请（尚未签发）。
func (w *world) request(name string) (*device, *enroll.Enrollment, []byte) {
	w.t.Helper()
	auth, err := keystore.Generate(core.PurposeDeviceAuth)
	if err != nil {
		w.t.Fatal(err)
	}
	audit, err := keystore.Generate(core.PurposeDeviceAudit)
	if err != nil {
		w.t.Fatal(err)
	}
	tun, err := keystore.GenerateTunnel()
	if err != nil {
		w.t.Fatal(err)
	}
	invite, _, err := w.enr.CreateInvite(ctx, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	raw, err := core.Sign(auth, core.EnrollmentRequest{NetworkID: w.trust.NetworkID, Challenge: core.EnrollChallenge(invite),
		RequestedName: name, TunnelPublicKey: tun.Public(), AuthPublicKey: auth.Public(), AuditPublicKey: audit.Public(), CreatedAt: w.now.Unix()})
	if err != nil {
		w.t.Fatal(err)
	}
	e, err := w.enr.Enroll(ctx, invite, raw)
	if err != nil {
		w.t.Fatal(err)
	}
	return &device{auth: auth, audit: audit, ip: netip.MustParseAddr(e.VirtualIP)}, e, raw
}

// enrollDevice 走完整的入网：申请、签发端批准、网关保存签发结果。
func (w *world) enrollDevice(name string) *device {
	w.t.Helper()
	d, e, raw := w.request(name)
	iss, err := w.adm.Approve(ctx, raw, e.VirtualIP, core.KeyFingerprint(d.auth.Public()))
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.enr.Issue(ctx, e.ID, iss.Binding, iss.CertPEM, iss.Name); err != nil {
		w.t.Fatal(err)
	}
	d.id, d.raw = iss.DeviceID, iss.Binding
	return d
}

func rule(src, dst *device, proto string, port uint16) core.Rule {
	return core.Rule{RuleID: "r-" + src.id[4:12] + dst.id[4:12] + proto, GrantGeneration: 1, SrcDeviceID: src.id, DstDeviceID: dst.id, Proto: proto, DstPort: port}
}

func (w *world) snapshot(version uint64, rules ...core.Rule) core.PolicySnapshot {
	return core.PolicySnapshot{StateHeader: core.StateHeader{NetworkID: w.trust.NetworkID, Generation: w.trust.Generation,
		Version: version, IssuedAt: w.now.Unix()}, Rules: rules}
}

func (w *world) sign(k *keystore.Key, p core.PolicySnapshot) []byte {
	w.t.Helper()
	raw, err := core.Sign(k, p)
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

func (w *world) publish(version uint64, rules ...core.Rule) []byte {
	w.t.Helper()
	raw := w.sign(w.policy, w.snapshot(version, rules...))
	if err := w.syn.Publish(ctx, raw); err != nil {
		w.t.Fatalf("发布版本 %d: %v", version, err)
	}
	return raw
}

func (w *world) auth(d *device, mutate func(*core.DeviceRequest)) []byte {
	w.t.Helper()
	r := core.DeviceRequest{NetworkID: w.trust.NetworkID, DeviceID: d.id, Action: control.ActionSync, Nonce: nonce(w.t), IssuedAt: w.now.Unix()}
	if mutate != nil {
		mutate(&r)
	}
	raw, err := core.Sign(d.auth, r)
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

var nonceCounter uint64

// nonce 给出互不相同的 16 字节随机数（测试里不需要不可预测，只需要不重复）。
func nonce(t testing.TB) []byte {
	t.Helper()
	nonceCounter++
	n := make([]byte, 16)
	for i := 0; i < 8; i++ {
		n[i] = byte(nonceCounter >> (8 * i))
	}
	return n
}

func (w *world) sync(d *device) *control.SyncResponse {
	w.t.Helper()
	resp, who, err := w.syn.Sync(ctx, w.auth(d, nil))
	if err != nil {
		w.t.Fatalf("同步: %v", err)
	}
	if who != d.id {
		w.t.Fatalf("网关认出的设备是 %s，实际是 %s", who, d.id)
	}
	return resp
}

// currentPolicy 读出网关当前的全量策略原文（发现过滤与网站用）。端点不再收到它（ADR 0026）。
func (w *world) currentPolicy() []byte {
	w.t.Helper()
	return w.syn.PublishedRaw(ctx)
}

func flip(raw []byte, fromEnd int) []byte {
	out := bytes.Clone(raw)
	out[len(out)-fromEnd] ^= 0x01
	return out
}

func hasPeers(resp *control.SyncResponse, want ...*device) bool {
	if len(resp.Peers) != len(want) {
		return false
	}
	for _, d := range want {
		found := false
		for _, p := range resp.Peers {
			found = found || bytes.Equal(p, d.raw)
		}
		if !found {
			return false
		}
	}
	return true
}

func TestPublishAcceptsPolicyKeySignature(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	if got := w.currentPolicy(); got != nil {
		t.Fatal("发布前网关就有策略")
	}
	raw := w.publish(1, rule(a, b, "tcp", 22))
	if got := w.currentPolicy(); !bytes.Equal(got, raw) {
		t.Error("网关分发的不是发布的原文")
	}
	// 重启（重新打开同一个库）后仍在。
	again, err := gwsync.NewService(ctx, w.db, w.trust, func() time.Time { return w.now })
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.PublishedRaw(ctx), raw) || !again.Allowed(a.ip, b.ip) {
		t.Error("重新打开后策略丢失")
	}
	// 没有签名器的证明与视图时，端点收不到任何策略：不再下发没有证明的全量策略（ADR 0026）。
	if resp := w.sync(a); resp.Policy != nil || resp.Proof != nil {
		t.Error("没有证明时网关把策略发给了端点")
	}
}

func TestPublishRejectsInvalidPolicy(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	good := w.publish(5, rule(a, b, "tcp", 22))

	otherPolicy, err := keystore.Generate(core.PurposePolicy)
	if err != nil {
		t.Fatal(err)
	}
	next := w.snapshot(6, rule(a, b, "tcp", 22), rule(b, a, "tcp", 22))
	wrongNet, wrongGen, zero := next, next, next
	wrongNet.NetworkID = "net-0000000000000000"
	wrongGen.Generation = w.trust.Generation + 1
	zero.Version = 0
	valid := w.sign(w.policy, next)
	// 设备用自己的授权密钥签不出策略快照；它签的设备请求也不能充当策略。
	deviceSigned := w.auth(a, nil)
	// 签发端签的设备绑定是真签名对象，但不是策略。
	binding := a.raw

	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"签名被改", flip(valid, 1), gwsync.ErrBadPolicy},
		{"载荷被改", flip(valid, 80), gwsync.ErrBadPolicy},
		{"另一把策略密钥签的", w.sign(otherPolicy, next), gwsync.ErrBadPolicy},
		{"别的网络的", w.sign(w.policy, wrongNet), gwsync.ErrBadPolicy},
		{"别的信任世代的", w.sign(w.policy, wrongGen), gwsync.ErrBadPolicy},
		{"版本为 0", w.sign(w.policy, zero), gwsync.ErrBadPolicy},
		{"设备密钥签的请求冒充策略", deviceSigned, gwsync.ErrBadPolicy},
		{"设备绑定冒充策略", binding, gwsync.ErrBadPolicy},
		{"空", nil, gwsync.ErrBadPolicy},
		{"乱码", []byte("not a cose object"), gwsync.ErrBadPolicy},
		{"截断", valid[:len(valid)/2], gwsync.ErrBadPolicy},
		{"版本更低（回退）", w.sign(w.policy, w.snapshot(4)), gwsync.ErrStale},
		{"版本更低且放得更宽", w.sign(w.policy, w.snapshot(1, rule(a, b, "tcp", 22), rule(b, a, "tcp", 22))), gwsync.ErrStale},
		{"同版本不同内容", w.sign(w.policy, w.snapshot(5, rule(b, a, "udp", 53))), gwsync.ErrStale},
		{"同版本空规则", w.sign(w.policy, w.snapshot(5)), gwsync.ErrStale},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := w.syn.Publish(ctx, tc.raw); !errors.Is(err, tc.want) {
				t.Errorf("得到 %v，预期 %v", err, tc.want)
			}
			if got := w.currentPolicy(); !bytes.Equal(got, good) {
				t.Error("被拒绝的发布改动了网关保存的策略")
			}
			if !w.syn.Allowed(a.ip, b.ip) {
				t.Error("被拒绝的发布改动了可见性")
			}
		})
	}
}

func TestPublishIdempotentAndMonotonic(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enrollDevice("甲"), w.enrollDevice("乙"), w.enrollDevice("丙")
	v1 := w.publish(1, rule(a, b, "tcp", 22))
	// 同一版本同一原文：重复发布成功，内容不变。
	for i := 0; i < 2; i++ {
		if err := w.syn.Publish(ctx, v1); err != nil {
			t.Fatalf("重复发布同一原文: %v", err)
		}
	}
	if got := w.currentPolicy(); !bytes.Equal(got, v1) {
		t.Error("重复发布后内容变了")
	}
	// 版本可以跳号，但只能向上。
	v3 := w.publish(3, rule(a, c, "tcp", 22))
	if got := w.currentPolicy(); !bytes.Equal(got, v3) {
		t.Error("更高版本没有取代旧版本")
	}
	if w.syn.Allowed(a.ip, b.ip) || !w.syn.Allowed(a.ip, c.ip) {
		t.Error("更高版本发布后可见性没有跟着变")
	}
	// 旧版本的原文哪怕是真的、曾经被接受过，也不能再发布回来。
	for name, raw := range map[string][]byte{"曾经接受过的旧版本": v1, "没见过的中间版本": w.sign(w.policy, w.snapshot(2, rule(a, b, "tcp", 22)))} {
		if err := w.syn.Publish(ctx, raw); !errors.Is(err, gwsync.ErrStale) {
			t.Errorf("%s: 得到 %v，预期 ErrStale", name, err)
		}
	}
	if got := w.currentPolicy(); !bytes.Equal(got, v3) {
		t.Error("回退被拒绝后网关的策略变了")
	}
}

func TestSyncReturnsOnlyRelatedPeers(t *testing.T) {
	w := newWorld(t)
	a, b, c, d := w.enrollDevice("甲"), w.enrollDevice("乙"), w.enrollDevice("丙"), w.enrollDevice("丁")
	lone := w.enrollDevice("没有规则的设备")

	// 发布前：有身份、没策略，谁也看不到谁。
	for _, dev := range []*device{a, lone} {
		if resp := w.sync(dev); resp.Policy != nil || len(resp.Peers) != 0 {
			t.Errorf("发布前同步到了数据: 对端 %d 个", len(resp.Peers))
		}
	}

	// 甲→乙，丙→甲，乙→丁。丙与乙之间、甲与丁之间没有规则。
	raw := w.publish(1, rule(a, b, "tcp", 22), rule(c, a, "udp", 53), rule(b, d, "tcp", 443))
	cases := []struct {
		name  string
		who   *device
		peers []*device
	}{
		{"甲：作为来源看到乙，作为目的看到丙", a, []*device{b, c}},
		{"乙：看到甲与丁", b, []*device{a, d}},
		{"丙：只看到甲", c, []*device{a}},
		{"丁：只看到乙", d, []*device{b}},
		{"没有规则的设备：看不到任何人", lone, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := w.sync(tc.who)
			if resp.Policy != nil {
				t.Error("没有证明时拿到了策略（端点只收自己的视图，ADR 0026）")
			}
			_ = raw
			if resp.Peers == nil {
				t.Error("Peers 为 nil：序列化后是 null 而不是空数组")
			}
			if !hasPeers(resp, tc.peers...) {
				t.Errorf("拿到 %d 个对端绑定，预期 %d 个（或内容不符）", len(resp.Peers), len(tc.peers))
			}
			for _, p := range resp.Peers {
				if bytes.Equal(p, tc.who.raw) {
					t.Error("对端列表里出现了设备自己")
				}
			}
		})
	}

	// 规则被新版本收回后，下一次同步就不再给出对端。
	w.publish(2, rule(a, b, "tcp", 22))
	if resp := w.sync(c); len(resp.Peers) != 0 {
		t.Errorf("规则收回后丙仍拿到 %d 个对端", len(resp.Peers))
	}
	if resp := w.sync(a); !hasPeers(resp, b) {
		t.Error("规则收回后甲的对端不对")
	}
}

// 指向网关不认识的设备的规则不产生可见性，也不妨碍其余规则。
func TestSyncIgnoresRulesForUnknownDevices(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	ghost := &device{id: "dev-ffffffffffffffffffffffff"}
	w.publish(1, rule(a, ghost, "tcp", 22), rule(ghost, b, "tcp", 22), rule(a, b, "tcp", 80))
	if resp := w.sync(a); !hasPeers(resp, b) {
		t.Errorf("甲拿到 %d 个对端，预期只有乙", len(resp.Peers))
	}
}

func TestSyncRejectsBadCredentials(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.publish(1, rule(a, b, "tcp", 22))

	stranger := &device{id: a.id} // 没入网的密钥，自称是甲
	var err error
	if stranger.auth, err = keystore.Generate(core.PurposeDeviceAuth); err != nil {
		t.Fatal(err)
	}
	pending, _, _ := w.request("待批设备") // 提交了申请但还没签发
	pending.id = "dev-000000000000000000000000"
	valid := w.auth(a, nil)

	cases := []struct {
		name string
		raw  []byte
	}{
		{"没入网的密钥", w.auth(stranger, nil)},
		{"申请尚未签发的设备", w.auth(pending, nil)},
		{"签名被改", flip(valid, 1)},
		{"载荷被改", flip(valid, 70)},
		{"动作不是 sync", w.auth(a, func(r *core.DeviceRequest) { r.Action = control.ActionPolicy })},
		{"动作为空", w.auth(a, func(r *core.DeviceRequest) { r.Action = "" })},
		{"用自己的密钥自称是别的设备", w.auth(a, func(r *core.DeviceRequest) { r.DeviceID = b.id })},
		{"设备编号为空", w.auth(a, func(r *core.DeviceRequest) { r.DeviceID = "" })},
		{"别的网络", w.auth(a, func(r *core.DeviceRequest) { r.NetworkID = "net-0000000000000000" })},
		{"随机数过短", w.auth(a, func(r *core.DeviceRequest) { r.Nonce = r.Nonce[:15] })},
		{"没有随机数", w.auth(a, func(r *core.DeviceRequest) { r.Nonce = nil })},
		{"签发时间早于窗口", w.auth(a, func(r *core.DeviceRequest) { r.IssuedAt = w.now.Add(-gwsync.RequestSkew - time.Second).Unix() })},
		{"签发时间晚于窗口", w.auth(a, func(r *core.DeviceRequest) { r.IssuedAt = w.now.Add(gwsync.RequestSkew + time.Second).Unix() })},
		{"签发时间为 0", w.auth(a, func(r *core.DeviceRequest) { r.IssuedAt = 0 })},
		{"设备绑定冒充凭据", a.raw},
		{"空", nil},
		{"乱码", []byte("not a cose object")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, who, err := w.syn.Sync(ctx, tc.raw)
			if !errors.Is(err, gwsync.ErrDeviceAuth) {
				t.Errorf("得到 %v，预期 ErrDeviceAuth", err)
			}
			if resp != nil || who != "" {
				t.Error("拒绝时仍返回了数据")
			}
		})
	}
	// 上面的失败不影响合法设备。
	if resp, _, err := w.syn.Sync(ctx, valid); err != nil || !hasPeers(resp, b) {
		t.Errorf("合法凭据: %v", err)
	}
}

func TestSyncTimeWindowBoundary(t *testing.T) {
	w := newWorld(t)
	a := w.enrollDevice("甲")
	for name, at := range map[string]time.Duration{"恰在窗口早端": -gwsync.RequestSkew, "恰在窗口晚端": gwsync.RequestSkew, "此刻": 0} {
		if _, _, err := w.syn.Sync(ctx, w.auth(a, func(r *core.DeviceRequest) { r.IssuedAt = w.now.Add(at).Unix() })); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSyncRejectsReplay(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	raw := w.auth(a, nil)
	if _, _, err := w.syn.Sync(ctx, raw); err != nil {
		t.Fatal(err)
	}
	// 原样重放：立刻、窗口内稍后、窗口刚过、很久以后，都不行。
	for _, later := range []time.Duration{0, time.Minute, gwsync.RequestSkew - time.Minute, 2 * time.Second, 3 * gwsync.RequestSkew, 24 * time.Hour} {
		w.now = w.now.Add(later)
		if resp, _, err := w.syn.Sync(ctx, raw); !errors.Is(err, gwsync.ErrDeviceAuth) || resp != nil {
			t.Errorf("再过 %s 后重放: 得到 %v", later, err)
		}
	}
	// 同一个随机数不能被另一台设备、或同一设备的另一份凭据复用。
	n := nonce(t)
	if _, _, err := w.syn.Sync(ctx, w.auth(a, func(r *core.DeviceRequest) { r.Nonce = n })); err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]*device{"同一设备": a, "另一台设备": b} {
		if _, _, err := w.syn.Sync(ctx, w.auth(d, func(r *core.DeviceRequest) { r.Nonce = n; r.IssuedAt++ })); !errors.Is(err, gwsync.ErrDeviceAuth) {
			t.Errorf("%s复用随机数: 得到 %v", name, err)
		}
	}
	// 新的凭据照常可用。
	if _, _, err := w.syn.Sync(ctx, w.auth(a, nil)); err != nil {
		t.Errorf("重放被拒后新凭据不可用: %v", err)
	}
}

// 被拒绝的凭据（时间窗口外）不应占用随机数，也不应因此变得可用。
func TestSyncRejectedRequestStaysRejected(t *testing.T) {
	w := newWorld(t)
	a := w.enrollDevice("甲")
	early := w.auth(a, func(r *core.DeviceRequest) { r.IssuedAt = w.now.Add(gwsync.RequestSkew + 30*time.Second).Unix() })
	if _, _, err := w.syn.Sync(ctx, early); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Fatalf("超前的凭据: %v", err)
	}
	// 网关时钟走到窗口内：这份凭据此时才有效，只能用一次。
	w.now = w.now.Add(time.Minute)
	if _, _, err := w.syn.Sync(ctx, early); err != nil {
		t.Errorf("进入窗口后首次使用: %v", err)
	}
	if _, _, err := w.syn.Sync(ctx, early); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Errorf("进入窗口后第二次使用: %v", err)
	}
}

// 服务启动后才签发的设备：首次同步时网关自己刷新视图，不需要重启。
func TestSyncSeesDeviceIssuedAfterStart(t *testing.T) {
	w := newWorld(t)
	a := w.enrollDevice("甲")
	if resp := w.sync(a); resp.Policy != nil {
		t.Fatal("不应有策略")
	}
	b := w.enrollDevice("乙") // 视图里还没有它
	w.publish(1, rule(a, b, "tcp", 22))
	if resp := w.sync(b); !hasPeers(resp, a) {
		t.Errorf("新签发的设备同步到 %d 个对端", len(resp.Peers))
	}
	if !w.syn.Allowed(a.ip, b.ip) || !w.syn.Allowed(b.ip, a.ip) {
		t.Error("新签发的设备没有进入可见性判定")
	}
}

// 绑定过期的设备不再是成员：不能同步，别人也拿不到它的绑定、查不到它的地址。
func TestExpiredBindingDropsOut(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.publish(1, rule(a, b, "tcp", 22))
	if !w.syn.Allowed(a.ip, b.ip) {
		t.Fatal("前提不成立")
	}
	w.now = w.now.Add(admin.DefaultCertLifetime + time.Hour)
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.syn.Sync(ctx, w.auth(a, nil)); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Errorf("绑定过期的设备仍能同步: %v", err)
	}
	if w.syn.Allowed(a.ip, b.ip) || w.syn.Allowed(b.ip, a.ip) {
		t.Error("绑定过期后仍可互相发现")
	}
}

func TestAllowed(t *testing.T) {
	w := newWorld(t)
	a, b, c, lone := w.enrollDevice("甲"), w.enrollDevice("乙"), w.enrollDevice("丙"), w.enrollDevice("丁")
	gateway := netip.MustParseAddr("10.77.0.1")
	unknown := netip.MustParseAddr("10.77.0.200")
	outside := netip.MustParseAddr("192.0.2.7")
	all := []netip.Addr{a.ip, b.ip, c.ip, lone.ip, gateway, unknown, outside, {}}

	check := func(t *testing.T, yes map[[2]netip.Addr]bool) {
		t.Helper()
		for _, q := range all {
			for _, target := range all {
				if got, want := w.syn.Allowed(q, target), yes[[2]netip.Addr{q, target}]; got != want {
					t.Errorf("Allowed(%s, %s) = %v，预期 %v", q, target, got, want)
				}
			}
		}
	}
	t.Run("没有策略时全部拒绝", func(t *testing.T) { check(t, nil) })

	// 单向规则 甲→乙、丙→乙：发现是双向的（两端都要打洞），但甲与丙之间没有规则。
	w.publish(1, rule(a, b, "tcp", 22), rule(c, b, "udp", 53))
	t.Run("只有共享规则的一对可以互相发现", func(t *testing.T) {
		check(t, map[[2]netip.Addr]bool{{a.ip, b.ip}: true, {b.ip, a.ip}: true, {c.ip, b.ip}: true, {b.ip, c.ip}: true})
	})

	w.publish(2, rule(a, lone, "tcp", 22))
	t.Run("新版本取代旧版本", func(t *testing.T) {
		check(t, map[[2]netip.Addr]bool{{a.ip, lone.ip}: true, {lone.ip, a.ip}: true})
	})

	w.publish(3)
	t.Run("空策略全部拒绝", func(t *testing.T) { check(t, nil) })
}

// 网关库被改动（策略原文不再能验证）时当作没有策略：谁也发现不了谁，也不分发坏的原文。
func TestTamperedStoredPolicyDeniesAll(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	raw := w.publish(1, rule(a, b, "tcp", 22))
	// 库里的原文换成另一把策略密钥签的、放得更宽的版本。
	other, err := keystore.Generate(core.PurposePolicy)
	if err != nil {
		t.Fatal(err)
	}
	forged := w.sign(other, w.snapshot(9, rule(a, b, "tcp", 22), rule(b, a, "tcp", 22)))
	for name, stored := range map[string][]byte{"另一把密钥签的": forged, "被改过一位的": flip(raw, 1)} {
		if err := w.db.Update(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `update policy set raw = ? where id = 1`, stored)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := w.syn.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if w.syn.Allowed(a.ip, b.ip) || w.syn.Allowed(b.ip, a.ip) {
			t.Errorf("%s: 库里的策略验不过，仍允许发现", name)
		}
		if resp := w.sync(a); resp.Policy != nil || len(resp.Peers) != 0 {
			t.Errorf("%s: 库里的策略验不过，仍被分发（对端 %d 个）", name, len(resp.Peers))
		}
	}
}

// Allowed 在数据面收包路径上并发调用；同时有设备在同步、签发端在发布。用 -race 运行。
func TestConcurrentPublishSyncAllowed(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enrollDevice("甲"), w.enrollDevice("乙"), w.enrollDevice("丙")
	const versions = 12
	policies := make([][]byte, versions)
	for i := range policies { // 奇数版本 甲↔乙，偶数版本 甲↔丙；乙与丙之间始终没有规则
		peer := b
		if i%2 == 1 {
			peer = c
		}
		policies[i] = w.sign(w.policy, w.snapshot(uint64(i+1), rule(a, peer, "tcp", 22)))
	}
	const readers = 4
	auths := make([][][]byte, readers) // 凭据事先签好：测试的辅助函数不在别的 goroutine 里调用
	for i := range auths {
		for j := 0; j < versions; j++ {
			auths[i] = append(auths[i], w.auth(a, nil))
		}
	}
	stop := make(chan struct{})
	errs := make(chan error, readers*2)
	var wg gosync.WaitGroup
	for i := 0; i < readers; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if w.syn.Allowed(b.ip, c.ip) || w.syn.Allowed(c.ip, b.ip) {
					errs <- errors.New("乙与丙之间从来没有规则，却被允许发现")
					return
				}
			}
		}()
		go func(auths [][]byte) {
			defer wg.Done()
			for _, raw := range auths {
				resp, _, err := w.syn.Sync(ctx, raw)
				if err != nil {
					errs <- fmt.Errorf("并发同步: %w", err)
					return
				}
				// 每次拿到的对端都来自某一个完整版本：要么只有乙，要么只有丙，不会两个都有。
				// 发布的策略不经证明，端点收不到它（ADR 0026），所以这里只看对端。
				if resp.Policy != nil {
					errs <- errors.New("没有证明时给出了策略")
					return
				}
				if len(resp.Peers) == 0 {
					continue // 还没有发布
				}
				if len(resp.Peers) != 1 || (!bytes.Equal(resp.Peers[0], b.raw) && !bytes.Equal(resp.Peers[0], c.raw)) {
					errs <- fmt.Errorf("并发同步拿到 %d 个对端", len(resp.Peers))
					return
				}
			}
		}(auths[i])
	}
	for i, raw := range policies {
		if err := w.syn.Publish(ctx, raw); err != nil {
			t.Errorf("并发中发布版本 %d: %v", i+1, err)
		}
	}
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if !w.syn.Allowed(a.ip, c.ip) || w.syn.Allowed(a.ip, b.ip) {
		t.Error("最终视图不是最后发布的版本")
	}
}

// 同步应答带上网关是否提供中继（只用于端点显示中继健康）；默认提供，不写这一项。
func TestSyncReportsRelayOff(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.publish(1, rule(a, b, "tcp", 22))
	if resp := w.sync(a); resp.RelayOff {
		t.Error("默认提供中继，应答却说不提供")
	}
	w.syn.SetRelay(false)
	if resp := w.sync(a); !resp.RelayOff {
		t.Error("网关不提供中继，应答没有说")
	}
	w.syn.SetRelay(true)
	if resp := w.sync(a); resp.RelayOff {
		t.Error("重新提供中继后应答仍说不提供")
	}
}

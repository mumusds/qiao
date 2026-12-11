package sync_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// 网关对状态签名器整组对象的接收与转发、设备的策略应用确认、策略三态（POL-05、POL-07、GW-03）。

func (w *world) signer() *admin.Signer {
	w.t.Helper()
	sg, err := admin.OpenSigner(ctx, w.adminDir, secret, func() time.Time { return w.now }, 0)
	if err != nil {
		w.t.Fatalf("OpenSigner: %v", err)
	}
	w.t.Cleanup(func() { sg.Close() })
	return sg
}

func (w *world) issue(sg *admin.Signer) control.StateBundle {
	w.t.Helper()
	b, err := sg.Issue(ctx, 0)
	if err != nil {
		w.t.Fatalf("签发证明: %v", err)
	}
	out := control.StateBundle{Proof: b.Proof, Policy: b.Policy, Membership: b.Membership, Revocation: b.Revocation}
	for _, v := range b.Views {
		out.Views = append(out.Views, control.StateView{DeviceID: v.DeviceID, Proof: v.Proof, Policy: v.Policy})
	}
	return out
}

// adminPolicy 让可信管理端签一版规则（不经 Publish：由 PushState 带给网关）。
func (w *world) adminPolicy(rules ...admin.PolicyRule) uint64 {
	w.t.Helper()
	_, ver, err := w.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: rules})
	if err != nil {
		w.t.Fatalf("签署策略: %v", err)
	}
	return ver
}

func (w *world) freshnessKey() *keystore.Key {
	w.t.Helper()
	k, err := keystore.Load(filepath.Join(w.adminDir, "freshness.key"), secret, core.PurposeFreshness)
	if err != nil {
		w.t.Fatal(err)
	}
	return k
}

func (w *world) proofOf(b control.StateBundle) core.FreshnessProof {
	w.t.Helper()
	var p core.FreshnessProof
	if err := core.Verify(b.Proof, w.trust.NetworkID, w.trust.Resolver(), &p); err != nil {
		w.t.Fatal(err)
	}
	return p
}

// reproof 用给定的密钥重签一份改过的证明，内容对象不变。
func (w *world) reproof(b control.StateBundle, k *keystore.Key, mutate func(*core.FreshnessProof)) control.StateBundle {
	w.t.Helper()
	p := w.proofOf(b)
	mutate(&p)
	raw, err := core.Sign(k, p)
	if err != nil {
		w.t.Fatal(err)
	}
	b.Proof = raw
	return b
}

// sameBundle：同步给设备 d 的是这一组里它自己的证明与策略视图，以及同一组的成员与撤销（ADR 0026）。
func sameBundle(resp *control.SyncResponse, b control.StateBundle, d *device) bool {
	for _, v := range b.Views {
		if v.DeviceID == d.id {
			return bytes.Equal(resp.Proof, v.Proof) && bytes.Equal(resp.Policy, v.Policy) && bytes.Equal(resp.Membership, b.Membership) && bytes.Equal(resp.Revocation, b.Revocation)
		}
	}
	return false
}

func (w *world) statusOf(d *device) gwsync.DeviceStatus {
	w.t.Helper()
	all, err := w.syn.Status(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, s := range all {
		if s.DeviceID == d.id {
			return s
		}
	}
	w.t.Fatalf("Status 里没有设备 %s", d.id)
	return gwsync.DeviceStatus{}
}

func (w *world) ack(signer *device, mutate func(*core.PolicyAck)) []byte {
	w.t.Helper()
	a := core.PolicyAck{NetworkID: w.trust.NetworkID, DeviceID: signer.id, PolicyVersion: 1, Applied: true, IssuedAt: w.now.Unix()}
	if mutate != nil {
		mutate(&a)
	}
	raw, err := core.Sign(signer.auth, a)
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

func TestPushStateValidBundleIsDistributed(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enrollDevice("甲"), w.enrollDevice("乙"), w.enrollDevice("丙")
	ver := w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()

	// 没有证明之前：同步数据里三项为空。
	if resp := w.sync(a); resp.Proof != nil || resp.Membership != nil || resp.Revocation != nil || resp.Policy != nil {
		t.Fatal("还没有任何证明，同步数据里却带了状态对象")
	}
	bundle := w.issue(sg)
	if _, err := w.syn.PushState(ctx, bundle); err != nil {
		t.Fatalf("PushState: %v", err)
	}
	// 四份对象取自同一组，原样转交。
	ra, rc := w.sync(a), w.sync(c)
	if !sameBundle(ra, bundle, a) || !sameBundle(rc, bundle, c) {
		t.Error("同步给出的不是签名器交来的那一组对象")
	}
	// 证明带来的策略成为网关用于发现过滤的当前策略。
	if !hasPeers(ra, b) || !hasPeers(rc) || !w.syn.Allowed(a.ip, b.ip) || w.syn.Allowed(a.ip, c.ip) {
		t.Errorf("发现过滤没有按证明带来的策略: 甲的对端 %d 个，丙的对端 %d 个", len(ra.Peers), len(rc.Peers))
	}
	if s := w.statusOf(a); s.Published != ver || s.Delivered != ver {
		t.Errorf("三态: 已发布 %d 已送达 %d，预期都是 %d", s.Published, s.Delivered, ver)
	}
	// 同一组重复上传是幂等的。
	if _, err := w.syn.PushState(ctx, bundle); err != nil {
		t.Errorf("重复上传同一组: %v", err)
	}
	// 重新打开同一个库后仍在。
	again, err := gwsync.NewService(ctx, w.db, w.trust, func() time.Time { return w.now })
	if err != nil {
		t.Fatal(err)
	}
	if resp, _, err := again.Sync(ctx, w.auth(a, nil)); err != nil || !sameBundle(resp, bundle, a) {
		t.Errorf("重新打开后这组对象丢失: %v", err)
	}
}

func TestPushStateRejectsInvalidBundle(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	good := w.issue(sg)
	if _, err := w.syn.PushState(ctx, good); err != nil {
		t.Fatal(err)
	}
	// 再出一组更新的（规则变了）：下面各种坏的组合都以它为底，序号更高，不会因为“旧”而被拒。
	w.now = w.now.Add(time.Minute)
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22}, admin.PolicyRule{Src: b.id, Dst: a.id, Proto: "tcp", Port: 22})
	next := w.issue(sg)
	if w.proofOf(next).Sequence <= w.proofOf(good).Sequence {
		t.Fatal("状态变了，序号却没有前进")
	}

	fk := w.freshnessKey()
	otherFresh, err := keystore.Generate(core.PurposeFreshness)
	if err != nil {
		t.Fatal(err)
	}
	with := func(f func(*control.StateBundle)) control.StateBundle {
		b := control.StateBundle{Proof: bytes.Clone(next.Proof), Policy: bytes.Clone(next.Policy), Membership: bytes.Clone(next.Membership), Revocation: bytes.Clone(next.Revocation)}
		f(&b)
		return b
	}
	same := func(*core.FreshnessProof) {}
	cases := map[string]control.StateBundle{
		// 签名不对。
		"证明签名被改":      with(func(b *control.StateBundle) { b.Proof = flip(b.Proof, 1) }),
		"证明载荷被改":      with(func(b *control.StateBundle) { b.Proof = flip(b.Proof, 80) }),
		"策略签名被改":      with(func(b *control.StateBundle) { b.Policy = flip(b.Policy, 1) }),
		"成员签名被改":      with(func(b *control.StateBundle) { b.Membership = flip(b.Membership, 1) }),
		"撤销签名被改":      with(func(b *control.StateBundle) { b.Revocation = flip(b.Revocation, 1) }),
		"另一把状态密钥签的证明": w.reproof(next, otherFresh, same),
		"策略密钥签不出证明":   with(func(b *control.StateBundle) { b.Proof = b.Policy }),
		"证明是乱码":       with(func(b *control.StateBundle) { b.Proof = []byte("not a cose object") }),
		// 缺项。
		"缺证明":  with(func(b *control.StateBundle) { b.Proof = nil }),
		"缺策略":  with(func(b *control.StateBundle) { b.Policy = nil }),
		"缺成员":  with(func(b *control.StateBundle) { b.Membership = nil }),
		"缺撤销":  with(func(b *control.StateBundle) { b.Revocation = nil }),
		"全部为空": {},
		// 证明与内容不是同一组。
		"新证明配旧策略":    with(func(b *control.StateBundle) { b.Policy = good.Policy }),
		"旧证明配新策略":    with(func(b *control.StateBundle) { b.Proof = good.Proof }),
		"成员与撤销对调":    with(func(b *control.StateBundle) { b.Membership, b.Revocation = b.Revocation, b.Membership }),
		"证明里的策略摘要不符": w.reproof(next, fk, func(p *core.FreshnessProof) { p.Policy.Digest = flip(p.Policy.Digest, 1) }),
		"证明里的成员摘要不符": w.reproof(next, fk, func(p *core.FreshnessProof) { p.Membership.Digest = flip(p.Membership.Digest, 1) }),
		"证明里的撤销版本不符": w.reproof(next, fk, func(p *core.FreshnessProof) { p.Revocation.Version++ }),
		// 证明本身不合规。
		"别的网络的证明":    w.reproof(next, fk, func(p *core.FreshnessProof) { p.NetworkID = "net-0000000000000000" }),
		"别的信任世代的证明":  w.reproof(next, fk, func(p *core.FreshnessProof) { p.Generation++ }),
		"已过期的证明":     w.reproof(next, fk, func(p *core.FreshnessProof) { p.IssuedAt -= 3600; p.ExpiresAt = w.now.Unix() }),
		"签发时间在未来的证明": w.reproof(next, fk, func(p *core.FreshnessProof) { p.IssuedAt += 3600; p.ExpiresAt += 3600 }),
		"有效期超过上限的证明": w.reproof(next, fk, func(p *core.FreshnessProof) {
			p.ExpiresAt = p.IssuedAt + int64(freshness.DefaultMaxProofLifetime/time.Second) + 1
		}),
		// 只转发全网证明。
		"范围是某台设备": w.reproof(next, fk, func(p *core.FreshnessProof) { p.Scope = a.id }),
		"范围是网关自己": w.reproof(next, fk, func(p *core.FreshnessProof) { p.Scope = "gateway" }),
		"范围为空":    w.reproof(next, fk, func(p *core.FreshnessProof) { p.Scope = "" }),
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := w.syn.PushState(ctx, bad)
			if !errors.Is(err, gwsync.ErrBadPolicy) {
				t.Errorf("得到 %v，预期 ErrBadPolicy", err)
			}
			if errors.Is(err, gwsync.ErrStale) {
				t.Errorf("验证不过的对象被报成了“旧”: %v", err)
			}
			if resp := w.sync(a); !sameBundle(resp, good, a) {
				t.Error("被拒绝的上传改动了网关转发的对象")
			}
			if w.syn.Allowed(b.ip, a.ip) != w.syn.Allowed(a.ip, b.ip) || !w.syn.Allowed(a.ip, b.ip) {
				t.Error("被拒绝的上传改动了发现过滤")
			}
		})
	}
	// 对照：未改动的这一组是能通过的。
	if _, err := w.syn.PushState(ctx, next); err != nil {
		t.Fatalf("对照组: %v", err)
	}
	if resp := w.sync(a); !sameBundle(resp, next, a) {
		t.Error("对照组没有生效")
	}
}

func TestPushStateSequenceDoesNotGoBack(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	b1 := w.issue(sg)
	w.now = w.now.Add(time.Minute)
	w.adminPolicy() // 收回全部规则
	b2 := w.issue(sg)
	w.now = w.now.Add(time.Minute)
	b2renew := w.issue(sg) // 同一状态的续签：序号相同，签发时间更晚
	p1, p2, p2r := w.proofOf(b1), w.proofOf(b2), w.proofOf(b2renew)
	if p1.Sequence >= p2.Sequence || p2.Sequence != p2r.Sequence || p2r.IssuedAt <= p2.IssuedAt {
		t.Fatalf("序号 %d %d %d", p1.Sequence, p2.Sequence, p2r.Sequence)
	}

	for _, bd := range []control.StateBundle{b1, b2} {
		if _, err := w.syn.PushState(ctx, bd); err != nil {
			t.Fatalf("按顺序上传: %v", err)
		}
	}
	if w.syn.Allowed(a.ip, b.ip) {
		t.Fatal("第二组收回了规则，网关仍允许发现")
	}
	// 旧的一组（规则更宽）回不来。
	if _, err := w.syn.PushState(ctx, b1); !errors.Is(err, gwsync.ErrStale) {
		t.Errorf("序号回退: 得到 %v，预期 ErrStale", err)
	}
	if resp := w.sync(a); !sameBundle(resp, b2, a) || len(resp.Peers) != 0 || w.syn.Allowed(a.ip, b.ip) {
		t.Error("序号回退的上传改动了网关状态")
	}
	// 续签（同序号、更新的签发时间）接受；之后同序号更早的那份成为旧的。
	if _, err := w.syn.PushState(ctx, b2renew); err != nil {
		t.Fatalf("续签: %v", err)
	}
	if _, err := w.syn.PushState(ctx, b2); !errors.Is(err, gwsync.ErrStale) {
		t.Errorf("同序号更早的证明: 得到 %v，预期 ErrStale", err)
	}
	if resp := w.sync(a); !sameBundle(resp, b2renew, a) {
		t.Error("网关转发的不是最新的续签")
	}
	// 重新打开服务后水位仍在。
	again, err := gwsync.NewService(ctx, w.db, w.trust, func() time.Time { return w.now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.PushState(ctx, b1); !errors.Is(err, gwsync.ErrStale) {
		t.Errorf("重新打开后序号回退: 得到 %v", err)
	}
}

func TestRecordAck(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	stranger := &device{id: "dev-ffffffffffffffffffffffff"}
	var err error
	if stranger.auth, err = keystore.Generate(core.PurposeDeviceAuth); err != nil {
		t.Fatal(err)
	}
	w.publish(7, rule(a, b, "tcp", 22))
	w.sync(a)

	t.Run("无效的确认不入库", func(t *testing.T) {
		good := w.ack(a, func(p *core.PolicyAck) { p.PolicyVersion = 7 })
		cases := []struct {
			name string
			dev  string
			raw  []byte
		}{
			{"乙的密钥签、自称甲", a.id, w.ack(b, func(p *core.PolicyAck) { p.DeviceID = a.id; p.PolicyVersion = 7 })},
			{"甲的确认记到乙名下", b.id, good},
			{"甲签的、内容写乙、记到甲名下", a.id, w.ack(a, func(p *core.PolicyAck) { p.DeviceID = b.id })},
			{"甲签的、内容写乙、记到乙名下", b.id, w.ack(a, func(p *core.PolicyAck) { p.DeviceID = b.id })},
			{"没入网的密钥自称甲", a.id, w.ack(stranger, func(p *core.PolicyAck) { p.DeviceID = a.id })},
			{"没入网的设备", stranger.id, w.ack(stranger, nil)},
			{"设备编号为空", "", good},
			{"别的网络的确认", a.id, w.ack(a, func(p *core.PolicyAck) { p.NetworkID = "net-0000000000000000" })},
			{"签名被改", a.id, flip(good, 1)},
			{"载荷被改", a.id, flip(good, 70)},
			{"同步凭据冒充确认", a.id, w.auth(a, nil)},
			{"策略快照冒充确认", a.id, w.sign(w.policy, w.snapshot(9))},
			{"乱码", a.id, []byte("not a cose object")},
			{"空", a.id, nil},
		}
		for _, tc := range cases {
			if err := w.syn.RecordAck(ctx, tc.dev, tc.raw); !errors.Is(err, gwsync.ErrDeviceAuth) {
				t.Errorf("%s: 得到 %v，预期 ErrDeviceAuth", tc.name, err)
			}
		}
		for _, d := range []*device{a, b} {
			if s := w.statusOf(d); s.AckVersion != 0 || s.AckApplied || s.AckReason != "" || s.AckAt != 0 {
				t.Errorf("无效的确认被记下了: %+v", s)
			}
		}
	})

	t.Run("有效的确认与新旧顺序", func(t *testing.T) {
		at := w.now.Unix()
		newer := w.ack(a, func(p *core.PolicyAck) { p.PolicyVersion = 7; p.IssuedAt = at })
		if err := w.syn.RecordAck(ctx, a.id, newer); err != nil {
			t.Fatalf("有效的确认: %v", err)
		}
		if s := w.statusOf(a); s.AckVersion != 7 || !s.AckApplied || s.AckReason != "" || s.AckAt != at {
			t.Errorf("记下的确认不对: %+v", s)
		}
		// 更早签的确认（比如被网关或中间人重放的旧报文）不能盖掉新的。
		older := w.ack(a, func(p *core.PolicyAck) {
			p.PolicyVersion = 6
			p.Applied = false
			p.Reason = "旧的失败"
			p.IssuedAt = at - 60
		})
		if err := w.syn.RecordAck(ctx, a.id, older); err != nil {
			t.Fatalf("较早的确认: %v", err)
		}
		if s := w.statusOf(a); s.AckVersion != 7 || !s.AckApplied || s.AckReason != "" || s.AckAt != at {
			t.Errorf("较早的确认盖掉了较新的: %+v", s)
		}
		// 更晚的确认照常更新，包括“未应用”及其原因。
		failed := w.ack(a, func(p *core.PolicyAck) {
			p.PolicyVersion = 8
			p.Applied = false
			p.Reason = "下发规则失败：nft 返回错误"
			p.IssuedAt = at + 30
		})
		if err := w.syn.RecordAck(ctx, a.id, failed); err != nil {
			t.Fatal(err)
		}
		if s := w.statusOf(a); s.AckVersion != 8 || s.AckApplied || s.AckReason != "下发规则失败：nft 返回错误" || s.AckAt != at+30 {
			t.Errorf("未应用的确认没有如实记下: %+v", s)
		}
		// 乙没有交过确认：不受影响。
		if s := w.statusOf(b); s.AckVersion != 0 || s.AckApplied || s.AckAt != 0 {
			t.Errorf("甲的确认影响了乙: %+v", s)
		}
	})

	t.Run("过长的原因被截短", func(t *testing.T) {
		long := strings.Repeat("x", 500)
		raw := w.ack(b, func(p *core.PolicyAck) { p.Applied = false; p.Reason = long })
		if err := w.syn.RecordAck(ctx, b.id, raw); err != nil {
			t.Fatal(err)
		}
		if s := w.statusOf(b); len(s.AckReason) == 0 || len(s.AckReason) > 200 || !strings.HasPrefix(long, s.AckReason) {
			t.Errorf("原因长度 %d", len(s.AckReason))
		}
	})

	t.Run("过长的中文原因截短后仍是合法文本", func(t *testing.T) {
		// 设备的错误信息是中文的（每字 3 字节）；按字节截到 200 会落在一个字的中间。
		// 存下并经 Status 给出的原因必须仍是合法的 UTF-8，否则转成 JSON 给管理端时会变成乱码。
		long := strings.Repeat("规则下发失败；", 40)
		raw := w.ack(b, func(p *core.PolicyAck) { p.Applied = false; p.Reason = long; p.IssuedAt = w.now.Unix() + 1 })
		if err := w.syn.RecordAck(ctx, b.id, raw); err != nil {
			t.Fatal(err)
		}
		s := w.statusOf(b)
		if len(s.AckReason) == 0 || len(s.AckReason) > 200 {
			t.Errorf("原因长度 %d", len(s.AckReason))
		}
		if !utf8.ValidString(s.AckReason) {
			t.Errorf("截短后的原因不是合法的 UTF-8: %q", s.AckReason)
		}
	})
}

// 三态：已发布（网关当前策略）、已送达（设备最近一次同步拿到的版本）、已生效（只取自设备签名的确认）。
func TestStatusTriState(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	// 视图在发布策略后或定期刷新；这里设备是服务启动后才签发的，先刷新一次。
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}

	all, err := w.syn.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].DeviceID >= all[1].DeviceID {
		t.Fatalf("Status 应按设备编号列出全部已入网设备: %+v", all)
	}
	for _, s := range all {
		if s != (gwsync.DeviceStatus{DeviceID: s.DeviceID}) {
			t.Errorf("什么都没发生时三态应全为零: %+v", s)
		}
	}

	// 签名器交来一组但谁也没同步：已发布前进，已送达不动。
	sg := w.signer()
	v1 := w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*device{a, b} {
		if s := w.statusOf(d); s.Published != v1 || s.Delivered != 0 || s.AckVersion != 0 {
			t.Errorf("发布后同步前: %+v", s)
		}
	}
	// 甲同步：只有甲的已送达前进（取它的视图的版本）；送达不等于生效。
	w.sync(a)
	if s := w.statusOf(a); s.Published != v1 || s.Delivered != v1 || s.DeliveredAt != w.now.Unix() || s.AckVersion != 0 || s.AckApplied {
		t.Errorf("甲同步后: %+v", s)
	}
	if s := w.statusOf(b); s.Delivered != 0 {
		t.Errorf("乙没有同步，已送达却是 %d", s.Delivered)
	}
	// 甲确认已生效。
	if err := w.syn.RecordAck(ctx, a.id, w.ack(a, func(p *core.PolicyAck) { p.PolicyVersion = v1 })); err != nil {
		t.Fatal(err)
	}
	if s := w.statusOf(a); s.Published != v1 || s.Delivered != v1 || s.AckVersion != v1 || !s.AckApplied {
		t.Errorf("甲确认后: %+v", s)
	}
	// 乙没同步过就先交了确认（确认与同步是两件事）：确认记下，已送达仍是 0。
	if err := w.syn.RecordAck(ctx, b.id, w.ack(b, func(p *core.PolicyAck) { p.PolicyVersion = v1; p.Applied = false; p.Reason = "闸门未就绪" })); err != nil {
		t.Fatal(err)
	}
	if s := w.statusOf(b); s.Delivered != 0 || s.AckVersion != v1 || s.AckApplied || s.AckReason != "闸门未就绪" {
		t.Errorf("乙只交确认: %+v", s)
	}

	// 新版本发布：已发布前进，甲的已送达与确认停在旧版本，直到它再次同步、再次确认。
	w.now = w.now.Add(time.Minute)
	v2 := w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22}, admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "udp", Port: 53})
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if s := w.statusOf(a); s.Published != v2 || s.Delivered != v1 || s.AckVersion != v1 || !s.AckApplied {
		t.Errorf("新版本发布后: %+v", s)
	}
	w.sync(a)
	if s := w.statusOf(a); s.Delivered != v2 || s.DeliveredAt != w.now.Unix() || s.AckVersion != v1 || !s.AckApplied {
		t.Errorf("再次同步后确认被动了或已送达没前进: %+v", s)
	}
	// 乙同步：已送达前进，之前的“未应用”确认原样保留。
	w.sync(b)
	if s := w.statusOf(b); s.Delivered != v2 || s.AckVersion != v1 || s.AckApplied || s.AckReason != "闸门未就绪" {
		t.Errorf("乙同步后: %+v", s)
	}

	// 网关没有乙的视图（签名器这一轮没给它签）：乙什么状态对象都拿不到，已送达保持上次的，只记同步时刻。
	w.now = w.now.Add(time.Minute)
	nb := w.issue(sg)
	nb.Views = slices.DeleteFunc(nb.Views, func(v control.StateView) bool { return v.DeviceID == b.id })
	if _, err := w.syn.PushState(ctx, nb); err != nil {
		t.Fatal(err)
	}
	if resp := w.sync(b); resp.Proof != nil || resp.Policy != nil || resp.Membership != nil || resp.Revocation != nil {
		t.Error("网关没有乙的视图，却给了状态对象")
	}
	if s := w.statusOf(b); s.Delivered != v2 || s.DeliveredAt != w.now.Unix() {
		t.Errorf("没有视图时的同步: %+v", s)
	}
	if resp := w.sync(a); !sameBundle(resp, nb, a) {
		t.Error("其余设备照常拿到自己的一份")
	}
}

// 状态推送不需要调用凭据（对象自带签名），所以视图份数与请求体都有上限：超过 MaxStateViews 份整包拒收，
// 超过 MaxStateBody 的请求体不解析。上限远高于规模目标（50 个端点约 52 KB）。
func TestPushStateLimits(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	good := w.issue(w.signer())
	many := good
	many.Views = make([]control.StateView, control.MaxStateViews+1)
	for i := range many.Views {
		many.Views[i] = good.Views[0]
		many.Views[i].DeviceID = fmt.Sprintf("d-%05d", i)
	}
	if _, err := w.syn.PushState(ctx, many); !errors.Is(err, gwsync.ErrBadPolicy) {
		t.Errorf("%d 份视图：得到 %v，预期 ErrBadPolicy", len(many.Views), err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := w.enr.Mux(log)
	w.syn.Register(mux, log, w.enr.CheckAdmin)
	post := func(body []byte) int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, control.PathState, bytes.NewReader(body)))
		return rec.Code
	}
	raw, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	// 同一组有效对象，前面垫空白让请求体超过上限：不解析，拒收
	if code := post(append(bytes.Repeat([]byte(" "), control.MaxStateBody), raw...)); code != http.StatusBadRequest {
		t.Errorf("超过上限的请求体：%d，应为 400", code)
	}
	if resp := w.sync(a); resp.Policy != nil {
		t.Error("被拒的推送生效了")
	}
	if code := post(raw); code != http.StatusOK {
		t.Errorf("对照：原样的一组：%d", code)
	}
}

// 经 HTTP：POST /v1/state 不需要调用凭据（对象自带签名），/v1/sync 顺带记下设备的确认。
func TestHTTPStateAndSyncAck(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	b1 := w.issue(sg)
	w.now = w.now.Add(time.Minute)
	ver2 := w.adminPolicy()
	b2 := w.issue(sg)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := w.enr.Mux(log)
	w.syn.Register(mux, log, w.enr.CheckAdmin)
	do := func(method, path string, body []byte) (int, control.APIError, []byte) {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var ae control.APIError
		_ = json.Unmarshal(rec.Body.Bytes(), &ae)
		return rec.Code, ae, rec.Body.Bytes()
	}
	enc := func(v any) []byte {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	if code, _, body := do(http.MethodPost, control.PathState, enc(b2)); code != http.StatusOK || strings.TrimSpace(string(body)) != `{"audit_heads":null}` {
		t.Fatalf("上传有效的一组: %d %s", code, body)
	}
	if resp := w.sync(a); !sameBundle(resp, b2, a) {
		t.Fatal("经 HTTP 上传的对象没有被转发")
	}
	if code, ae, _ := do(http.MethodPost, control.PathState, enc(b1)); code != http.StatusConflict || ae.Code != control.CodeRollback {
		t.Errorf("上传旧的一组: %d %s", code, ae.Code)
	}
	bad := b2
	bad.Proof = flip(b2.Proof, 1)
	mixed := b2
	mixed.Policy = b1.Policy
	missing := b2
	missing.Membership = nil
	for name, body := range map[string][]byte{
		"证明签名被改": enc(bad), "证明与策略不是同一组": enc(mixed), "缺成员": enc(missing), "空对象": []byte(`{}`),
		"不是 JSON": []byte(`proof=1`), "空请求体": nil, "过大": bytes.Repeat([]byte(" "), control.MaxBody+1),
	} {
		if code, ae, _ := do(http.MethodPost, control.PathState, body); code != http.StatusBadRequest || ae.Code != control.CodeBadRequest {
			t.Errorf("%s: %d %s，预期 400 %s", name, code, ae.Code, control.CodeBadRequest)
		}
	}
	if code, _, _ := do(http.MethodGet, control.PathState, nil); code == http.StatusOK {
		t.Error("GET /v1/state 被当成上传处理")
	}
	if resp := w.sync(a); !sameBundle(resp, b2, a) {
		t.Error("被拒绝的上传改动了网关转发的对象")
	}

	// /v1/sync：返回同一组对象，并记下随请求交来的确认。
	ack := w.ack(a, func(p *core.PolicyAck) { p.PolicyVersion = ver2 })
	code, _, body := do(http.MethodPost, control.PathSync, enc(control.SyncRequest{Auth: w.auth(a, nil), Ack: ack}))
	var resp control.SyncResponse
	if code != http.StatusOK || json.Unmarshal(body, &resp) != nil || !sameBundle(&resp, b2, a) {
		t.Fatalf("带确认的同步: %d", code)
	}
	if s := w.statusOf(a); s.Delivered != ver2 || s.AckVersion != ver2 || !s.AckApplied {
		t.Errorf("同步时交的确认没有记下: %+v", s)
	}
	// 确认无效（乙拿甲的确认来交）：同步本身照常成功，确认被忽略。
	code, _, body = do(http.MethodPost, control.PathSync, enc(control.SyncRequest{Auth: w.auth(b, nil), Ack: ack}))
	if code != http.StatusOK || json.Unmarshal(body, &resp) != nil || !sameBundle(&resp, b2, b) {
		t.Errorf("确认无效时同步应照常成功: %d", code)
	}
	if s := w.statusOf(b); s.Delivered != ver2 || s.AckVersion != 0 || s.AckApplied {
		t.Errorf("别人的确认被记到了乙名下: %+v", s)
	}
	// 凭据无效时，随请求带来的（真）确认也不能被记下。
	w.now = w.now.Add(time.Minute)
	later := w.ack(a, func(p *core.PolicyAck) { p.PolicyVersion = ver2 + 100 })
	code, ae, _ := do(http.MethodPost, control.PathSync, enc(control.SyncRequest{Auth: flip(w.auth(a, nil), 1), Ack: later}))
	if code != http.StatusUnauthorized || ae.Code != control.CodeDeviceAuth {
		t.Errorf("凭据无效的同步: %d %s", code, ae.Code)
	}
	if s := w.statusOf(a); s.AckVersion != ver2 {
		t.Errorf("凭据无效的请求里的确认被记下了: %+v", s)
	}
}

// 通配规则（ADR 0016）不展开成 N×N，但发现过滤与同步的对端表按它判断；只对在册成员成立。
func TestWildcardRulesDiscovery(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enrollDevice("甲"), w.enrollDevice("乙"), w.enrollDevice("丙")
	outsider := netip.MustParseAddr("10.77.0.200")
	push := func(rules ...admin.PolicyRule) {
		t.Helper()
		w.adminPolicy(rules...)
		if _, err := w.syn.PushState(ctx, w.issue(w.signer())); err != nil {
			t.Fatal(err)
		}
	}
	// * → 乙：乙与每个成员互相可见，甲与丙之间没有规则。
	push(admin.PolicyRule{Src: "*", Dst: b.id, Proto: "tcp", Port: core.RulePortAny})
	if !w.syn.Allowed(a.ip, b.ip) || !w.syn.Allowed(b.ip, c.ip) || w.syn.Allowed(a.ip, c.ip) || w.syn.Allowed(outsider, b.ip) || w.syn.Allowed(b.ip, b.ip) {
		t.Error("* → 乙 的发现过滤不对")
	}
	if !hasPeers(w.sync(a), b) || !hasPeers(w.sync(b), a, c) {
		t.Error("* → 乙 的对端表不对")
	}
	// 默认规则：成员之间都可见，非成员不可见。
	push(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	if !w.syn.Allowed(a.ip, c.ip) || !w.syn.Allowed(c.ip, b.ip) || w.syn.Allowed(outsider, a.ip) || w.syn.Allowed(a.ip, outsider) || w.syn.Allowed(a.ip, a.ip) {
		t.Error("默认规则的发现过滤不对")
	}
	if !hasPeers(w.sync(a), b, c) {
		t.Error("默认规则的对端表不对")
	}
	// 收回成具体规则：恢复原来的口径。
	push(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	if !w.syn.Allowed(a.ip, b.ip) || w.syn.Allowed(a.ip, c.ip) || w.syn.Allowed(b.ip, c.ip) {
		t.Error("收回通配规则后的发现过滤不对")
	}
}

// 撤销由签名器的那组对象带到网关（T07）。默认规则下也一样：被撤销的设备不再被发现、不在别人的对端与目录里，
// 设备接口只剩同步，且同步只拿到说明它已被撤销的那组对象。
func TestGatewayAbsorbsRevocation(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enrollDevice("甲"), w.enrollDevice("乙"), w.enrollDevice("丙")
	w.adminPolicy(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	sg := w.signer()
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if !w.syn.Allowed(a.ip, c.ip) || !hasPeers(w.sync(c), a, b) {
		t.Fatal("撤销前丙应当是成员")
	}
	if err := w.adm.Revoke(ctx, c.id); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(time.Minute)
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if w.syn.Allowed(a.ip, c.ip) || w.syn.Allowed(c.ip, a.ip) || w.syn.Allowed(c.ip, b.ip) {
		t.Error("撤销后网关仍允许丙与成员互相发现")
	}
	if ra := w.sync(a); !hasPeers(ra, b) || len(ra.Directory) != 0 {
		t.Errorf("撤销后甲的对端 %d 个、目录 %d 个", len(ra.Peers), len(ra.Directory))
	}
	rc := w.sync(c)
	if len(rc.Peers) != 0 || len(rc.Directory) != 0 || len(rc.Names) != 0 || len(rc.Presence) != 0 {
		t.Errorf("被撤销的丙仍拿到对端 %d、目录 %d、名称 %d、在线 %d", len(rc.Peers), len(rc.Directory), len(rc.Names), len(rc.Presence))
	}
	if rc.Proof == nil || rc.Revocation == nil {
		t.Error("被撤销的丙应当拿到说明它已被撤销的那组对象")
	}
	// 其余设备接口一律拒绝。
	if _, err := w.syn.AuditUpload(ctx, w.auth(c, func(r *core.DeviceRequest) { r.Action = control.ActionAuditUpload }), [][]byte{{1}}); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Errorf("被撤销的丙上传审计: %v", err)
	}
	// 网站：丙不在设备列表里，在“已撤销”里。
	devs, err := w.syn.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		if d.DeviceID == c.id {
			t.Error("被撤销的丙仍在设备列表里")
		}
	}
	if rv := w.syn.RevokedDevices(); len(rv) != 1 || rv[0].DeviceID != c.id {
		t.Errorf("已撤销的设备: %+v", rv)
	}
	// T07“界面标注缺报”：甲签名确认按新撤销名单执行，乙没有确认；乙报了“未应用”时带来的撤销名单版本也不算。
	revOf := func() map[string]gwsync.Device {
		t.Helper()
		devs, err := w.syn.Devices(ctx)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]gwsync.Device{}
		for _, d := range devs {
			m[d.DeviceID] = d
		}
		return m
	}
	cur := revOf()[a.id].Revocation
	if cur < 2 {
		t.Fatalf("撤销后的撤销名单版本 %d", cur)
	}
	if err := w.syn.RecordAck(ctx, a.id, w.ack(a, func(p *core.PolicyAck) { p.RevocationVersion = cur })); err != nil {
		t.Fatal(err)
	}
	if err := w.syn.RecordAck(ctx, b.id, w.ack(b, func(p *core.PolicyAck) { p.RevocationVersion = cur - 1 })); err != nil {
		t.Fatal(err)
	}
	// 被撤销的丙仍会来同步并带上确认：不记，也不当作无效凭据（网关不为它每次同步报警）。
	if err := w.syn.RecordAck(ctx, c.id, w.ack(c, nil)); !errors.Is(err, gwsync.ErrAckRevoked) {
		t.Errorf("被撤销设备的确认：%v", err)
	}
	m := revOf()
	if da, db := m[a.id], m[b.id]; !da.RevocationConfirmed() || db.RevocationConfirmed() {
		t.Errorf("甲 %d/%d 乙 %d/%d", da.AckRevocation, da.Revocation, db.AckRevocation, db.Revocation)
	}
	st, err := w.syn.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range st {
		if d.Revocation != cur || (d.DeviceID == a.id) != (d.AckRevocation == cur) {
			t.Errorf("policy-status：%+v", d)
		}
	}
	// 重新从库里算视图（网关重启）结果不变。
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if w.syn.Allowed(a.ip, c.ip) {
		t.Error("刷新后丙又能被发现")
	}
}

// T12：网关的库写不进时，设备调用回 503 storage_unavailable，不说成凭据无效（401 device_auth）；
// 签名器推送同样回 503。恢复可写后照常。
func TestHTTPStorageUnavailable(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	b1 := w.issue(sg)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := w.enr.Mux(log)
	w.syn.Register(mux, log, w.enr.CheckAdmin)
	do := func(path string, v any) (int, control.APIError) {
		t.Helper()
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
		var ae control.APIError
		_ = json.Unmarshal(rec.Body.Bytes(), &ae)
		return rec.Code, ae
	}
	readOnly := func(on bool) {
		t.Helper()
		q := `pragma query_only = 0`
		if on {
			q = `pragma query_only = 1`
		}
		if err := w.db.View(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q); return err }); err != nil {
			t.Fatal(err)
		}
	}
	readOnly(true)
	if code, ae := do(control.PathSync, control.SyncRequest{Auth: w.auth(a, nil)}); code != http.StatusServiceUnavailable || ae.Code != control.CodeStorage {
		t.Errorf("库写不进时同步：%d %s，预期 503 %s", code, ae.Code, control.CodeStorage)
	}
	if code, ae := do(control.PathState, b1); code != http.StatusServiceUnavailable || ae.Code != control.CodeStorage {
		t.Errorf("库写不进时签名器推送：%d %s", code, ae.Code)
	}
	if h := w.syn.Storage(); h.Err == "" {
		t.Error("库写不进时 Storage() 应报告故障")
	}
	// 伪造的凭据照样是 401：存储故障不让拒绝变宽松，也不让它变成别的错误。
	stranger := &device{id: a.id}
	var err error
	if stranger.auth, err = keystore.Generate(core.PurposeDeviceAuth); err != nil {
		t.Fatal(err)
	}
	if code, ae := do(control.PathSync, control.SyncRequest{Auth: w.auth(stranger, nil)}); code == http.StatusOK || ae.Code == "" {
		t.Errorf("库写不进时伪造凭据：%d %s", code, ae.Code)
	}
	readOnly(false)
	if code, ae := do(control.PathSync, control.SyncRequest{Auth: w.auth(a, nil)}); code != http.StatusOK {
		t.Errorf("恢复可写后同步：%d %s", code, ae.Code)
	}
	if h := w.syn.Storage(); h.Err == "" {
		t.Errorf("刚恢复可写（不满 %v）Storage() 就清除了", store.HealthSettle) // 清除的时机由 store 的测试核对
	}
	if f, err := w.syn.Freshness(ctx); err != nil || f.ExpiresAt != 0 {
		t.Errorf("网关还没收到过证明时 Freshness：%+v %v", f, err)
	}
	if code, _ := do(control.PathState, b1); code != http.StatusOK {
		t.Fatalf("恢复可写后签名器推送：%d", code)
	}
	if f, err := w.syn.Freshness(ctx); err != nil || f.IssuedAt != w.now.Unix() || f.ExpiresAt <= f.IssuedAt {
		t.Errorf("Freshness：%+v %v", f, err)
	}
}

// 按端点的策略视图（POL-07、ADR 0026）：每台设备只拿到自己的证明与视图，与 A→B 无关的丙的视图里没有这条规则；
// 一组里任何一份视图或它的证明不对，整包拒收，网关转发的仍是上一组。
func TestPushStateViews(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enrollDevice("甲"), w.enrollDevice("乙"), w.enrollDevice("丙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	good := w.issue(sg)
	if len(good.Views) != 3 {
		t.Fatalf("签名器给了 %d 份视图", len(good.Views))
	}
	if _, err := w.syn.PushState(ctx, good); err != nil {
		t.Fatal(err)
	}
	var full core.PolicySnapshot
	if err := core.Verify(good.Policy, w.trust.NetworkID, w.trust.Resolver(), &full); err != nil {
		t.Fatal(err)
	}
	var ab string
	for _, r := range full.Rules {
		if r.SrcDeviceID == a.id && r.DstDeviceID == b.id {
			ab = r.RuleID
		}
	}
	if ab == "" {
		t.Fatal("全量策略里没有甲→乙")
	}
	for _, d := range []*device{a, b, c} {
		resp := w.sync(d)
		if !sameBundle(resp, good, d) {
			t.Errorf("%s 拿到的不是自己的那一份", d.id)
		}
		if bytes.Equal(resp.Policy, good.Policy) {
			t.Errorf("%s 拿到了全量策略", d.id)
		}
		// 规则编号在 CBOR 里是明文：丙的视图里按字节也找不到甲→乙。
		if has := bytes.Contains(resp.Policy, []byte(ab)); has != (d != c) {
			t.Errorf("%s 的视图里有没有甲→乙: %v", d.id, has)
		}
	}

	w.now = w.now.Add(time.Minute)
	next := w.issue(sg) // 同一序号续签的一组，用来造各种坏的
	view := func(bd control.StateBundle, id string) int {
		for i, v := range bd.Views {
			if v.DeviceID == id {
				return i
			}
		}
		t.Fatalf("没有 %s 的视图", id)
		return -1
	}
	ia, ib := view(next, a.id), view(next, b.id)
	clone := func(mut func(*control.StateBundle)) control.StateBundle {
		bd := next
		bd.Views = slices.Clone(next.Views)
		mut(&bd)
		return bd
	}
	fk := w.freshnessKey()
	cases := map[string]control.StateBundle{
		"视图签名被改": clone(func(bd *control.StateBundle) { bd.Views[ia].Policy = flip(bd.Views[ia].Policy, 1) }),
		"两台设备的视图对调": clone(func(bd *control.StateBundle) {
			bd.Views[ia].Policy, bd.Views[ib].Policy = bd.Views[ib].Policy, bd.Views[ia].Policy
		}),
		"两台设备的证明对调": clone(func(bd *control.StateBundle) {
			bd.Views[ia].Proof, bd.Views[ib].Proof = bd.Views[ib].Proof, bd.Views[ia].Proof
		}),
		"全量策略放在视图的位置": clone(func(bd *control.StateBundle) { bd.Views[ia].Policy = bd.Policy }),
		"视图配全网证明":     clone(func(bd *control.StateBundle) { bd.Views[ia].Proof = bd.Proof }),
		"同一设备两份":      clone(func(bd *control.StateBundle) { bd.Views = append(bd.Views, bd.Views[ia]) }),
		"设备编号为 *":     clone(func(bd *control.StateBundle) { bd.Views[ia].DeviceID = core.AnyDevice }),
		"设备编号与视图不符":   clone(func(bd *control.StateBundle) { bd.Views[ia].DeviceID = c.id }),
		"证明的序号不是这一轮": clone(func(bd *control.StateBundle) {
			var p core.FreshnessProof
			if err := core.Verify(bd.Views[ia].Proof, w.trust.NetworkID, w.trust.Resolver(), &p); err != nil {
				t.Fatal(err)
			}
			p.Sequence--
			raw, err := core.Sign(fk, p)
			if err != nil {
				t.Fatal(err)
			}
			bd.Views[ia].Proof = raw
		}),
		"策略密钥另签的视图多一条规则": clone(func(bd *control.StateBundle) {
			var v core.PolicyView
			if err := core.Verify(bd.Views[ia].Policy, w.trust.NetworkID, w.trust.Resolver(), &v); err != nil {
				t.Fatal(err)
			}
			v.Rules = append(v.Rules, core.Rule{RuleID: "r-extra", GrantGeneration: 1, SrcDeviceID: a.id, DstDeviceID: c.id, Proto: "tcp", DstPort: 80})
			raw, err := core.Sign(w.policy, v)
			if err != nil {
				t.Fatal(err)
			}
			bd.Views[ia].Policy = raw
		}),
	}
	for name, bd := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := w.syn.PushState(ctx, bd); !errors.Is(err, gwsync.ErrBadPolicy) {
				t.Errorf("得到 %v，预期 ErrBadPolicy", err)
			}
			for _, d := range []*device{a, b, c} {
				if resp := w.sync(d); !sameBundle(resp, good, d) {
					t.Errorf("被拒的一组改动了 %s 拿到的对象", d.id)
				}
			}
		})
	}
	// 对照：原样的一组照常接受。
	if _, err := w.syn.PushState(ctx, next); err != nil {
		t.Fatalf("对照组: %v", err)
	}
	if resp := w.sync(c); !sameBundle(resp, next, c) {
		t.Error("对照组没有生效")
	}
}

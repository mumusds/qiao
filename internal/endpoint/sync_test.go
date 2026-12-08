package endpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
)

// 设备端同步：对网关给的数据逐项验证、防回退与分叉，以及由本机验证过的对象算出规则
// （internal/endpoint/sync.go、status.go；POL-03、规格 3.1“中央策略只是上限”）。

type peerDev struct {
	id   string
	ip   netip.Addr
	auth *keystore.Key
	raw  []byte
}

type syncFixture struct {
	t      *testing.T
	dir    string
	now    time.Time
	issuer *keystore.Key
	policy *keystore.Key
	trust  core.TrustBundle
	self   *peerDev
	en     *Enrolled
}

func mustKey(t *testing.T, p core.Purpose) *keystore.Key {
	t.Helper()
	k, err := keystore.Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newSyncFixture(t *testing.T) *syncFixture {
	t.Helper()
	f := &syncFixture{t: t, dir: t.TempDir(), now: time.Unix(1_800_000_000, 0)}
	f.issuer, f.policy = mustKey(t, core.PurposeIdentityIssue), mustKey(t, core.PurposePolicy)
	f.trust = core.TrustBundle{NetworkID: "net-0123456789abcdef", Generation: 1, Overlay: "10.77.0.0/24",
		IssuerKey: f.issuer.Public(), PolicyKey: f.policy.Public(), FreshnessKey: mustKey(t, core.PurposeFreshness).Public(), CACertPEM: "unused"}
	if err := f.trust.Validate(); err != nil {
		t.Fatal(err)
	}
	f.self = f.peer("dev-self", "10.77.0.2")
	var b core.DeviceBinding
	if err := core.Verify(f.self.raw, f.trust.NetworkID, f.trust.Resolver(), &b); err != nil {
		t.Fatal(err)
	}
	f.en = &Enrolled{Bootstrap: &core.Bootstrap{Trust: f.trust}, Binding: &b}
	return f
}

func (f *syncFixture) binding(id, ip string, auth *keystore.Key) core.DeviceBinding {
	f.t.Helper()
	tun, audit := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(tun); err != nil {
		f.t.Fatal(err)
	}
	if _, err := rand.Read(audit); err != nil {
		f.t.Fatal(err)
	}
	return core.DeviceBinding{NetworkID: f.trust.NetworkID, DeviceID: id, VirtualIP: ip, TunnelPublicKey: tun, AuthPublicKey: auth.Public(), AuditPublicKey: audit,
		CertFingerprint: "fp-" + id, BindingVersion: 1, NameVersion: 1, NotBefore: f.now.Add(-time.Hour).Unix(), NotAfter: f.now.Add(24 * time.Hour).Unix()}
}

func (f *syncFixture) signBinding(k *keystore.Key, b core.DeviceBinding) []byte {
	f.t.Helper()
	raw, err := core.Sign(k, b)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

// peer 造一台由签发密钥签署了绑定的设备。
func (f *syncFixture) peer(id, ip string) *peerDev {
	f.t.Helper()
	auth := mustKey(f.t, core.PurposeDeviceAuth)
	return &peerDev{id: id, ip: netip.MustParseAddr(ip), auth: auth, raw: f.signBinding(f.issuer, f.binding(id, ip, auth))}
}

func r(src, dst, proto string, port uint16) core.Rule {
	return core.Rule{RuleID: "r-" + src + "-" + dst + "-" + proto, GrantGeneration: 1, SrcDeviceID: src, DstDeviceID: dst, Proto: proto, DstPort: port}
}

func (f *syncFixture) snapshot(version uint64, rules ...core.Rule) core.PolicySnapshot {
	return core.PolicySnapshot{StateHeader: core.StateHeader{NetworkID: f.trust.NetworkID, Generation: f.trust.Generation, Version: version, IssuedAt: f.now.Unix()}, Rules: rules}
}

func (f *syncFixture) signPolicy(k *keystore.Key, p core.PolicySnapshot) []byte {
	f.t.Helper()
	raw, err := core.Sign(k, p)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f *syncFixture) policyRaw(version uint64, rules ...core.Rule) []byte {
	return f.signPolicy(f.policy, f.snapshot(version, rules...))
}

func (f *syncFixture) accept(policy []byte, peers ...*peerDev) error {
	resp := &control.SyncResponse{Policy: policy, Peers: [][]byte{}}
	for _, p := range peers {
		resp.Peers = append(resp.Peers, p.raw)
	}
	return Accept(f.dir, f.en, resp, f.now)
}

func (f *syncFixture) mustAccept(policy []byte, peers ...*peerDev) {
	f.t.Helper()
	if err := f.accept(policy, peers...); err != nil {
		f.t.Fatalf("Accept: %v", err)
	}
}

func (f *syncFixture) view() *View {
	f.t.Helper()
	v, err := LoadView(f.dir, f.en, f.now)
	if err != nil {
		f.t.Fatalf("LoadView: %v", err)
	}
	return v
}

func (f *syncFixture) allow(entries ...LocalAllowEntry) {
	f.t.Helper()
	if err := SaveLocalAllow(f.dir, &LocalAllow{Allow: entries}); err != nil {
		f.t.Fatal(err)
	}
}

// files 返回目录里的文件名 → 内容，用来断言“什么都没写”或“什么都没变”。
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(data)
	}
	return out
}

func flipByte(raw []byte, fromEnd int) []byte {
	out := bytes.Clone(raw)
	out[len(out)-fromEnd] ^= 0x01
	return out
}

func rule(ip string, proto string, port uint16) Rule {
	return Rule{Peer: netip.MustParseAddr(ip), Proto: proto, Port: port}
}

func sameRules(got, want []Rule) bool {
	if len(got) == 0 && len(want) == 0 {
		return got != nil // 空也必须是非 nil：序列化成 [] 而不是 null
	}
	return reflect.DeepEqual(got, want)
}

func TestAcceptNoPolicyYet(t *testing.T) {
	f := newSyncFixture(t)
	if err := Accept(f.dir, f.en, &control.SyncResponse{Peers: [][]byte{}}, f.now); err != nil {
		t.Fatalf("网关尚无策略: %v", err)
	}
	if got := files(t, f.dir); len(got) != 0 {
		t.Errorf("没有策略却写了文件: %d 个", len(got))
	}
	v := f.view()
	if v.PolicyVersion != 0 || len(v.Peers) != 0 || !sameRules(v.Out, nil) || !sameRules(v.In, nil) || !sameRules(v.Pending, nil) {
		t.Errorf("没有策略时视图不为空: %+v", v)
	}
}

func TestAcceptRejectsRollbackAndFork(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	v5 := f.policyRaw(5, r(f.self.id, b.id, "tcp", 22))
	f.mustAccept(v5, b)
	before := files(t, f.dir)

	cases := []struct {
		name   string
		policy []byte
		want   error
	}{
		{"网关说没有策略", nil, ErrPolicyRollback},
		{"版本更低", f.policyRaw(4, r(f.self.id, b.id, "tcp", 22)), ErrPolicyRollback},
		{"版本更低且放得更宽", f.policyRaw(1, r(f.self.id, b.id, "tcp", 22), r(b.id, f.self.id, "tcp", 22)), ErrPolicyRollback},
		{"同版本不同规则", f.policyRaw(5, r(b.id, f.self.id, "tcp", 22)), ErrPolicyFork},
		{"同版本空规则", f.policyRaw(5), ErrPolicyFork},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := f.accept(tc.policy, b); !errors.Is(err, tc.want) {
				t.Errorf("得到 %v，预期 %v", err, tc.want)
			}
			if !reflect.DeepEqual(files(t, f.dir), before) {
				t.Error("被拒绝的同步改动了本机已接受的状态")
			}
		})
	}

	// 同版本同原文：照常接受（每次同步都会遇到）。
	if err := f.accept(v5, b); err != nil {
		t.Errorf("同版本同原文: %v", err)
	}
	// 更高版本：接受，之后旧版本成为回退。
	v6 := f.policyRaw(6)
	f.mustAccept(v6)
	if v := f.view(); v.PolicyVersion != 6 || len(v.Out) != 0 {
		t.Errorf("更高版本未生效: 版本 %d", v.PolicyVersion)
	}
	if err := f.accept(v5, b); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("升级后再给旧版本: %v", err)
	}
}

func TestAcceptRejectsForgedPolicy(t *testing.T) {
	otherPolicy := mustKey(t, core.PurposePolicy)
	build := func(f *syncFixture, b *peerDev) map[string][]byte {
		good := f.snapshot(7, r(f.self.id, b.id, "tcp", 22))
		wrongNet, wrongGen := good, good
		wrongNet.NetworkID = "net-ffffffffffffffff"
		wrongGen.Generation = f.trust.Generation + 1
		valid := f.signPolicy(f.policy, good)
		return map[string][]byte{
			"签名被改":      flipByte(valid, 1),
			"载荷被改":      flipByte(valid, 80),
			"另一把策略密钥签的": f.signPolicy(otherPolicy, good),
			"别的网络的":     f.signPolicy(f.policy, wrongNet),
			"别的信任世代的":   f.signPolicy(f.policy, wrongGen),
			"设备绑定冒充策略":  b.raw,
			"乱码":        []byte("not a cose object"),
			"截断":        valid[:len(valid)/2],
			"空但非 nil 的": {},
		}
	}
	t.Run("本机尚无策略", func(t *testing.T) {
		f := newSyncFixture(t)
		b := f.peer("dev-b", "10.77.0.3")
		for name, raw := range build(f, b) {
			if err := f.accept(raw, b); err == nil {
				t.Errorf("%s: 被接受", name)
			} else if errors.Is(err, ErrPolicyRollback) || errors.Is(err, ErrPolicyFork) {
				t.Errorf("%s: 伪造被报成了回退或分叉: %v", name, err)
			}
			if got := files(t, f.dir); len(got) != 0 {
				t.Errorf("%s: 验证不过却写了 %d 个文件", name, len(got))
			}
		}
	})
	t.Run("本机已有策略", func(t *testing.T) {
		f := newSyncFixture(t)
		b := f.peer("dev-b", "10.77.0.3")
		f.mustAccept(f.policyRaw(3, r(f.self.id, b.id, "tcp", 22)), b)
		before := files(t, f.dir)
		for name, raw := range build(f, b) {
			if err := f.accept(raw, b); err == nil {
				t.Errorf("%s: 被接受", name)
			}
			if !reflect.DeepEqual(files(t, f.dir), before) {
				t.Errorf("%s: 验证不过却改动了已接受的状态", name)
			}
		}
		if v := f.view(); v.PolicyVersion != 3 || !sameRules(v.Out, []Rule{rule("10.77.0.3", "tcp", 22)}) {
			t.Errorf("已接受的状态没有保持: %+v", v)
		}
	})
}

// 网关塞进来的伪造对端绑定不落盘，对应的规则因找不到对端而不生效；真绑定不受牵连。
func TestAcceptDropsForgedPeerBindings(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	otherIssuer := mustKey(t, core.PurposeIdentityIssue)

	mk := func(id, ip string, mutate func(*core.DeviceBinding), k *keystore.Key) *peerDev {
		auth := mustKey(t, core.PurposeDeviceAuth)
		bd := f.binding(id, ip, auth)
		if mutate != nil {
			mutate(&bd)
		}
		return &peerDev{id: id, ip: netip.MustParseAddr("10.77.0.200"), auth: auth, raw: f.signBinding(k, bd)}
	}
	good := mk("dev-x", "10.77.0.9", nil, f.issuer)
	forged := map[string]*peerDev{
		"另一把签发密钥签的":  mk("dev-f1", "10.77.0.10", nil, otherIssuer),
		"签名被改":       {id: "dev-x", raw: flipByte(good.raw, 1)},
		"载荷被改":       {id: "dev-x", raw: flipByte(good.raw, 90)},
		"别的网络的":      mk("dev-f2", "10.77.0.11", func(b *core.DeviceBinding) { b.NetworkID = "net-ffffffffffffffff" }, f.issuer),
		"地址不在网段内":    mk("dev-f3", "192.0.2.1", nil, f.issuer),
		"已过期":        mk("dev-f4", "10.77.0.12", func(b *core.DeviceBinding) { b.NotAfter = f.now.Unix() }, f.issuer),
		"尚未生效":       mk("dev-f5", "10.77.0.13", func(b *core.DeviceBinding) { b.NotBefore = f.now.Add(time.Hour).Unix() }, f.issuer),
		"授权与审计同一把钥匙": mk("dev-f6", "10.77.0.14", func(b *core.DeviceBinding) { b.AuditPublicKey = b.AuthPublicKey }, f.issuer),
		"策略快照冒充绑定":   {id: "dev-f7", raw: f.policyRaw(1)},
		"乱码":         {id: "dev-f8", raw: []byte("not a cose object")},
	}
	rules := []core.Rule{r(f.self.id, b.id, "tcp", 22)}
	peers := []*peerDev{b}
	for _, p := range forged {
		rules = append(rules, r(f.self.id, p.id, "tcp", 22), r(p.id, f.self.id, "tcp", 22))
		peers = append(peers, p)
	}
	f.mustAccept(f.policyRaw(1, rules...), peers...)

	data, err := os.ReadFile(filepath.Join(f.dir, filePeers))
	if err != nil {
		t.Fatal(err)
	}
	var saved [][]byte
	if err := cbor.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved) != 1 || !bytes.Equal(saved[0], b.raw) {
		t.Errorf("落盘了 %d 个对端绑定，预期只有 1 个真的", len(saved))
	}
	for name, p := range forged {
		for _, s := range saved {
			if bytes.Equal(s, p.raw) {
				t.Errorf("%s的绑定被写入磁盘", name)
			}
		}
	}
	v := f.view()
	if len(v.Peers) != 1 || v.Peers[0].DeviceID != b.id || !sameRules(v.Out, []Rule{rule("10.77.0.3", "tcp", 22)}) || len(v.In) != 0 || len(v.Pending) != 0 {
		t.Errorf("伪造绑定对应的规则生效了: %+v", v)
	}
}

// 落盘之后文件被改（本机其他进程、离线篡改）：LoadView 重新验证，不采用验不过的对象。
func TestLoadViewReverifiesDisk(t *testing.T) {
	t.Run("对端表里混入伪造绑定", func(t *testing.T) {
		f := newSyncFixture(t)
		b := f.peer("dev-b", "10.77.0.3")
		fake := f.binding("dev-c", "10.77.0.4", mustKey(t, core.PurposeDeviceAuth))
		forged := f.signBinding(mustKey(t, core.PurposeIdentityIssue), fake)
		f.mustAccept(f.policyRaw(1, r(f.self.id, b.id, "tcp", 22), r(f.self.id, "dev-c", "tcp", 22)), b)
		enc, _ := cbor.Marshal([][]byte{forged, b.raw})
		if err := os.WriteFile(filepath.Join(f.dir, filePeers), enc, 0o600); err != nil {
			t.Fatal(err)
		}
		if v := f.view(); !sameRules(v.Out, []Rule{rule("10.77.0.3", "tcp", 22)}) || len(v.Peers) != 1 {
			t.Errorf("磁盘上的伪造绑定被采用: %+v", v)
		}
	})
	t.Run("策略文件被改", func(t *testing.T) {
		f := newSyncFixture(t)
		b := f.peer("dev-b", "10.77.0.3")
		raw := f.policyRaw(1, r(f.self.id, b.id, "tcp", 22))
		f.mustAccept(raw, b)
		for name, bad := range map[string][]byte{
			"改一位":     flipByte(raw, 1),
			"另一把密钥签的": f.signPolicy(mustKey(t, core.PurposePolicy), f.snapshot(9, r(f.self.id, b.id, "tcp", 22))),
			"清空":      {},
		} {
			if err := os.WriteFile(filepath.Join(f.dir, filePolicy), bad, 0o600); err != nil {
				t.Fatal(err)
			}
			v, err := LoadView(f.dir, f.en, f.now)
			if err == nil {
				t.Errorf("%s: 没有报错", name)
			}
			if v == nil || len(v.Out)+len(v.In)+len(v.Pending)+len(v.Peers) != 0 {
				t.Errorf("%s: 策略验不过却给出了规则: %+v", name, v)
			}
		}
	})
	t.Run("对端表损坏", func(t *testing.T) {
		f := newSyncFixture(t)
		b := f.peer("dev-b", "10.77.0.3")
		f.mustAccept(f.policyRaw(1, r(f.self.id, b.id, "tcp", 22)), b)
		if err := os.WriteFile(filepath.Join(f.dir, filePeers), []byte{0xff, 0x00, 0x01}, 0o600); err != nil {
			t.Fatal(err)
		}
		v, err := LoadView(f.dir, f.en, f.now)
		if err == nil || v == nil || len(v.Out)+len(v.In)+len(v.Pending) != 0 {
			t.Errorf("对端表损坏: %+v %v", v, err)
		}
	})
	t.Run("对端绑定在落盘后过期", func(t *testing.T) {
		f := newSyncFixture(t)
		b := f.peer("dev-b", "10.77.0.3")
		f.mustAccept(f.policyRaw(1, r(f.self.id, b.id, "tcp", 22)), b)
		v, err := LoadView(f.dir, f.en, f.now.Add(25*time.Hour))
		if err != nil || len(v.Out) != 0 || len(v.Peers) != 0 || v.PolicyVersion != 1 {
			t.Errorf("对端绑定已过期，规则仍生效: %+v %v", v, err)
		}
	})
}

func TestLoadViewOutInPending(t *testing.T) {
	f := newSyncFixture(t)
	self := f.self.id
	b, c, d := f.peer("dev-b", "10.77.0.3"), f.peer("dev-c", "10.77.0.4"), f.peer("dev-d", "10.77.0.5")
	unrelated := f.peer("dev-e", "10.77.0.6") // 网关多给了一个与本机无规则的对端
	f.mustAccept(f.policyRaw(3,
		r(self, b.id, "tcp", 22),        // 出站
		r(self, c.id, "udp", 53),        // 出站
		r(b.id, self, "tcp", 80),        // 入站，本地将同意
		r(b.id, self, "tcp", 443),       // 入站，本地未同意
		r(c.id, self, "udp", 5000),      // 入站，本地未同意
		r(b.id, c.id, "tcp", 22),        // 与本机无关
		r(self, "dev-ghost", "tcp", 22), // 对端没有绑定
		r("dev-ghost", self, "tcp", 22),
		r(d.id, self, "icmp", 1), // 协议不认识
		r(d.id, self, "tcp", 0),  // 端口 0
		r(self, d.id, "TCP", 22), // 协议大小写不符
		r(self, self, "tcp", 22), // 自己到自己
	), b, c, d, unrelated)

	t.Run("没有本地允许清单时入站全部待定", func(t *testing.T) {
		v := f.view()
		if v.PolicyVersion != 3 {
			t.Errorf("策略版本 %d", v.PolicyVersion)
		}
		if want := []Rule{rule("10.77.0.3", "tcp", 22), rule("10.77.0.4", "udp", 53)}; !sameRules(v.Out, want) {
			t.Errorf("Out = %v，预期 %v", v.Out, want)
		}
		if !sameRules(v.In, nil) {
			t.Errorf("In = %v，预期为空", v.In)
		}
		if want := []Rule{rule("10.77.0.3", "tcp", 80), rule("10.77.0.3", "tcp", 443), rule("10.77.0.4", "udp", 5000)}; !sameRules(v.Pending, want) {
			t.Errorf("Pending = %v，预期 %v", v.Pending, want)
		}
		want := []Peer{{DeviceID: b.id, IP: b.ip, Fingerprint: core.KeyFingerprint(b.auth.Public())}, {DeviceID: c.id, IP: c.ip, Fingerprint: core.KeyFingerprint(c.auth.Public())}}
		if !reflect.DeepEqual(v.Peers, want) {
			t.Errorf("Peers = %v，预期只有有生效规则的乙、丙", v.Peers)
		}
	})

	t.Run("本地同意的那一条才成为 In", func(t *testing.T) {
		f.allow(
			LocalAllowEntry{From: b.id, Proto: "tcp", Port: 80},
			LocalAllowEntry{From: b.id, Proto: "udp", Port: 443},         // 协议不同：不算同意 tcp/443
			LocalAllowEntry{From: c.id, Proto: "udp", Port: 5001},        // 端口不同
			LocalAllowEntry{From: d.id, Proto: "udp", Port: 5000},        // 来源不同
			LocalAllowEntry{From: "10.77.0.4", Proto: "udp", Port: 5000}, // 写的是地址不是设备编号
			LocalAllowEntry{From: unrelated.id, Proto: "tcp", Port: 22},  // 策略里没有：本地同意不能超出中央上限
			LocalAllowEntry{From: b.id, Proto: "tcp", Port: 22},          // 出站规则的反向：策略没有给入站
		)
		v := f.view()
		if want := []Rule{rule("10.77.0.3", "tcp", 80)}; !sameRules(v.In, want) {
			t.Errorf("In = %v，预期 %v", v.In, want)
		}
		if want := []Rule{rule("10.77.0.3", "tcp", 443), rule("10.77.0.4", "udp", 5000)}; !sameRules(v.Pending, want) {
			t.Errorf("Pending = %v，预期 %v", v.Pending, want)
		}
		if want := []Rule{rule("10.77.0.3", "tcp", 22), rule("10.77.0.4", "udp", 53)}; !sameRules(v.Out, want) {
			t.Errorf("Out = %v，本地允许清单不应影响出站", v.Out)
		}
	})

	t.Run("撤回本地同意后回到待定", func(t *testing.T) {
		f.allow()
		if v := f.view(); len(v.In) != 0 || len(v.Pending) != 3 {
			t.Errorf("In = %v Pending = %v", v.In, v.Pending)
		}
	})

	t.Run("允许清单不可信时入站全部待定并报错", func(t *testing.T) {
		f.allow(LocalAllowEntry{From: b.id, Proto: "tcp", Port: 80})
		if err := os.Chmod(filepath.Join(f.dir, fileLocalAllow), 0o666); err != nil {
			t.Fatal(err)
		}
		v, err := LoadView(f.dir, f.en, f.now)
		if err == nil {
			t.Error("允许清单可被他人写入，没有报错")
		}
		if v == nil || len(v.In) != 0 || len(v.Pending) != 3 {
			t.Fatalf("不可信的允许清单被采用: %+v", v)
		}
		if len(v.Out) != 2 || v.PolicyVersion != 3 {
			t.Errorf("允许清单出错不应丢掉出站规则: %+v", v)
		}
	})
}

func TestLoadViewDeterministicOrder(t *testing.T) {
	self := "dev-self"
	ids := []string{"dev-b", "dev-c", "dev-d"}
	ips := []string{"10.77.0.20", "10.77.0.3", "10.77.0.100"} // 按数值而不是按字符串排序：.3 < .20 < .100
	var rules []core.Rule
	var allow []LocalAllowEntry
	for _, id := range ids {
		for _, proto := range []string{"udp", "tcp"} {
			for _, port := range []uint16{8080, 22, 443} {
				out, in, pend := r(self, id, proto, port), r(id, self, proto, port), r(id, self, proto, port+1)
				out.RuleID, in.RuleID, pend.RuleID = out.RuleID+"o", in.RuleID+"i", pend.RuleID+"p"
				rules = append(rules, out, in, pend)
				allow = append(allow, LocalAllowEntry{From: id, Proto: proto, Port: port})
			}
		}
	}
	var want []Rule
	for _, ip := range []string{"10.77.0.3", "10.77.0.20", "10.77.0.100"} {
		for _, proto := range []string{"tcp", "udp"} {
			for _, port := range []uint16{22, 443, 8080} {
				want = append(want, rule(ip, proto, port))
			}
		}
	}
	wantPending := make([]Rule, len(want))
	for i, w := range want {
		wantPending[i] = Rule{Peer: w.Peer, Proto: w.Proto, Port: w.Port + 1}
	}

	var first *View
	// 同一组规则、对端、允许清单，以不同的顺序给出：结果必须逐项相同。
	for round := 0; round < 4; round++ {
		f := newSyncFixture(t)
		peers := make([]*peerDev, len(ids))
		for i := range ids {
			peers[i] = f.peer(ids[i], ips[i])
		}
		shuffled := append([]core.Rule{}, rules...)
		al := append([]LocalAllowEntry{}, allow...)
		for i := range shuffled { // 确定性的轮转与翻转，不用随机数
			j := (i*7 + round*13) % len(shuffled)
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		}
		if round%2 == 1 {
			peers[0], peers[2] = peers[2], peers[0]
			for i, j := 0, len(al)-1; i < j; i, j = i+1, j-1 {
				al[i], al[j] = al[j], al[i]
			}
		}
		f.allow(al...)
		f.mustAccept(f.policyRaw(1, shuffled...), peers...)
		v := f.view()
		if !sameRules(v.Out, want) {
			t.Fatalf("第 %d 轮 Out 顺序不对: %v", round, v.Out)
		}
		if !sameRules(v.In, want) {
			t.Fatalf("第 %d 轮 In 顺序不对: %v", round, v.In)
		}
		if !sameRules(v.Pending, wantPending) {
			t.Fatalf("第 %d 轮 Pending 顺序不对: %v", round, v.Pending)
		}
		var gotIPs []string
		for _, p := range v.Peers {
			gotIPs = append(gotIPs, p.IP.String())
		}
		if !reflect.DeepEqual(gotIPs, []string{"10.77.0.3", "10.77.0.20", "10.77.0.100"}) {
			t.Fatalf("第 %d 轮 Peers 顺序不对: %v", round, gotIPs)
		}
		// 指纹每轮不同（密钥是新生成的），只比较规则。
		if first == nil {
			first = v
		} else if !reflect.DeepEqual(first.Out, v.Out) || !reflect.DeepEqual(first.In, v.In) || !reflect.DeepEqual(first.Pending, v.Pending) {
			t.Fatalf("第 %d 轮与第 0 轮结果不同", round)
		}
	}
}

// 同一个地址出现两份真绑定、或对端声称持有本机地址/本机编号：不能因此把规则指到错误的设备上。
func TestLoadViewAddressConflicts(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	dup := f.peer("dev-dup", "10.77.0.3")      // 与乙同地址
	selfIP := f.peer("dev-thief", "10.77.0.2") // 声称持有本机地址
	selfID := f.peer(f.self.id, "10.77.0.9")   // 声称是本机编号
	f.mustAccept(f.policyRaw(1,
		r(f.self.id, b.id, "tcp", 22), r(f.self.id, dup.id, "tcp", 23), r(f.self.id, selfIP.id, "tcp", 24), r(selfIP.id, f.self.id, "tcp", 25),
	), b, dup, selfIP, selfID)
	v := f.view()
	if !sameRules(v.Out, []Rule{rule("10.77.0.3", "tcp", 22)}) || len(v.Pending) != 0 || len(v.In) != 0 {
		t.Errorf("地址冲突的绑定被采用: Out=%v Pending=%v", v.Out, v.Pending)
	}
	if len(v.Peers) != 1 || v.Peers[0].DeviceID != b.id {
		t.Errorf("Peers = %v", v.Peers)
	}
}

func TestLoadLocalAllow(t *testing.T) {
	const valid = `{"allow":[{"from":"dev-b","proto":"tcp","port":22}]}`
	write := func(t *testing.T, content string, mode os.FileMode) string {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, fileLocalAllow)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // 不受 umask 影响
			t.Fatal(err)
		}
		return dir
	}

	t.Run("文件不存在等于空清单", func(t *testing.T) {
		a, err := LoadLocalAllow(t.TempDir())
		if err != nil || a == nil || len(a.Allow) != 0 {
			t.Errorf("%+v %v", a, err)
		}
	})

	modes := []struct {
		mode os.FileMode
		ok   bool
	}{
		{0o600, true}, {0o400, true}, {0o640, true}, {0o644, true}, {0o444, true},
		{0o620, false}, {0o660, false}, {0o602, false}, {0o606, false}, {0o666, false}, {0o622, false}, {0o777, false},
	}
	for _, m := range modes {
		t.Run("权限 "+m.mode.String(), func(t *testing.T) {
			a, err := LoadLocalAllow(write(t, valid, m.mode))
			if m.ok {
				if err != nil || len(a.Allow) != 1 || a.Allow[0] != (LocalAllowEntry{From: "dev-b", Proto: "tcp", Port: 22}) {
					t.Errorf("应当接受: %+v %v", a, err)
				}
				return
			}
			if err == nil || a != nil {
				t.Errorf("组或其他用户可写的文件被接受: %+v", a)
			}
		})
	}

	t.Run("符号链接", func(t *testing.T) {
		target := filepath.Join(write(t, valid, 0o600), fileLocalAllow)
		dir := t.TempDir()
		if err := os.Symlink(target, filepath.Join(dir, fileLocalAllow)); err != nil {
			t.Skipf("无法创建符号链接: %v", err)
		}
		if a, err := LoadLocalAllow(dir); err == nil || a != nil {
			t.Errorf("符号链接被接受: %+v", a)
		}
	})
	t.Run("是目录", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, fileLocalAllow), 0o700); err != nil {
			t.Fatal(err)
		}
		if a, err := LoadLocalAllow(dir); err == nil || a != nil {
			t.Errorf("目录被接受: %+v", a)
		}
	})
	t.Run("属主是别的普通用户", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("需要 root 才能把文件改成别的属主")
		}
		dir := write(t, valid, 0o600)
		if err := os.Chown(filepath.Join(dir, fileLocalAllow), 54321, 54321); err != nil {
			t.Skipf("无法更改属主: %v", err)
		}
		if a, err := LoadLocalAllow(dir); err == nil || a != nil {
			t.Errorf("属于别的用户的文件被接受: %+v", a)
		}
	})

	for name, content := range map[string]string{
		"未知的顶层字段": `{"allow":[],"allow_all":true}`,
		"未知的条目字段": `{"allow":[{"from":"dev-b","proto":"tcp","port":22,"to":"any"}]}`,
		"端口超出范围":  `{"allow":[{"from":"dev-b","proto":"tcp","port":65536}]}`,
		"端口为负":    `{"allow":[{"from":"dev-b","proto":"tcp","port":-1}]}`,
		"端口是字符串":  `{"allow":[{"from":"dev-b","proto":"tcp","port":"22"}]}`,
		"不是 JSON": `allow: all`,
		"空文件":     ``,
	} {
		t.Run("内容 "+name, func(t *testing.T) {
			if a, err := LoadLocalAllow(write(t, content, 0o600)); err == nil || a != nil {
				t.Errorf("被接受: %+v", a)
			}
		})
	}

	t.Run("SaveLocalAllow 写出的文件可读回且不给他人写", func(t *testing.T) {
		dir := t.TempDir()
		want := &LocalAllow{Allow: []LocalAllowEntry{{From: "dev-b", Proto: "tcp", Port: 22}, {From: "dev-c", Proto: "udp", Port: 65535}}}
		if err := SaveLocalAllow(dir, want); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(filepath.Join(dir, fileLocalAllow))
		if err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("权限 %v %v", fi.Mode().Perm(), err)
		}
		got, err := LoadLocalAllow(dir)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("读回 %+v %v", got, err)
		}
	})
}

type fakeGateway struct {
	resp *control.SyncResponse
	err  error
	got  [][]byte
}

func (g *fakeGateway) Sync(_ context.Context, auth []byte) (*control.SyncResponse, error) {
	g.got = append(g.got, auth)
	return g.resp, g.err
}

func TestSyncSignsRequestAndAccepts(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	gw := &fakeGateway{resp: &control.SyncResponse{Policy: f.policyRaw(2, r(f.self.id, b.id, "tcp", 22)), Peers: [][]byte{b.raw}}}
	for i := 0; i < 2; i++ {
		if err := Sync(context.Background(), f.dir, f.en, f.self.auth, gw, f.now); err != nil {
			t.Fatal(err)
		}
	}
	if v := f.view(); v.PolicyVersion != 2 || !sameRules(v.Out, []Rule{rule("10.77.0.3", "tcp", 22)}) {
		t.Errorf("同步后的视图: %+v", v)
	}
	// 凭据：本机授权密钥签署、指明本机与 sync 动作、带当前时间与足够长的一次性随机数。
	resolver := func(id []byte) (core.TrustedKey, bool) {
		return core.TrustedKey{Public: f.self.auth.Public(), Purpose: core.PurposeDeviceAuth}, bytes.Equal(id, f.self.auth.KeyID())
	}
	var nonces [][]byte
	for _, raw := range gw.got {
		var req core.DeviceRequest
		if err := core.Verify(raw, f.trust.NetworkID, resolver, &req); err != nil {
			t.Fatalf("凭据验证不过: %v", err)
		}
		if req.DeviceID != f.self.id || req.Action != control.ActionSync || req.IssuedAt != f.now.Unix() || len(req.Nonce) < 16 {
			t.Errorf("凭据内容不对: 设备 %s 动作 %s 随机数 %d 字节", req.DeviceID, req.Action, len(req.Nonce))
		}
		nonces = append(nonces, req.Nonce)
	}
	if len(nonces) != 2 || bytes.Equal(nonces[0], nonces[1]) {
		t.Error("两次同步用了同一个随机数")
	}
}

func TestSyncGatewayFailureLeavesStateUntouched(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	f.mustAccept(f.policyRaw(2, r(f.self.id, b.id, "tcp", 22)), b)
	before := files(t, f.dir)

	boom := errors.New("网关不可达")
	if err := Sync(context.Background(), f.dir, f.en, f.self.auth, &fakeGateway{err: boom}, f.now); !errors.Is(err, boom) {
		t.Errorf("得到 %v", err)
	}
	// 网关可达但给的是回退：错误原样传出。
	lying := &fakeGateway{resp: &control.SyncResponse{Policy: f.policyRaw(1), Peers: [][]byte{}}}
	if err := Sync(context.Background(), f.dir, f.en, f.self.auth, lying, f.now); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("得到 %v", err)
	}
	if !reflect.DeepEqual(files(t, f.dir), before) {
		t.Error("失败的同步改动了本机状态")
	}
}

func TestStatusRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if s, err := LoadStatus(dir); !errors.Is(err, os.ErrNotExist) || s != nil {
		t.Errorf("没有状态文件时: %+v %v", s, err)
	}
	want := &Status{
		UpdatedAt: 1_800_000_000, Gateway: "connected", PolicyVersion: 42, LastSyncOK: 1_799_999_990, LastSyncError: "网关返回 stale_version",
		Peers:      []PeerStatus{{DeviceID: "dev-b", IP: "10.77.0.3", Path: "direct", Since: 1_799_999_000}, {DeviceID: "dev-c", IP: "10.77.0.4", Path: "relay", Since: 1}},
		In:         []Rule{rule("10.77.0.3", "tcp", 80)},
		Out:        []Rule{rule("10.77.0.3", "tcp", 22), rule("10.77.0.4", "udp", 65535)},
		Pending:    []Rule{rule("10.77.0.4", "udp", 5000)},
		DropOutDst: 1, DropOutSrc: 2, DropInSrc: 1<<63 + 5,
	}
	if err := SaveStatus(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadStatus(dir)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("读回 %+v %v", got, err)
	}
	// 所有本机用户可读、只有属主可写；目录里不留临时文件。
	fi, err := os.Stat(filepath.Join(dir, fileStatus))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("权限 %v %v", fi.Mode().Perm(), err)
	}
	if got := files(t, dir); len(got) != 1 {
		t.Errorf("目录里有 %d 个文件，预期只有状态文件", len(got))
	}

	// 覆盖写：读到的是新的一份。
	next := &Status{UpdatedAt: want.UpdatedAt + 5, Gateway: "unreachable", Peers: []PeerStatus{}, In: []Rule{}, Out: []Rule{}, Pending: []Rule{}}
	if err := SaveStatus(dir, next); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadStatus(dir); err != nil || !reflect.DeepEqual(got, next) {
		t.Errorf("覆盖后读回 %+v %v", got, err)
	}

	// 损坏的状态文件报错。
	if err := os.WriteFile(filepath.Join(dir, fileStatus), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStatus(dir); err == nil {
		t.Error("损坏的状态文件没有报错")
	}
}

// 本机保存的策略被改坏后，不能被当作“从未有过策略”：否则任何签名有效的旧版本都能回退进来。
func TestAcceptRefusesWhenStoredPolicyCorrupt(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	v5 := f.policyRaw(5, r(f.self.id, b.id, "tcp", 22))
	f.mustAccept(v5, b)
	if err := os.WriteFile(filepath.Join(f.dir, filePolicy), flipByte(v5, 3), 0o600); err != nil {
		t.Fatal(err)
	}
	before := files(t, f.dir)
	for name, p := range map[string][]byte{
		"旧版本": f.policyRaw(1, r(b.id, f.self.id, "tcp", 22)),
		"新版本": f.policyRaw(9, r(f.self.id, b.id, "tcp", 22)),
		"无策略": nil,
	} {
		if err := f.accept(p, b); !errors.Is(err, ErrPolicyCorrupt) {
			t.Errorf("%s: 得到 %v，预期 ErrPolicyCorrupt", name, err)
		}
	}
	if !reflect.DeepEqual(files(t, f.dir), before) {
		t.Error("被拒绝的同步改动了本机状态")
	}
}

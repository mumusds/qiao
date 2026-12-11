package endpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/keystore"
)

// 设备端同步：对网关给的数据逐项验证、防回退与分叉；状态证明整组验证与高水位；
// 由本机验证过的对象重新算出判定所需的 World（internal/endpoint/sync.go、world.go、status.go；
// POL-01、POL-03、POL-05、POL-07、GW-03）。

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
	fresh  *keystore.Key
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
	f.issuer, f.policy, f.fresh = mustKey(t, core.PurposeIdentityIssue), mustKey(t, core.PurposePolicy), mustKey(t, core.PurposeFreshness)
	f.trust = core.TrustBundle{NetworkID: "net-0123456789abcdef", Generation: 1, Overlay: "10.77.0.0/24",
		IssuerKey: f.issuer.Public(), PolicyKey: f.policy.Public(), FreshnessKey: f.fresh.Public(), CACertPEM: "unused"}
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

// 通配规则（ADR 0016）：写了 "*" 的规则同样让设备成为对端，并标为 Wide；有写明两端的规则时不算 Wide。
func TestLoadWorldWildcardRules(t *testing.T) {
	f := newSyncFixture(t)
	self := f.self.id
	b, c, d := f.peer("dev-b", "10.77.0.20"), f.peer("dev-c", "10.77.0.3"), f.peer("dev-d", "10.77.0.100")
	wide := func(l *Loaded) map[string]bool {
		m := map[string]bool{}
		for _, p := range l.Peers {
			m[p.DeviceID] = p.Wide
		}
		return m
	}
	f.mustAccept(f.policyRaw(3, r(core.AnyDevice, core.AnyDevice, core.ProtoAny, 0), r(self, b.id, "tcp", 22)), b, c, d)
	if got := wide(f.world()); !reflect.DeepEqual(got, map[string]bool{b.id: false, c.id: true, d.id: true}) {
		t.Errorf("默认规则下的对端: %v", got)
	}
	// 只有“任意设备 → 丙”：丙是对端，丁不是。
	f.mustAccept(f.policyRaw(4, r(core.AnyDevice, c.id, "tcp", 0)), b, c, d)
	if got := wide(f.world()); !reflect.DeepEqual(got, map[string]bool{c.id: true}) {
		t.Errorf("* → 丙 下的对端: %v", got)
	}
	// 本机 → 任意设备：全部是对端。
	f.mustAccept(f.policyRaw(5, r(self, core.AnyDevice, "udp", 53)), b, c, d)
	if got := wide(f.world()); len(got) != 3 {
		t.Errorf("本机 → * 下的对端: %v", got)
	}
	// any 配了具体端口不合规：谁也不是对端。
	f.mustAccept(f.policyRaw(6, r(core.AnyDevice, core.AnyDevice, core.ProtoAny, 22)), b, c, d)
	if got := wide(f.world()); len(got) != 0 {
		t.Errorf("不合规的通配规则带来了对端: %v", got)
	}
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

// viewOf 由一份全量策略签出本机的策略视图（ADR 0026）：端点只收这一份。
func (f *syncFixture) viewOf(k *keystore.Key, full core.PolicySnapshot) []byte {
	f.t.Helper()
	fullRaw := f.signPolicy(k, full)
	raw, err := core.Sign(k, core.NewPolicyView(&full, fullRaw, f.self.id))
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

// policyRaw 签一版本机的策略视图，成员版本取同一个版本号（accept 据此配上同版本的成员与撤销）。
func (f *syncFixture) policyRaw(version uint64, rules ...core.Rule) []byte {
	p := f.snapshot(version, rules...)
	p.MembershipVersion = version
	return f.viewOf(f.policy, p)
}

// accept 交给端点一份视图与对端，配上同一组的成员（本机与各对端，同编号只取第一份）、空的撤销名单与只适用于本机的证明；
// 序号、成员与撤销版本都取视图的版本。视图解不开（伪造的）时随附一个占位证明：端点先验视图，验不过就拒绝。
func (f *syncFixture) accept(policy []byte, peers ...*peerDev) error {
	resp := &control.SyncResponse{Policy: policy, Peers: [][]byte{}}
	for _, p := range peers {
		resp.Peers = append(resp.Peers, p.raw)
	}
	if policy != nil {
		resp.Proof = []byte{0}
		var v core.PolicyView
		if core.Verify(policy, f.trust.NetworkID, f.trust.Resolver(), &v) == nil && v.NetworkID == f.trust.NetworkID {
			members, seen := []*peerDev{f.self}, map[string]bool{f.self.id: true}
			for _, p := range peers {
				if !seen[p.id] && p.id != "" {
					seen[p.id] = true
					members = append(members, p)
				}
			}
			resp.Membership, resp.Revocation = f.membership(v.MembershipVersion, members...), f.revocation(v.Version, nil, nil)
			resp.Proof = f.proof(v.Version, policy, resp.Membership, resp.Revocation, nil)
		}
	}
	return Accept(f.dir, f.en, resp, f.now)
}

func (f *syncFixture) mustAccept(policy []byte, peers ...*peerDev) {
	f.t.Helper()
	if err := f.accept(policy, peers...); err != nil {
		f.t.Fatalf("Accept: %v", err)
	}
}

func (f *syncFixture) world() *Loaded {
	f.t.Helper()
	return f.worldAt(f.now)
}

func (f *syncFixture) worldAt(now time.Time) *Loaded {
	f.t.Helper()
	l, err := LoadWorld(f.dir, f.en, now)
	if err != nil {
		f.t.Fatalf("LoadWorld: %v", err)
	}
	if l == nil || l.World == nil || l.Peers == nil {
		f.t.Fatalf("LoadWorld 返回了不完整的结果: %+v", l)
	}
	return l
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

func ids(l *Loaded) []string {
	out := []string{}
	for _, p := range l.Peers {
		out = append(out, p.DeviceID)
	}
	return out
}

// worldPeerIDs 是 World.Peers 的键，按 Loaded.Peers 的顺序核对两者一致。
func worldConsistent(t *testing.T, l *Loaded) {
	t.Helper()
	if len(l.World.Peers) != len(l.Peers) {
		t.Errorf("World.Peers 有 %d 台，Peers 有 %d 台", len(l.World.Peers), len(l.Peers))
	}
	for _, p := range l.Peers {
		b, ok := l.World.Peers[p.DeviceID]
		if !ok || b.VirtualIP != p.IP.String() || core.KeyFingerprint(b.AuthPublicKey) != p.Fingerprint || b.CertFingerprint != p.CertFingerprint {
			t.Errorf("对端 %s 在 World.Peers 与 Peers 里不一致", p.DeviceID)
		}
	}
}

// noBusiness 断言“业务全部拒绝”：没有可用的截止时刻，并说明了原因。
func noBusiness(t *testing.T, what string, l *Loaded) {
	t.Helper()
	if !l.World.ValidUntil.IsZero() {
		t.Errorf("%s: ValidUntil = %s，预期为零（没有可用证明时一律拒绝）", what, l.World.ValidUntil)
	}
	if l.ProofProblem == "" {
		t.Errorf("%s: 没有可用证明却没有给出原因", what)
	}
}

// ---------- 没有状态证明时的同步 ----------

func TestAcceptNoPolicyYet(t *testing.T) {
	f := newSyncFixture(t)
	if err := Accept(f.dir, f.en, &control.SyncResponse{Peers: [][]byte{}}, f.now); err != nil {
		t.Fatalf("网关尚无策略: %v", err)
	}
	if got := files(t, f.dir); len(got) != 0 {
		t.Errorf("没有策略却写了文件: %d 个", len(got))
	}
	l := f.world()
	if l.PolicyVersion != 0 || l.ProofSequence != 0 || len(l.Peers) != 0 || l.World.Policy != nil || len(l.World.Peers) != 0 {
		t.Errorf("没有策略时状态不为空: %+v", l)
	}
	noBusiness(t, "没有策略", l)
	if l.World.NetworkID != f.trust.NetworkID || l.World.Generation != f.trust.Generation || l.World.Self.DeviceID != f.self.id {
		t.Errorf("World 的本机信息不对: %+v", l.World)
	}
}

// 端点只按证明绑定的整组对象执行（POL-05、ADR 0026）：没有证明的策略视图一律不用，什么都不写；
// 已有状态时也不动它。
func TestAcceptRejectsViewWithoutProof(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	bare := func(policy []byte) error {
		return Accept(f.dir, f.en, &control.SyncResponse{Policy: policy, Peers: [][]byte{b.raw}}, f.now)
	}
	if err := bare(f.policyRaw(4, r(f.self.id, b.id, "tcp", 22))); err == nil {
		t.Error("没有证明的视图被接受")
	}
	if got := files(t, f.dir); len(got) != 0 {
		t.Errorf("没有证明却写了 %d 个文件", len(got))
	}
	f.mustAccept(f.policyRaw(4, r(f.self.id, b.id, "tcp", 22), r(b.id, f.self.id, "udp", 53)), b)
	before := files(t, f.dir)
	if err := bare(f.policyRaw(5, r(f.self.id, b.id, "tcp", 22))); err == nil {
		t.Error("没有证明的新视图被接受")
	}
	if !reflect.DeepEqual(files(t, f.dir), before) {
		t.Error("被拒绝的同步改动了本机状态")
	}
	l := f.world()
	if l.PolicyVersion != 4 || l.ProofSequence != 4 || l.World.ValidUntil.IsZero() || !reflect.DeepEqual(ids(l), []string{b.id}) {
		t.Errorf("版本 %d 序号 %d 对端 %v", l.PolicyVersion, l.ProofSequence, ids(l))
	}
	worldConsistent(t, l)
	want := Peer{DeviceID: b.id, IP: b.ip, Fingerprint: core.KeyFingerprint(b.auth.Public()), CertFingerprint: "fp-" + b.id}
	if l.Peers[0] != want {
		t.Errorf("对端 %+v，预期 %+v", l.Peers[0], want)
	}
	if l.World.Policy == nil || l.World.Policy.Version != 4 || len(l.World.Policy.Rules) != 2 {
		t.Errorf("World.Policy 不是落盘的那份视图: %+v", l.World.Policy)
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
		{"网关说没有策略", nil, ErrNoState},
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
	if l := f.world(); l.PolicyVersion != 6 || len(l.Peers) != 0 || len(l.World.Policy.Rules) != 0 {
		t.Errorf("更高版本未生效: 版本 %d", l.PolicyVersion)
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
		if l := f.world(); l.PolicyVersion != 3 || !reflect.DeepEqual(ids(l), []string{b.id}) {
			t.Errorf("已接受的状态没有保持: %+v", l)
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
	l := f.world()
	if !reflect.DeepEqual(ids(l), []string{b.id}) {
		t.Errorf("伪造绑定对应的设备成了对端: %v", ids(l))
	}
	worldConsistent(t, l)
}

// 落盘之后文件被改（本机其他进程、离线篡改）：LoadWorld 重新验证，不采用验不过的对象。
func TestLoadWorldReverifiesDisk(t *testing.T) {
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
		l := f.world()
		if !reflect.DeepEqual(ids(l), []string{b.id}) {
			t.Errorf("磁盘上的伪造绑定被采用: %v", ids(l))
		}
		worldConsistent(t, l)
	})
	t.Run("策略文件被改", func(t *testing.T) {
		f := newSyncFixture(t)
		b := f.peer("dev-b", "10.77.0.3")
		st := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
		f.mustAcceptState(st, b)
		if l := f.world(); l.World.ValidUntil.IsZero() {
			t.Fatalf("前提不成立: %s", l.ProofProblem)
		}
		for name, bad := range map[string][]byte{
			"改一位":     flipByte(st.Policy, 1),
			"另一把密钥签的": f.signPolicy(mustKey(t, core.PurposePolicy), f.snapshot(9, r(f.self.id, b.id, "tcp", 22))),
			"清空":      {},
		} {
			if err := os.WriteFile(filepath.Join(f.dir, filePolicy), bad, 0o600); err != nil {
				t.Fatal(err)
			}
			l, err := LoadWorld(f.dir, f.en, f.now)
			if err == nil {
				t.Errorf("%s: 没有报错", name)
			}
			if l == nil || l.World == nil || len(l.Peers)+len(l.World.Peers) != 0 || l.World.Policy != nil || !l.World.ValidUntil.IsZero() {
				t.Errorf("%s: 策略验不过却给出了对端、规则或有效期: %+v", name, l)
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
		l, err := LoadWorld(f.dir, f.en, f.now)
		if err == nil || l == nil || len(l.Peers)+len(l.World.Peers) != 0 || l.World.Policy != nil {
			t.Errorf("对端表损坏: %+v %v", l, err)
		}
	})
	t.Run("对端绑定在落盘后过期", func(t *testing.T) {
		f := newSyncFixture(t)
		b := f.peer("dev-b", "10.77.0.3")
		f.mustAccept(f.policyRaw(1, r(f.self.id, b.id, "tcp", 22)), b)
		l, err := LoadWorld(f.dir, f.en, f.now.Add(25*time.Hour))
		if err != nil || len(l.Peers) != 0 || len(l.World.Peers) != 0 || l.PolicyVersion != 1 {
			t.Errorf("对端绑定已过期，仍被当作对端: %+v %v", l, err)
		}
	})
}

// 只有与本机之间存在有效规则（tcp/udp、端口非零）的设备才是对端；按地址数值排序。
func TestLoadWorldPeersFollowRules(t *testing.T) {
	f := newSyncFixture(t)
	self := f.self.id
	b, c, d := f.peer("dev-b", "10.77.0.20"), f.peer("dev-c", "10.77.0.3"), f.peer("dev-d", "10.77.0.100")
	in := f.peer("dev-in", "10.77.0.7")       // 只有入站规则
	unrelated := f.peer("dev-e", "10.77.0.6") // 网关多给了一个与本机无规则的对端
	bogus := f.peer("dev-g", "10.77.0.8")     // 只有不合规的规则
	rules := []core.Rule{
		r(self, b.id, "tcp", 22),
		r(self, c.id, "udp", 53),
		r(d.id, self, "tcp", 80),
		r(in.id, self, "udp", 5000),
		r(b.id, c.id, "tcp", 22),        // 与本机无关
		r(unrelated.id, b.id, "tcp", 1), // 与本机无关
		r(self, "dev-ghost", "tcp", 22), // 对端没有绑定
		r("dev-ghost", self, "tcp", 22),
		r(bogus.id, self, "icmp", 1), // 协议不认识
		r(bogus.id, self, "any", 22), // any 只能配端口 0
		r(self, bogus.id, "TCP", 22), // 协议大小写不符
		r(self, self, "tcp", 22),     // 自己到自己
	}
	wantIDs := []string{c.id, in.id, b.id, d.id} // .3 < .7 < .20 < .100：按数值而不是按字符串
	// 同一组规则与对端以不同顺序给出：结果相同。
	for round := 0; round < 4; round++ {
		g := newSyncFixture(t)
		g.issuer, g.policy, g.fresh, g.trust, g.self, g.en = f.issuer, f.policy, f.fresh, f.trust, f.self, f.en
		shuffled := append([]core.Rule{}, rules...)
		for i := range shuffled { // 确定性的换位，不用随机数
			j := (i*7 + round*5) % len(shuffled)
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		}
		peers := []*peerDev{b, c, d, in, unrelated, bogus}
		if round%2 == 1 {
			for i, j := 0, len(peers)-1; i < j; i, j = i+1, j-1 {
				peers[i], peers[j] = peers[j], peers[i]
			}
		}
		g.mustAccept(g.policyRaw(3, shuffled...), peers...)
		l := g.world()
		if !reflect.DeepEqual(ids(l), wantIDs) {
			t.Fatalf("第 %d 轮: 对端 %v，预期 %v", round, ids(l), wantIDs)
		}
		worldConsistent(t, l)
		// 视图里只有与本机有关的规则（ADR 0026）：乙→丙、无关设备→乙两条不在。
		if want := len(rules) - 2; l.PolicyVersion != 3 || len(l.World.Policy.Rules) != want {
			t.Errorf("第 %d 轮: World.Policy 应是本机的已验证视图: 版本 %d 规则 %d 条，预期 %d 条", round, l.PolicyVersion, len(l.World.Policy.Rules), want)
		}
	}
}

// 同一个地址出现两份真绑定、或对端声称持有本机地址/本机编号：不能因此把规则指到错误的设备上。
func TestLoadWorldAddressConflicts(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	dup := f.peer("dev-dup", "10.77.0.3")      // 与乙同地址
	selfIP := f.peer("dev-thief", "10.77.0.2") // 声称持有本机地址
	selfID := f.peer(f.self.id, "10.77.0.9")   // 声称是本机编号
	f.mustAccept(f.policyRaw(1,
		r(f.self.id, b.id, "tcp", 22), r(f.self.id, dup.id, "tcp", 23), r(f.self.id, selfIP.id, "tcp", 24), r(selfIP.id, f.self.id, "tcp", 25),
	), b, dup, selfIP, selfID)
	l := f.world()
	if !reflect.DeepEqual(ids(l), []string{b.id}) {
		t.Errorf("地址冲突的绑定被采用: %v", ids(l))
	}
	worldConsistent(t, l)
	if l.World.Self.VirtualIP != "10.77.0.2" || !bytes.Equal(l.World.Self.AuthPublicKey, f.self.auth.Public()) {
		t.Error("World.Self 被对端声称的绑定替换了")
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
	// 带着完整有效证明的新一组也一样：本机状态读不懂时不接受任何更新。
	if err := f.acceptState(f.state(1, 9, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b), b); !errors.Is(err, ErrPolicyCorrupt) {
		t.Errorf("带证明的新版本: 得到 %v，预期 ErrPolicyCorrupt", err)
	}
	if !reflect.DeepEqual(files(t, f.dir), before) {
		t.Error("被拒绝的同步改动了本机状态")
	}
	// 失败关闭：LoadWorld 报错，不给出任何对端与规则。
	l, err := LoadWorld(f.dir, f.en, f.now)
	if err == nil || len(l.Peers) != 0 || l.World.Policy != nil || !l.World.ValidUntil.IsZero() {
		t.Errorf("策略损坏时 LoadWorld: %+v %v", l, err)
	}
	// 空文件同样算损坏（不是“没有策略”）。
	if err := os.WriteFile(filepath.Join(f.dir, filePolicy), []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.accept(f.policyRaw(1), b); !errors.Is(err, ErrPolicyCorrupt) {
		t.Errorf("策略文件被清空后: 得到 %v，预期 ErrPolicyCorrupt", err)
	}
}

// ---------- 状态证明 ----------

// stateSet 是签名器的一组对象，加上解出的证明内容。
type stateSet struct {
	Proof, Policy, Membership, Revocation []byte
}

func (f *syncFixture) header(version uint64) core.StateHeader {
	return core.StateHeader{NetworkID: f.trust.NetworkID, Generation: f.trust.Generation, Version: version, IssuedAt: f.now.Unix()}
}

func (f *syncFixture) sign(k *keystore.Key, p core.Payload) []byte {
	f.t.Helper()
	raw, err := core.Sign(k, p)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

// policyM 签一版全量策略并返回本机的视图。
func (f *syncFixture) policyM(version, memVersion uint64, rules ...core.Rule) []byte {
	p := f.snapshot(version, rules...)
	p.MembershipVersion = memVersion
	return f.viewOf(f.policy, p)
}

// membership 签一份成员快照：members 里每台设备登记的是它绑定原文的摘要。
func (f *syncFixture) membership(version uint64, members ...*peerDev) []byte {
	m := core.MembershipSnapshot{StateHeader: f.header(version)}
	for _, d := range members {
		dg := core.Digest(d.raw)
		m.Members = append(m.Members, core.MemberRef{DeviceID: d.id, BindingDigest: dg[:]})
	}
	return f.sign(f.policy, m)
}

func (f *syncFixture) revocation(version uint64, deviceIDs, certFPs []string) []byte {
	return f.sign(f.policy, core.RevocationState{StateHeader: f.header(version), RevokedDeviceIDs: deviceIDs, RevokedCertFingerprints: certFPs})
}

const proofLife = 10 * time.Minute

// proof 为本机的视图与成员、撤销签一份只适用于本机的证明：签发于 f.now，有效 proofLife。mutate 可改写证明内容。
func (f *syncFixture) proof(seq uint64, pol, mem, rev []byte, mutate func(*core.FreshnessProof)) []byte {
	f.t.Helper()
	var (
		p core.PolicyView
		m core.MembershipSnapshot
		v core.RevocationState
	)
	// 版本号从对象里读（不验签：这里只是造数据）。
	keys := func(id []byte) (core.TrustedKey, bool) {
		return core.TrustedKey{Public: f.policy.Public(), Purpose: core.PurposePolicy}, true
	}
	for raw, out := range map[*[]byte]core.Payload{&pol: &p, &mem: &m, &rev: &v} {
		if err := core.Verify(*raw, f.trust.NetworkID, keys, out); err != nil {
			f.t.Fatalf("造证明: %v", err)
		}
	}
	ref := func(ver uint64, raw []byte) core.ContentRef {
		d := core.Digest(raw)
		return core.ContentRef{Version: ver, Digest: d[:]}
	}
	fp := core.FreshnessProof{NetworkID: f.trust.NetworkID, Generation: f.trust.Generation, Sequence: seq, Scope: f.self.id,
		IssuedAt: f.now.Unix(), ExpiresAt: f.now.Add(proofLife).Unix(),
		Policy: ref(p.Version, pol), Membership: ref(m.Version, mem), Revocation: ref(v.Version, rev)}
	if mutate != nil {
		mutate(&fp)
	}
	return f.sign(f.fresh, fp)
}

// state 造一组互相匹配的对象：提交序号 seq、策略版本 polVer、成员与撤销版本都是 1、没有撤销。
func (f *syncFixture) state(seq, polVer uint64, rules []core.Rule, members ...*peerDev) stateSet {
	f.t.Helper()
	s := stateSet{Policy: f.policyM(polVer, 1, rules...), Membership: f.membership(1, members...), Revocation: f.revocation(1, nil, nil)}
	s.Proof = f.proof(seq, s.Policy, s.Membership, s.Revocation, nil)
	return s
}

// next 在 prev 之后出一组只有策略变了的对象：成员与撤销原样沿用（同一版本必须是同一份原文）。
func (f *syncFixture) next(prev stateSet, seq, polVer uint64, rules ...core.Rule) stateSet {
	f.t.Helper()
	s := stateSet{Policy: f.policyM(polVer, 1, rules...), Membership: prev.Membership, Revocation: prev.Revocation}
	s.Proof = f.proof(seq, s.Policy, s.Membership, s.Revocation, nil)
	return s
}

// reproof 给同一组内容重签一份证明。
func (f *syncFixture) reproof(s stateSet, seq uint64, mutate func(*core.FreshnessProof)) stateSet {
	f.t.Helper()
	s.Proof = f.proof(seq, s.Policy, s.Membership, s.Revocation, mutate)
	return s
}

func (s stateSet) resp(peers ...*peerDev) *control.SyncResponse {
	resp := &control.SyncResponse{Policy: s.Policy, Proof: s.Proof, Membership: s.Membership, Revocation: s.Revocation, Peers: [][]byte{}}
	for _, p := range peers {
		resp.Peers = append(resp.Peers, p.raw)
	}
	return resp
}

func (f *syncFixture) acceptState(s stateSet, peers ...*peerDev) error {
	return Accept(f.dir, f.en, s.resp(peers...), f.now)
}

func (f *syncFixture) mustAcceptState(s stateSet, peers ...*peerDev) {
	f.t.Helper()
	if err := f.acceptState(s, peers...); err != nil {
		f.t.Fatalf("Accept（带证明）: %v", err)
	}
}

func (f *syncFixture) highWater() freshness.HighWater {
	f.t.Helper()
	hw, err := loadHighWater(f.dir)
	if err != nil {
		f.t.Fatalf("读取高水位: %v", err)
	}
	return hw
}

func TestAcceptWithProof(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	s := f.state(1, 3, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
	f.mustAcceptState(s, b)

	got := files(t, f.dir)
	for name, want := range map[string][]byte{filePolicy: s.Policy, fileProof: s.Proof, fileMembership: s.Membership, fileRevocation: s.Revocation} {
		if got[name] != string(want) {
			t.Errorf("%s 不是同步来的原文", name)
		}
	}
	if len(got) != 7 || got[filePeers] == "" || got[fileHighWater] == "" || got[fileDirectory] == "" {
		t.Errorf("落盘的文件数 %d，预期 7 个（策略、对端、证明、成员、撤销、高水位、成员目录）", len(got))
	}
	for name := range got {
		fi, err := os.Stat(filepath.Join(f.dir, name))
		if err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s 的权限 %v 允许其他用户访问", name, fi.Mode().Perm())
		}
	}
	// 高水位在使用新状态之前落盘，记的就是这一组。
	hw := f.highWater()
	if hw.Sequence != 1 || hw.Policy.Version != 3 || hw.Policy.Digest != core.Digest(s.Policy) || hw.Membership.Version != 1 ||
		hw.Membership.Digest != core.Digest(s.Membership) || hw.Revocation.Digest != core.Digest(s.Revocation) || hw.ProofDigest != core.Digest(s.Proof) || hw.Quarantined {
		t.Errorf("高水位不对: %+v", hw)
	}

	l := f.world()
	if l.ProofProblem != "" || l.ProofSequence != 1 || l.PolicyVersion != 3 || l.RevocationVersion != hw.Revocation.Version || l.RevocationVersion == 0 {
		t.Errorf("序号 %d 版本 %d 撤销名单 %d 问题 %q", l.ProofSequence, l.PolicyVersion, l.RevocationVersion, l.ProofProblem)
	}
	// 本机证书 24 小时后才到期：截止时刻取证明的。
	if want := f.now.Add(proofLife); !l.World.ValidUntil.Equal(want) {
		t.Errorf("ValidUntil = %s，预期证明的截止时刻 %s", l.World.ValidUntil, want)
	}
	if !reflect.DeepEqual(ids(l), []string{b.id}) {
		t.Errorf("对端 %v", ids(l))
	}
	worldConsistent(t, l)
	// LoadWorld 只读：不推进也不改写磁盘上的任何东西。
	if !reflect.DeepEqual(files(t, f.dir), got) {
		t.Error("LoadWorld 改动了状态目录")
	}

	// 同一组原样再来（每次同步都会遇到）：接受，状态不变。
	f.mustAcceptState(s, b)
	if !reflect.DeepEqual(files(t, f.dir), got) {
		t.Error("重复接受同一组改动了状态目录")
	}
	// 续签：内容与序号不变、签发时间更晚的证明。截止时刻随之后延。
	f.now = f.now.Add(4 * time.Minute)
	renewed := f.reproof(s, 1, nil)
	f.mustAcceptState(renewed, b)
	if l := f.world(); !l.World.ValidUntil.Equal(f.now.Add(proofLife)) || l.ProofSequence != 1 || l.ProofProblem != "" {
		t.Errorf("续签后 ValidUntil = %s 问题 %q", l.World.ValidUntil, l.ProofProblem)
	}
	// 新的一组（策略变了，序号前进）。
	s2 := f.next(s, 2, 4)
	f.mustAcceptState(s2)
	if l := f.world(); l.ProofSequence != 2 || l.PolicyVersion != 4 || len(l.Peers) != 0 || l.World.ValidUntil.IsZero() {
		t.Errorf("新的一组: 序号 %d 版本 %d 对端 %v 问题 %q", l.ProofSequence, l.PolicyVersion, ids(l), l.ProofProblem)
	}
}

// 首次同步就带着验不过的证明：什么都不写。
func TestAcceptBadProofWritesNothing(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	s := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
	s.Proof = flipByte(s.Proof, 1)
	if err := f.acceptState(s, b); err == nil {
		t.Fatal("签名被改的证明被接受")
	}
	if got := files(t, f.dir); len(got) != 0 {
		t.Errorf("证明验不过却写了 %d 个文件", len(got))
	}
	noBusiness(t, "证明验不过", f.world())
}

// 被控制的网关改写、调包、拼凑状态证明的各份对象：整组拒绝，本机继续按上一份已接受的状态执行。
func TestAcceptRejectsTamperedBundle(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	ruleAB := []core.Rule{r(f.self.id, b.id, "tcp", 22)}
	s1 := f.state(1, 1, ruleAB, f.self, b)
	f.mustAcceptState(s1, b)
	before := files(t, f.dir)
	wantUntil := f.world().World.ValidUntil

	f.now = f.now.Add(time.Minute)
	// 下一组真的：策略放宽了一条。下面的坏组合都以它为底。
	wider := append(append([]core.Rule{}, ruleAB...), r(b.id, f.self.id, "tcp", 22))
	s2 := f.next(s1, 2, 2, wider...)
	other := newSyncFixture(t) // 另一个网络的全套密钥
	otherFresh, otherPolicy := other.fresh, other.policy
	with := func(mut func(*stateSet)) stateSet {
		c := stateSet{Proof: bytes.Clone(s2.Proof), Policy: bytes.Clone(s2.Policy), Membership: bytes.Clone(s2.Membership), Revocation: bytes.Clone(s2.Revocation)}
		mut(&c)
		return c
	}
	reproofWith := func(k *keystore.Key, mutate func(*core.FreshnessProof)) stateSet {
		c := f.reproof(s2, 2, mutate)
		if k != f.fresh {
			var p core.FreshnessProof
			if err := core.Verify(c.Proof, f.trust.NetworkID, f.trust.Resolver(), &p); err != nil {
				t.Fatal(err)
			}
			c.Proof = f.sign(k, p)
		}
		return c
	}
	// 成员版本 2 的成员快照，与仍绑定成员版本 1 的策略配在一起（证明如实绑定两者）。
	mem2 := f.membership(2, f.self, b)
	inconsistent := stateSet{Policy: s2.Policy, Membership: mem2, Revocation: s2.Revocation}
	inconsistent.Proof = f.proof(2, inconsistent.Policy, inconsistent.Membership, inconsistent.Revocation, nil)
	// 别的信任世代的成员快照。
	wrongGenMem := core.MembershipSnapshot{StateHeader: f.header(1)}
	wrongGenMem.Generation++
	wrongGen := stateSet{Policy: s2.Policy, Membership: f.sign(f.policy, wrongGenMem), Revocation: s2.Revocation}
	wrongGen.Proof = f.proof(2, wrongGen.Policy, wrongGen.Membership, wrongGen.Revocation, nil)
	// 已过期的撤销状态（内容对象自己的 ExpiresAt）。
	expRev := core.RevocationState{StateHeader: f.header(1)}
	expRev.ExpiresAt = f.now.Unix()
	expired := stateSet{Policy: s2.Policy, Membership: s2.Membership, Revocation: f.sign(f.policy, expRev)}
	expired.Proof = f.proof(2, expired.Policy, expired.Membership, expired.Revocation, nil)
	// 另一把策略密钥签的成员快照，证明如实绑定它的摘要。
	forgedMem := stateSet{Policy: s2.Policy, Membership: f.sign(otherPolicy, core.MembershipSnapshot{StateHeader: f.header(1)}), Revocation: s2.Revocation}
	{
		d := core.Digest(forgedMem.Membership)
		forgedMem.Proof = f.reproof(s2, 2, func(p *core.FreshnessProof) { p.Membership.Digest = d[:] }).Proof
	}

	cases := map[string]stateSet{
		// 证明本身。
		"证明签名被改":      with(func(c *stateSet) { c.Proof = flipByte(c.Proof, 1) }),
		"证明载荷被改":      with(func(c *stateSet) { c.Proof = flipByte(c.Proof, 80) }),
		"另一把状态密钥签的证明": reproofWith(otherFresh, nil),
		"策略密钥签的“证明”":  with(func(c *stateSet) { c.Proof = c.Policy }),
		"证明是乱码":       with(func(c *stateSet) { c.Proof = []byte("not a cose object") }),
		"证明为空但非 nil":  with(func(c *stateSet) { c.Proof = []byte{} }),
		"别的网络的证明":     reproofWith(f.fresh, func(p *core.FreshnessProof) { p.NetworkID = "net-ffffffffffffffff" }),
		"别的信任世代的证明":   reproofWith(f.fresh, func(p *core.FreshnessProof) { p.Generation++ }),
		"发给别的设备的证明":   reproofWith(f.fresh, func(p *core.FreshnessProof) { p.Scope = b.id }),
		"范围为空的证明":     reproofWith(f.fresh, func(p *core.FreshnessProof) { p.Scope = "" }),
		"已过期的证明":      reproofWith(f.fresh, func(p *core.FreshnessProof) { p.IssuedAt -= 3600; p.ExpiresAt = f.now.Unix() }),
		"签发时间在未来的证明":  reproofWith(f.fresh, func(p *core.FreshnessProof) { p.IssuedAt += 3600; p.ExpiresAt += 3600 }),
		"有效期超过上限的证明": reproofWith(f.fresh, func(p *core.FreshnessProof) {
			p.ExpiresAt = p.IssuedAt + int64(freshness.DefaultMaxProofLifetime/time.Second) + 1
		}),
		"有效期为零的证明": reproofWith(f.fresh, func(p *core.FreshnessProof) { p.ExpiresAt = p.IssuedAt }),
		// 证明与内容不是同一组。
		"旧策略配新证明（证明绑定的是另一份策略）": with(func(c *stateSet) { c.Policy = s1.Policy }),
		"新策略配旧证明":          with(func(c *stateSet) { c.Proof = s1.Proof }),
		"证明里的策略摘要不符":       reproofWith(f.fresh, func(p *core.FreshnessProof) { p.Policy.Digest = flipByte(p.Policy.Digest, 1) }),
		"证明里的策略版本不符":       reproofWith(f.fresh, func(p *core.FreshnessProof) { p.Policy.Version++ }),
		"证明里的成员摘要不符":       reproofWith(f.fresh, func(p *core.FreshnessProof) { p.Membership.Digest = flipByte(p.Membership.Digest, 1) }),
		"证明里的撤销摘要不符":       reproofWith(f.fresh, func(p *core.FreshnessProof) { p.Revocation.Digest = flipByte(p.Revocation.Digest, 1) }),
		"成员与撤销对调":          with(func(c *stateSet) { c.Membership, c.Revocation = c.Revocation, c.Membership }),
		"策略绑定的成员版本与成员快照不符": inconsistent,
		// 缺项与被改的内容对象。
		"缺成员快照":       with(func(c *stateSet) { c.Membership = nil }),
		"缺撤销状态":       with(func(c *stateSet) { c.Revocation = nil }),
		"成员与撤销都缺":     with(func(c *stateSet) { c.Membership, c.Revocation = nil, nil }),
		"成员快照签名被改":    with(func(c *stateSet) { c.Membership = flipByte(c.Membership, 1) }),
		"撤销状态签名被改":    with(func(c *stateSet) { c.Revocation = flipByte(c.Revocation, 1) }),
		"策略签名被改":      with(func(c *stateSet) { c.Policy = flipByte(c.Policy, 1) }),
		"另一把策略密钥签的成员": forgedMem,
		"别的信任世代的成员快照": wrongGen,
		"撤销状态自身已过期":   expired,
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			if err := f.acceptState(bad, b); err == nil {
				t.Fatal("被接受")
			}
			if !reflect.DeepEqual(files(t, f.dir), before) {
				t.Error("被拒绝的一组改动了本机已接受的状态（含高水位）")
			}
			l := f.world()
			if l.PolicyVersion != 1 || l.ProofSequence != 1 || l.ProofProblem != "" || !l.World.ValidUntil.Equal(wantUntil) || !reflect.DeepEqual(ids(l), []string{b.id}) {
				t.Errorf("上一份已接受的状态没有保持: 版本 %d 序号 %d 问题 %q", l.PolicyVersion, l.ProofSequence, l.ProofProblem)
			}
			if len(l.World.Policy.Rules) != 1 {
				t.Errorf("被拒绝的放宽进了本机策略: %d 条规则", len(l.World.Policy.Rules))
			}
		})
	}
	// 对照：未改动的这一组是能通过的。
	f.mustAcceptState(s2, b)
	if l := f.world(); l.PolicyVersion != 2 || l.ProofSequence != 2 || l.ProofProblem != "" {
		t.Errorf("对照组: 版本 %d 序号 %d 问题 %q", l.PolicyVersion, l.ProofSequence, l.ProofProblem)
	}
}

// 高水位：见过新的之后，旧的一组（哪怕每份对象的签名都有效、证明还没过期）不能把本机带回去。
func TestAcceptHighWaterPreventsRollback(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	open := []core.Rule{r(f.self.id, b.id, "tcp", 22), r(b.id, f.self.id, "tcp", 22)}
	s1 := f.state(1, 1, open, f.self, b)
	s2 := f.next(s1, 2, 2) // 收回全部规则
	f.mustAcceptState(s1, b)
	f.mustAcceptState(s2, b)
	before := files(t, f.dir)

	t.Run("整组换回旧的", func(t *testing.T) {
		if err := f.acceptState(s1, b); !errors.Is(err, ErrPolicyRollback) && !errors.Is(err, freshness.ErrRollback) {
			t.Errorf("得到 %v，预期回退错误", err)
		}
		if !reflect.DeepEqual(files(t, f.dir), before) {
			t.Error("被拒绝的旧组改动了本机状态")
		}
	})
	t.Run("内容不变、序号更低的证明", func(t *testing.T) {
		// 策略文件层面看不出回退（同版本同原文），只有高水位挡得住。
		s3 := f.reproof(s2, 5, nil)
		f.mustAcceptState(s3, b)
		after := files(t, f.dir)
		if hw := f.highWater(); hw.Sequence != 5 {
			t.Fatalf("高水位序号 %d", hw.Sequence)
		}
		for _, seq := range []uint64{4, 2, 1} {
			if err := f.acceptState(f.reproof(s2, seq, nil), b); !errors.Is(err, freshness.ErrRollback) {
				t.Errorf("序号 %d: 得到 %v，预期 freshness.ErrRollback", seq, err)
			}
		}
		if !reflect.DeepEqual(files(t, f.dir), after) {
			t.Error("被拒绝的旧证明改动了本机状态")
		}
		before = after
	})
	t.Run("新序号配更低的成员版本", func(t *testing.T) {
		// 先接受成员版本 2 的一组，再拿成员版本 1、策略版本更高、序号更高的一组来。
		up := stateSet{Policy: f.policyM(3, 2), Membership: f.membership(2, f.self, b), Revocation: s2.Revocation}
		up.Proof = f.proof(6, up.Policy, up.Membership, up.Revocation, nil)
		f.mustAcceptState(up, b)
		after := files(t, f.dir)
		down := stateSet{Policy: f.policyM(4, 1, open...), Membership: s1.Membership, Revocation: s2.Revocation}
		down.Proof = f.proof(7, down.Policy, down.Membership, down.Revocation, nil)
		if err := f.acceptState(down, b); !errors.Is(err, freshness.ErrRollback) {
			t.Errorf("得到 %v，预期 freshness.ErrRollback", err)
		}
		if !reflect.DeepEqual(files(t, f.dir), after) {
			t.Error("被拒绝的一组改动了本机状态")
		}
		before = after
	})
	t.Run("策略与证明文件被删掉后旧组仍回不来", func(t *testing.T) {
		// 攻击者（或误操作）删掉了已接受的对象，只剩高水位：不能据此当作“全新设备”接受旧状态。
		for _, name := range []string{filePolicy, filePeers, fileProof, fileMembership, fileRevocation, fileDirectory} {
			if err := os.Remove(filepath.Join(f.dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		for name, old := range map[string]stateSet{"第一组": s1, "第二组": s2} {
			if err := f.acceptState(old, b); !errors.Is(err, freshness.ErrRollback) {
				t.Errorf("%s: 得到 %v，预期 freshness.ErrRollback", name, err)
			}
		}
		// 网关给一份签名有效的旧视图（配上它自己的证明）：同样按高水位拒绝；什么都不给时报“没有给出”。
		if err := f.accept(s1.Policy, b); !errors.Is(err, freshness.ErrRollback) {
			t.Errorf("旧视图: 得到 %v，预期 freshness.ErrRollback", err)
		}
		if err := f.accept(nil, b); !errors.Is(err, ErrNoState) {
			t.Errorf("没有证明也没有策略: 得到 %v，预期 ErrNoState", err)
		}
		if got := files(t, f.dir); len(got) != 1 || got[fileHighWater] != before[fileHighWater] {
			t.Errorf("被拒绝的旧组写了文件或动了高水位: %d 个文件", len(got))
		}
		noBusiness(t, "对象被删后", f.world())
		// 与已见的第 3 版同版本、不同原文（配上序号更高的证明）：分叉，隔离。
		forked := f.policyM(3, 2, open...)
		if err := f.accept(forked, b); !errors.Is(err, freshness.ErrEquivocation) {
			t.Errorf("同版本另一份视图: 得到 %v，预期 freshness.ErrEquivocation", err)
		}
		if !f.highWater().Quarantined {
			t.Error("同版本另一份视图之后没有隔离")
		}
	})
}

// 同一提交序号出现两份不同内容：隔离，之后任何证明都不再接受，直到人工处理（POL-05）。
func TestAcceptEquivocationQuarantines(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	s1 := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
	f.mustAcceptState(s1, b)
	before := files(t, f.dir)

	twin := f.next(s1, 1, 2, r(f.self.id, b.id, "tcp", 22), r(b.id, f.self.id, "tcp", 22)) // 序号仍是 1，策略不同
	if err := f.acceptState(twin, b); !errors.Is(err, freshness.ErrEquivocation) {
		t.Fatalf("得到 %v，预期 freshness.ErrEquivocation", err)
	}
	after := files(t, f.dir)
	for name, content := range before {
		if name != fileHighWater && after[name] != content {
			t.Errorf("%s 被改动", name)
		}
	}
	if hw := f.highWater(); !hw.Quarantined || hw.Sequence != 1 || hw.Policy.Version != 1 {
		t.Errorf("隔离标志没有落盘，或高水位被推进: %+v", hw)
	}
	l := f.world()
	noBusiness(t, "隔离后", l)
	if l.PolicyVersion != 1 {
		t.Errorf("策略版本 %d", l.PolicyVersion)
	}
	// 隔离后，正常的下一组也不接受。
	if err := f.acceptState(f.next(s1, 2, 2), b); !errors.Is(err, freshness.ErrQuarantined) {
		t.Errorf("隔离后的新一组: 得到 %v，预期 freshness.ErrQuarantined", err)
	}
	noBusiness(t, "隔离后再同步", f.world())
}

func TestHighWaterCorruptFailsClosed(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	s1 := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
	f.mustAcceptState(s1, b)
	if err := os.WriteFile(filepath.Join(f.dir, fileHighWater), []byte("\xff\xfe not cbor"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := files(t, f.dir)
	// 读不出高水位就无法判断回退：新旧都不接受，业务全部拒绝。
	for name, s := range map[string]stateSet{"原来那组": s1, "更新的一组": f.next(s1, 2, 2)} {
		if err := f.acceptState(s, b); err == nil {
			t.Errorf("%s: 高水位损坏时仍接受了带证明的同步", name)
		}
	}
	if !reflect.DeepEqual(files(t, f.dir), before) {
		t.Error("高水位损坏时同步改动了状态目录")
	}
	l := f.world()
	noBusiness(t, "高水位损坏", l)
	if !reflect.DeepEqual(ids(l), []string{b.id}) {
		t.Errorf("对端 %v：没有可用证明时仍应列出对端，控制消息才送得出去", ids(l))
	}
}

// 网关把证明扣下：没有证明的视图不用（ADR 0026），本机继续用已接受的那一组直到它的证明到期，截止时刻不后延；
// 新视图的配套证明到了之后照常更新。
func TestAcceptProofStripped(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	s1 := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
	f.mustAcceptState(s1, b)
	until := f.world().World.ValidUntil
	before := files(t, f.dir)

	wider := f.policyM(2, 1, r(f.self.id, b.id, "tcp", 22), r(b.id, f.self.id, "tcp", 22))
	for name, p := range map[string][]byte{"同一份视图": s1.Policy, "更新的视图": wider} {
		if err := Accept(f.dir, f.en, &control.SyncResponse{Policy: p, Membership: s1.Membership, Revocation: s1.Revocation, Peers: [][]byte{b.raw}}, f.now); err == nil {
			t.Errorf("%s、证明被扣下: 被接受", name)
		}
	}
	if !reflect.DeepEqual(files(t, f.dir), before) {
		t.Error("证明被扣下的同步改动了本机状态")
	}
	if l := f.world(); !l.World.ValidUntil.Equal(until) || l.ProofProblem != "" || l.ProofSequence != 1 || l.PolicyVersion != 1 {
		t.Errorf("证明被扣下: ValidUntil %s 问题 %q 版本 %d", l.World.ValidUntil, l.ProofProblem, l.PolicyVersion)
	}
	// 截止时刻不会因此后延。
	if l := f.worldAt(f.now.Add(proofLife)); !l.World.ValidUntil.IsZero() || l.ProofProblem == "" {
		t.Errorf("证明到期后: ValidUntil %s", l.World.ValidUntil)
	}
	// 配套的证明到了之后更新。
	s2 := stateSet{Policy: wider, Membership: s1.Membership, Revocation: s1.Revocation}
	s2.Proof = f.proof(2, s2.Policy, s2.Membership, s2.Revocation, nil)
	f.mustAcceptState(s2, b)
	if l := f.world(); l.World.ValidUntil.IsZero() || l.ProofProblem != "" || l.ProofSequence != 2 || l.PolicyVersion != 2 {
		t.Errorf("配套证明到达后: 问题 %q", l.ProofProblem)
	}
}

// 落盘后证明或它绑定的对象被改：LoadWorld 整组重新验证，按没有证明处理。
func TestLoadWorldReverifiesProofFromDisk(t *testing.T) {
	for name, tamper := range map[string]func(f *syncFixture, s stateSet){
		"证明文件被改一位": func(f *syncFixture, s stateSet) { f.write(fileProof, flipByte(s.Proof, 1)) },
		"证明文件被清空":  func(f *syncFixture, s stateSet) { f.write(fileProof, []byte{}) },
		"成员文件被删":   func(f *syncFixture, s stateSet) { os.Remove(filepath.Join(f.dir, fileMembership)) },
		"撤销文件被改一位": func(f *syncFixture, s stateSet) { f.write(fileRevocation, flipByte(s.Revocation, 1)) },
		"成员文件换成另一份真签名的": func(f *syncFixture, s stateSet) {
			f.write(fileMembership, f.membership(1, f.self))
		},
		"策略文件换成更新的真策略（没有配套证明）": func(f *syncFixture, s stateSet) {
			f.write(filePolicy, f.policyM(2, 1, r(f.self.id, "dev-b", "tcp", 22), r("dev-b", f.self.id, "tcp", 1)))
		},
		"证明文件被删": func(f *syncFixture, s stateSet) { os.Remove(filepath.Join(f.dir, fileProof)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSyncFixture(t)
			b := f.peer("dev-b", "10.77.0.3")
			s := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
			f.mustAcceptState(s, b)
			if l := f.world(); l.World.ValidUntil.IsZero() {
				t.Fatalf("前提不成立: %s", l.ProofProblem)
			}
			tamper(f, s)
			l := f.world()
			noBusiness(t, name, l)
			if l.ProofSequence != 0 {
				t.Errorf("没有可用证明却报了序号 %d", l.ProofSequence)
			}
			// 对端仍列出（隧道与控制消息不依赖证明）。
			if !reflect.DeepEqual(ids(l), []string{b.id}) {
				t.Errorf("对端 %v", ids(l))
			}
		})
	}
}

func (f *syncFixture) write(name string, data []byte) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), data, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// 有可用证明时，对端必须是成员快照登记的那一份绑定，且不在撤销名单上（POL-01、POL-07）。
func TestLoadWorldMembershipAndRevocationFilter(t *testing.T) {
	f := newSyncFixture(t)
	self := f.self.id
	b := f.peer("dev-b", "10.77.0.3")
	outsider := f.peer("dev-c", "10.77.0.4")  // 签发密钥签过绑定，但不在成员快照里
	stale := f.peer("dev-d", "10.77.0.5")     // 成员快照登记的是这一份绑定……
	reissued := f.peer("dev-d", "10.77.0.5")  // ……网关给的却是同一编号的另一份
	revokedID := f.peer("dev-e", "10.77.0.6") // 仍在成员快照里，但编号在撤销名单上
	revokedFP := f.peer("dev-g", "10.77.0.7") // 仍在成员快照里，但证书指纹在撤销名单上
	innocent := f.peer("dev-h", "10.77.0.8")  // 对照：成员、未撤销
	var rules []core.Rule
	for _, p := range []*peerDev{b, outsider, stale, revokedID, revokedFP, innocent} {
		rules = append(rules, r(self, p.id, "tcp", 22), r(p.id, self, "tcp", 22))
	}
	s := stateSet{Policy: f.policyM(1, 1, rules...), Membership: f.membership(1, f.self, b, stale, revokedID, revokedFP, innocent),
		Revocation: f.revocation(1, []string{revokedID.id, "dev-long-gone"}, []string{"fp-" + revokedFP.id, "fp-unrelated"})}
	s.Proof = f.proof(1, s.Policy, s.Membership, s.Revocation, nil)
	given := []*peerDev{b, outsider, reissued, revokedID, revokedFP, innocent}
	f.mustAcceptState(s, given...)

	l := f.world()
	if l.ProofProblem != "" || l.World.ValidUntil.IsZero() {
		t.Fatalf("证明应当可用: %q", l.ProofProblem)
	}
	if want := []string{b.id, innocent.id}; !reflect.DeepEqual(ids(l), want) {
		t.Errorf("对端 %v，预期只有成员且未撤销的 %v", ids(l), want)
	}
	worldConsistent(t, l)
	for _, p := range []*peerDev{outsider, stale, revokedID, revokedFP} {
		if _, ok := l.World.Peers[p.id]; ok {
			t.Errorf("%s 不应出现在 World.Peers 里", p.id)
		}
	}

	// 证明到期：业务全部拒绝，但对端仍列出，拒绝与撤回通知才送得出去。
	late := f.worldAt(f.now.Add(proofLife))
	noBusiness(t, "证明到期", late)
	if late.ProofSequence != 0 || late.PolicyVersion != 1 {
		t.Errorf("证明到期后: 序号 %d 版本 %d", late.ProofSequence, late.PolicyVersion)
	}
	listed := map[string]bool{}
	for _, id := range ids(late) {
		listed[id] = true
	}
	if !listed[b.id] || !listed[innocent.id] {
		t.Errorf("证明到期后对端 %v：成员仍应列出", ids(late))
	}
	worldConsistent(t, late)
	// 到期前一秒仍可用。
	if l := f.worldAt(f.now.Add(proofLife - time.Second)); l.World.ValidUntil.IsZero() || l.ProofProblem != "" {
		t.Errorf("到期前一秒: %q", l.ProofProblem)
	}
}

// 本机自己被撤销或不在成员名单里：对象都验得过，但业务一律拒绝。
func TestLoadWorldSelfRevokedOrNotMember(t *testing.T) {
	cases := map[string]func(f *syncFixture, b *peerDev) (mem, rev []byte){
		"本机编号在撤销名单上": func(f *syncFixture, b *peerDev) ([]byte, []byte) {
			return f.membership(1, f.self, b), f.revocation(1, []string{f.self.id}, nil)
		},
		"本机证书指纹在撤销名单上": func(f *syncFixture, b *peerDev) ([]byte, []byte) {
			return f.membership(1, f.self, b), f.revocation(1, nil, []string{"fp-" + f.self.id})
		},
		"本机不在成员快照里": func(f *syncFixture, b *peerDev) ([]byte, []byte) {
			return f.membership(1, b), f.revocation(1, nil, nil)
		},
		"成员快照为空": func(f *syncFixture, b *peerDev) ([]byte, []byte) {
			return f.membership(1), f.revocation(1, nil, nil)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSyncFixture(t)
			expired := f.now.Add(proofLife + time.Minute) // 证明已过期，绑定仍有效
			b := f.peer("dev-b", "10.77.0.3")
			s := stateSet{Policy: f.policyM(1, 1, r(f.self.id, b.id, "tcp", 22), r(b.id, f.self.id, "tcp", 22))}
			s.Membership, s.Revocation = build(f, b)
			s.Proof = f.proof(3, s.Policy, s.Membership, s.Revocation, nil)
			f.mustAcceptState(s, b)
			l := f.world()
			noBusiness(t, name, l)
			if l.ProofSequence != 3 || l.PolicyVersion != 1 {
				t.Errorf("证明本身是有效的，应如实报告序号: 序号 %d 版本 %d", l.ProofSequence, l.PolicyVersion)
			}
			// SelfRevoked 与证明是否新鲜无关，grants.Evaluate 不会为它保留上游规则（M2-B 复核，2026-12-10）。
			if !l.World.SelfRevoked {
				t.Error("本机已被撤销或不在成员快照里，World.SelfRevoked 应为真")
			}
			// 证明过期后读本机保存的撤销状态：列出本机的仍判成已撤销。
			if l := f.worldAt(expired); strings.Contains(name, "撤销名单") && !l.World.SelfRevoked {
				t.Error("证明过期后，本机保存的撤销状态仍列出本机，World.SelfRevoked 应为真")
			}
		})
	}
	// 对照：同样的构造、本机是成员且未撤销时是可用的；只是证明过期不算本机已撤销。
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	f.mustAcceptState(f.state(3, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b), b)
	if l := f.world(); l.World.ValidUntil.IsZero() || l.ProofProblem != "" || l.World.SelfRevoked {
		t.Errorf("对照组不可用: %q SelfRevoked=%v", l.ProofProblem, l.World.SelfRevoked)
	}
	if l := f.worldAt(f.now.Add(proofLife + time.Minute)); l.World.SelfRevoked {
		t.Error("只是证明过期，不应判成本机已撤销")
	}
}

// ValidUntil 取“证明截止”与“本机证书截止”两者较早的（POL-05）。
func TestLoadWorldValidUntilIsEarlierOfProofAndCert(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	f.mustAcceptState(f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b), b)
	proofEnd := f.now.Add(proofLife)
	withCertEnd := func(end time.Time) *Loaded {
		t.Helper()
		bd := *f.en.Binding
		bd.NotAfter = end.Unix()
		l, err := LoadWorld(f.dir, &Enrolled{Bootstrap: f.en.Bootstrap, Binding: &bd}, f.now)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, tc := range []struct {
		name    string
		certEnd time.Time
		want    time.Time
	}{
		{"证书晚得多", f.now.Add(24 * time.Hour), proofEnd},
		{"证书晚一秒", proofEnd.Add(time.Second), proofEnd},
		{"同一时刻", proofEnd, proofEnd},
		{"证书早一秒", proofEnd.Add(-time.Second), proofEnd.Add(-time.Second)},
		{"证书三分钟后到期", f.now.Add(3 * time.Minute), f.now.Add(3 * time.Minute)},
	} {
		l := withCertEnd(tc.certEnd)
		if !l.World.ValidUntil.Equal(tc.want) {
			t.Errorf("%s: ValidUntil = %s，预期 %s", tc.name, l.World.ValidUntil, tc.want)
		}
		if l.World.ValidUntil.After(proofEnd) || l.World.ValidUntil.After(tc.certEnd) {
			t.Errorf("%s: ValidUntil 晚于证明或证书的截止", tc.name)
		}
	}
	// 证书已经到期：截止时刻不在将来（业务不放行）。
	if l := withCertEnd(f.now.Add(-time.Minute)); l.World.ValidUntil.After(f.now) {
		t.Errorf("证书已到期，ValidUntil 仍在将来: %s", l.World.ValidUntil)
	}
}

// ---------- Sync 与确认 ----------

type fakeGateway struct {
	resp *control.SyncResponse
	err  error
	got  [][]byte
	acks [][]byte
}

func (g *fakeGateway) SyncAck(_ context.Context, auth, ack []byte) (*control.SyncResponse, error) {
	g.got = append(g.got, auth)
	g.acks = append(g.acks, ack)
	return g.resp, g.err
}

func TestSyncSignsRequestAndAccepts(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	s := f.state(1, 2, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
	gw := &fakeGateway{resp: s.resp(b)}
	ack, err := SignAck(f.self.auth, f.trust.NetworkID, f.self.id, 2, 0, true, "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]byte{nil, ack} {
		if err := Sync(context.Background(), f.dir, f.en, f.self.auth, gw, a, f.now); err != nil {
			t.Fatal(err)
		}
	}
	if l := f.world(); l.PolicyVersion != 2 || l.ProofSequence != 1 || l.World.ValidUntil.IsZero() || !reflect.DeepEqual(ids(l), []string{b.id}) {
		t.Errorf("同步后的状态: %+v", l)
	}
	// 确认原样交给网关；没有确认时不凭空造一份。
	if len(gw.acks) != 2 || gw.acks[0] != nil || !bytes.Equal(gw.acks[1], ack) {
		t.Errorf("交给网关的确认不对")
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
	s := f.state(1, 2, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
	f.mustAcceptState(s, b)
	before := files(t, f.dir)

	boom := errors.New("网关不可达")
	if err := Sync(context.Background(), f.dir, f.en, f.self.auth, &fakeGateway{err: boom}, nil, f.now); !errors.Is(err, boom) {
		t.Errorf("得到 %v", err)
	}
	// 网关可达但给的是回退：错误原样传出。
	lying := &fakeGateway{resp: f.state(1, 1, nil, f.self).resp()}
	if err := Sync(context.Background(), f.dir, f.en, f.self.auth, lying, nil, f.now); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("得到 %v", err)
	}
	// 网关给的证明验不过。
	bad := s
	bad.Proof = flipByte(s.Proof, 1)
	if err := Sync(context.Background(), f.dir, f.en, f.self.auth, &fakeGateway{resp: bad.resp(b)}, nil, f.now); err == nil {
		t.Error("证明验不过的同步没有报错")
	}
	if !reflect.DeepEqual(files(t, f.dir), before) {
		t.Error("失败的同步改动了本机状态")
	}
}

func TestSignAck(t *testing.T) {
	f := newSyncFixture(t)
	resolver := func(id []byte) (core.TrustedKey, bool) {
		return core.TrustedKey{Public: f.self.auth.Public(), Purpose: core.PurposeDeviceAuth}, bytes.Equal(id, f.self.auth.KeyID())
	}
	verify := func(t *testing.T, raw []byte) core.PolicyAck {
		t.Helper()
		var a core.PolicyAck
		if err := core.Verify(raw, f.trust.NetworkID, resolver, &a); err != nil {
			t.Fatalf("确认用本机授权公钥验证不过: %v", err)
		}
		return a
	}

	t.Run("已应用", func(t *testing.T) {
		raw, err := SignAck(f.self.auth, f.trust.NetworkID, f.self.id, 42, 0, true, "", f.now)
		if err != nil {
			t.Fatal(err)
		}
		want := core.PolicyAck{NetworkID: f.trust.NetworkID, DeviceID: f.self.id, PolicyVersion: 42, Applied: true, IssuedAt: f.now.Unix()}
		if got := verify(t, raw); got != want {
			t.Errorf("得到 %+v，预期 %+v", got, want)
		}
		// 是授权密钥签的 policy-ack：别的密钥、别的网络、别的消息类型都验不过。
		other := mustKey(t, core.PurposeDeviceAuth)
		wrongKey := func(id []byte) (core.TrustedKey, bool) {
			return core.TrustedKey{Public: other.Public(), Purpose: core.PurposeDeviceAuth}, true
		}
		var a core.PolicyAck
		if core.Verify(raw, f.trust.NetworkID, wrongKey, &a) == nil {
			t.Error("另一把授权公钥验过了这份确认")
		}
		if core.Verify(raw, "net-ffffffffffffffff", resolver, &a) == nil {
			t.Error("别的网络验过了这份确认")
		}
		var dr core.DeviceRequest
		if core.Verify(raw, f.trust.NetworkID, resolver, &dr) == nil {
			t.Error("确认被当作同步凭据验过了")
		}
	})
	t.Run("撤销名单版本（T07）", func(t *testing.T) {
		raw, err := SignAck(f.self.auth, f.trust.NetworkID, f.self.id, 42, 3, true, "", f.now)
		if err != nil {
			t.Fatal(err)
		}
		if a := verify(t, raw); a.RevocationVersion != 3 || !a.Applied {
			t.Errorf("得到 %+v", a)
		}
		// 未应用时不报撤销名单版本：本机没有按有效状态执行，不能让网站把它算作已确认撤销。
		raw, err = SignAck(f.self.auth, f.trust.NetworkID, f.self.id, 42, 3, false, "状态证明不可用", f.now)
		if err != nil {
			t.Fatal(err)
		}
		if a := verify(t, raw); a.RevocationVersion != 0 {
			t.Errorf("未应用的确认带了撤销名单版本 %d", a.RevocationVersion)
		}
		// 版本为 0 时字段省略：载荷与没有这个字段时逐字节相同（旧网关照样收）。
		zero, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			t.Fatal(err)
		}
		type oldAck struct {
			NetworkID     string `cbor:"1,keyasint"`
			DeviceID      string `cbor:"2,keyasint"`
			PolicyVersion uint64 `cbor:"3,keyasint"`
			Applied       bool   `cbor:"4,keyasint"`
			Reason        string `cbor:"5,keyasint"`
			IssuedAt      int64  `cbor:"6,keyasint"`
		}
		a, _ := zero.Marshal(core.PolicyAck{NetworkID: "n", DeviceID: "d", PolicyVersion: 1, Applied: true, IssuedAt: 5})
		b, _ := zero.Marshal(oldAck{NetworkID: "n", DeviceID: "d", PolicyVersion: 1, Applied: true, IssuedAt: 5})
		if !bytes.Equal(a, b) {
			t.Error("撤销名单版本为 0 时编码与原先不同")
		}
	})
	t.Run("未应用并带原因", func(t *testing.T) {
		raw, err := SignAck(f.self.auth, f.trust.NetworkID, f.self.id, 7, 0, false, "下发规则失败", f.now)
		if err != nil {
			t.Fatal(err)
		}
		if a := verify(t, raw); a.Applied || a.Reason != "下发规则失败" || a.PolicyVersion != 7 {
			t.Errorf("得到 %+v", a)
		}
	})
	t.Run("过长的原因被截短（ASCII）", func(t *testing.T) {
		long := strings.Repeat("x", 1000)
		raw, err := SignAck(f.self.auth, f.trust.NetworkID, f.self.id, 7, 0, false, long, f.now)
		if err != nil {
			t.Fatal(err)
		}
		if a := verify(t, raw); len(a.Reason) != 200 || !strings.HasPrefix(long, a.Reason) {
			t.Errorf("原因长度 %d", len(a.Reason))
		}
	})
	t.Run("过长的中文原因截短后仍是可验证的确认", func(t *testing.T) {
		// 错误信息是中文的（每字 3 字节）：按字节截到 200 会落在一个字的中间。
		// 截短后的确认必须仍能被网关解出来，否则“未生效”的原因越长越报不上去。
		long := strings.Repeat("规则下发失败；", 40)
		raw, err := SignAck(f.self.auth, f.trust.NetworkID, f.self.id, 7, 0, false, long, f.now)
		if err != nil {
			t.Fatalf("签署: %v", err)
		}
		a := verify(t, raw)
		if a.Applied || a.PolicyVersion != 7 || len(a.Reason) == 0 || len(a.Reason) > 200 {
			t.Errorf("得到 %+v", a)
		}
		if !utf8.ValidString(a.Reason) {
			t.Errorf("截短后的原因不是合法的 UTF-8: %q", a.Reason)
		}
	})
	t.Run("只能用授权密钥签", func(t *testing.T) {
		for _, p := range []core.Purpose{core.PurposeDeviceAudit, core.PurposePolicy, core.PurposeIdentityIssue, core.PurposeFreshness} {
			if raw, err := SignAck(mustKey(t, p), f.trust.NetworkID, f.self.id, 1, 0, true, "", f.now); err == nil || raw != nil {
				t.Errorf("%s 用途的密钥签出了确认", p)
			}
		}
	})
}

// 导出（qiaoctl export-state）：本机最近接受的一组状态与见过的绑定，签发端核对时能验过；没有任何密钥文件。
func TestExportState(t *testing.T) {
	f := newSyncFixture(t)
	if _, err := ExportState(f.dir, &f.trust, f.now); err == nil {
		t.Error("未入网时导出了状态")
	}
	if err := os.WriteFile(filepath.Join(f.dir, fileBinding), f.self.raw, 0o600); err != nil {
		t.Fatal(err)
	}
	b := f.peer("dev-b", "10.77.0.3")
	s := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22)}, f.self, b)
	f.mustAcceptState(s, b)
	if err := os.WriteFile(filepath.Join(f.dir, fileAuth), []byte("secret-key-material"), 0o600); err != nil {
		t.Fatal(err)
	}
	x, err := ExportState(f.dir, &f.trust, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(x.Proof, s.Proof) || !bytes.Equal(x.Policy, s.Policy) || !bytes.Equal(x.Membership, s.Membership) || !bytes.Equal(x.Revocation, s.Revocation) {
		t.Error("导出的不是本机接受的那组状态")
	}
	if len(x.Bindings) < 1 || !bytes.Equal(x.Bindings[0], f.self.raw) {
		t.Errorf("导出的绑定: %d 份", len(x.Bindings))
	}
	data, _ := json.Marshal(x)
	if bytes.Contains(data, []byte("secret-key-material")) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString([]byte("secret-key-material")))) {
		t.Error("导出里有密钥文件的内容")
	}
}

// 网关处于恢复模式（ADR 0020）：应答里只有恢复标志。本机什么都不改，对端不清空；
// 应答里即使另带了与本机相同的一组状态而没有对端，也一样不用（否则已有业务会断到签名器下次推送）。
func TestAcceptIgnoresRecoveringGateway(t *testing.T) {
	f := newSyncFixture(t)
	b := f.peer("dev-b", "10.77.0.3")
	s1 := f.state(1, 1, []core.Rule{r(f.self.id, b.id, "tcp", 22), r(b.id, f.self.id, "tcp", 22)}, f.self, b)
	f.mustAcceptState(s1, b)
	before := files(t, f.dir)
	same := s1.resp()
	same.Recovering = true
	for name, resp := range map[string]*control.SyncResponse{
		"只有标志": {Recovering: true, Peers: [][]byte{}},
		"标志加同一组状态、没有对端": same,
	} {
		if err := Accept(f.dir, f.en, resp, f.now); !errors.Is(err, ErrGatewayRecovering) {
			t.Errorf("%s: 得到 %v，预期 ErrGatewayRecovering", name, err)
		}
		if !reflect.DeepEqual(files(t, f.dir), before) {
			t.Errorf("%s: 改动了本机状态", name)
		}
	}
	if l := f.world(); len(l.Peers) != 1 {
		t.Errorf("恢复模式期间对端被清空：剩 %d 个", len(l.Peers))
	}
}

package freshness

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
)

const (
	netID = "net-test-1"
	gen   = 1
	devA  = "dev-a"
)

type fixture struct {
	t        *testing.T
	polKey   *keystore.Key
	freshKey *keystore.Key
	keys     core.KeyResolver
	now      time.Time
	auth     *Authority
	// 按版本保存的原始对象；view 是 devA 的策略视图（端点只收它，ADR 0026）
	pol, mem, rev, view map[uint64][]byte
}

func mustKey(t *testing.T, p core.Purpose) *keystore.Key {
	t.Helper()
	k, err := keystore.Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func resolverOf(ks ...*keystore.Key) core.KeyResolver {
	return func(id []byte) (core.TrustedKey, bool) {
		for _, k := range ks {
			if bytes.Equal(id, k.KeyID()) {
				return core.TrustedKey{Public: k.Public(), Purpose: k.Purpose()}, true
			}
		}
		return core.TrustedKey{}, false
	}
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, polKey: mustKey(t, core.PurposePolicy), freshKey: mustKey(t, core.PurposeFreshness),
		now: time.Unix(1_800_000_000, 0), pol: map[uint64][]byte{}, mem: map[uint64][]byte{}, rev: map[uint64][]byte{}, view: map[uint64][]byte{}}
	f.keys = resolverOf(f.polKey, f.freshKey)
	a, err := NewAuthority(netID, gen, f.freshKey, f.keys, func() time.Time { return f.now }, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.auth = a
	return f
}

func (f *fixture) hdr(v uint64, parent []byte) core.StateHeader {
	return core.StateHeader{NetworkID: netID, Generation: gen, Version: v, ParentDigest: parent, IssuedAt: f.now.Unix()}
}

func parentOf(m map[uint64][]byte, v uint64) []byte {
	if raw, ok := m[v-1]; ok {
		d := core.Digest(raw)
		return d[:]
	}
	return nil
}

// build 生成第 v 版的三份内容对象（各自接在 v-1 版之后）。
func (f *fixture) build(v uint64) {
	f.t.Helper()
	sign := func(p core.Payload) []byte {
		raw, err := core.Sign(f.polKey, p)
		if err != nil {
			f.t.Fatal(err)
		}
		return raw
	}
	full := core.PolicySnapshot{StateHeader: f.hdr(v, parentOf(f.pol, v)), MembershipVersion: v,
		Rules: []core.Rule{{RuleID: fmt.Sprintf("r%d", v), GrantGeneration: v, SrcDeviceID: devA, DstDeviceID: "dev-b", Proto: "tcp", DstPort: 22},
			{RuleID: fmt.Sprintf("x%d", v), GrantGeneration: v, SrcDeviceID: "dev-c", DstDeviceID: "dev-d", Proto: "tcp", DstPort: 22}}}
	f.pol[v] = sign(full)
	f.view[v] = sign(core.NewPolicyView(&full, f.pol[v], devA))
	f.mem[v] = sign(core.MembershipSnapshot{StateHeader: f.hdr(v, parentOf(f.mem, v)),
		Members: []core.MemberRef{{DeviceID: devA, BindingDigest: bytes.Repeat([]byte{byte(v)}, 32)}}})
	f.rev[v] = sign(core.RevocationState{StateHeader: f.hdr(v, parentOf(f.rev, v)), RevokedDeviceIDs: []string{fmt.Sprintf("gone-%d", v)}})
}

func (f *fixture) commitAndIssue(v uint64) []byte {
	f.t.Helper()
	if err := f.auth.Commit(f.pol[v], f.mem[v], f.rev[v]); err != nil {
		f.t.Fatalf("提交第 %d 版: %v", v, err)
	}
	p, err := f.auth.IssueView(devA, f.view[v], 0)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fixture) verifier(hw HighWater) *Verifier {
	v, err := NewVerifier(Config{NetworkID: netID, Generation: gen, DeviceID: devA, Keys: f.keys, Now: func() time.Time { return f.now }}, hw)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func TestAcceptAndExpire(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	p1 := f.commitAndIssue(1)
	v := f.verifier(HighWater{})
	st, err := v.Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]})
	if err != nil {
		t.Fatal(err)
	}
	if got := st.ValidUntil.Sub(f.now); got != DefaultMaxProofLifetime {
		t.Errorf("有效期 %v，应为 %v", got, DefaultMaxProofLifetime)
	}
	if len(st.Policy.Rules) != 1 || st.Policy.Rules[0].DstPort != 22 {
		t.Errorf("策略内容不符: %+v", st.Policy)
	}
	// 同一份证明在有效期内可重复接受（重启后重新载入）。
	if _, err := v.Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]}); err != nil {
		t.Errorf("重复提交同一组: %v", err)
	}
	// 到期那一刻起拒绝（T22：撤销不能被无限延长）。
	f.now = f.now.Add(DefaultMaxProofLifetime)
	if _, err := v.Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]}); !errors.Is(err, ErrExpired) {
		t.Errorf("到期后: %v", err)
	}
}

// POL-07 的组合穷举：三份内容各取第 1 或第 2 版（8 种）× 证明绑定第 1 或第 2 版（2 种）
// × 端点已见高水位为第 1 或第 2 版（2 种）= 32 种。只有“三份内容都等于证明所绑定的版本，
// 且该版本不低于已见高水位”的 3 种被接受，其余 29 种必须拒绝。
func TestBundleCombinationsExhaustive(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	f.build(2)
	proof := map[uint64][]byte{1: f.commitAndIssue(1)}
	proof[2] = f.commitAndIssue(2)

	// 预先得到两种高水位。
	hw := map[uint64]HighWater{}
	v := f.verifier(HighWater{})
	if _, err := v.Accept(Bundle{proof[1], f.view[1], f.mem[1], f.rev[1]}); err != nil {
		t.Fatal(err)
	}
	hw[1] = v.HighWater()
	if _, err := v.Accept(Bundle{proof[2], f.view[2], f.mem[2], f.rev[2]}); err != nil {
		t.Fatal(err)
	}
	hw[2] = v.HighWater()

	accepted, rejected := 0, 0
	for _, pv := range []uint64{1, 2} {
		for _, mv := range []uint64{1, 2} {
			for _, rv := range []uint64{1, 2} {
				for _, proofV := range []uint64{1, 2} {
					for _, seen := range []uint64{1, 2} {
						want := pv == proofV && mv == proofV && rv == proofV && proofV >= seen
						_, err := f.verifier(hw[seen]).Accept(Bundle{proof[proofV], f.view[pv], f.mem[mv], f.rev[rv]})
						if (err == nil) != want {
							t.Errorf("策略v%d 成员v%d 撤销v%d 证明v%d 已见v%d: 预期接受=%v，得到 %v", pv, mv, rv, proofV, seen, want, err)
						}
						if err == nil {
							accepted++
						} else {
							rejected++
						}
					}
				}
			}
		}
	}
	if accepted != 3 || rejected != 29 {
		t.Errorf("接受 %d、拒绝 %d，应为 3 与 29", accepted, rejected)
	}
}

// 发布阻断项“可用新证明激活旧权限”：新证明配旧策略必须拒绝，且高水位不变。
func TestNewProofCannotActivateOldPolicy(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	f.build(2)
	p1 := f.commitAndIssue(1)
	p2 := f.commitAndIssue(2)
	v := f.verifier(HighWater{})
	if _, err := v.Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]}); err != nil {
		t.Fatal(err)
	}
	before := v.HighWater()
	if _, err := v.Accept(Bundle{p2, f.view[1], f.mem[2], f.rev[2]}); !errors.Is(err, ErrMismatch) {
		t.Errorf("新证明 + 旧策略: %v", err)
	}
	if _, err := v.Accept(Bundle{p2, f.view[2], f.mem[2], f.rev[1]}); !errors.Is(err, ErrMismatch) {
		t.Errorf("新证明 + 旧撤销表: %v", err)
	}
	if _, err := v.Accept(Bundle{p2, f.view[2], f.mem[2], nil}); !errors.Is(err, ErrMismatch) {
		t.Errorf("缺撤销表: %v", err)
	}
	if v.HighWater() != before {
		t.Error("失败的提交改变了高水位")
	}
	// 升到第 2 版后，旧的整组（证明仍在有效期内）也不再接受。
	if _, err := v.Accept(Bundle{p2, f.view[2], f.mem[2], f.rev[2]}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]}); !errors.Is(err, ErrRollback) {
		t.Errorf("回放旧的整组: %v", err)
	}
}

func TestProofFieldChecks(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	if err := f.auth.Commit(f.pol[1], f.mem[1], f.rev[1]); err != nil {
		t.Fatal(err)
	}
	b := func(p []byte) Bundle { return Bundle{p, f.view[1], f.mem[1], f.rev[1]} }
	mk := func(mut func(*core.FreshnessProof)) []byte {
		var p core.FreshnessProof
		raw, _ := f.auth.IssueView(devA, f.view[1], 0)
		if err := core.Verify(raw, netID, f.keys, &p); err != nil {
			t.Fatal(err)
		}
		mut(&p)
		out, err := core.Sign(f.freshKey, p)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	cases := []struct {
		name string
		mut  func(*core.FreshnessProof)
		want error
	}{
		{"别的端点的证明", func(p *core.FreshnessProof) { p.Scope = "dev-b" }, ErrWrongScope},
		{"全网证明", func(p *core.FreshnessProof) { p.Scope = "*" }, ErrWrongScope},
		{"世代不符", func(p *core.FreshnessProof) { p.Generation = 2 }, ErrWrongGeneration},
		{"签发时间在未来", func(p *core.FreshnessProof) { p.IssuedAt += 3600; p.ExpiresAt += 3600 }, ErrNotYetValid},
		{"有效期超上限", func(p *core.FreshnessProof) { p.ExpiresAt = p.IssuedAt + 24*3600 }, ErrLifetime},
		{"已过期", func(p *core.FreshnessProof) { p.IssuedAt -= 3600; p.ExpiresAt = p.IssuedAt + 60 }, ErrExpired},
		{"摘要被换", func(p *core.FreshnessProof) { p.Policy.Digest = bytes.Repeat([]byte{9}, 32) }, ErrMismatch},
	}
	for _, c := range cases {
		if _, err := f.verifier(HighWater{}).Accept(b(mk(c.mut))); !errors.Is(err, c.want) {
			t.Errorf("%s: 得到 %v", c.name, err)
		}
	}
	// 策略密钥签的“状态证明”不被接受：签名器用途独立（POL-05）。
	var p core.FreshnessProof
	raw, _ := f.auth.IssueView(devA, f.view[1], 0)
	core.Verify(raw, netID, f.keys, &p)
	if _, err := core.Sign(f.polKey, p); !errors.Is(err, core.ErrSignerNotAllowed) {
		t.Errorf("策略密钥签状态证明: %v", err)
	}
}

// 同一版本出现两份不同内容：隔离，此后一律拒绝，直到人工处理。
func TestEquivocationQuarantines(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	p1 := f.commitAndIssue(1)
	v := f.verifier(HighWater{})
	if _, err := v.Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]}); err != nil {
		t.Fatal(err)
	}
	// 另一个签名器实例对“同为第 1 版但内容不同”的策略签发证明（模拟签名方被迫出两份）。
	g := newFixture(t)
	g.polKey, g.freshKey, g.keys = f.polKey, f.freshKey, f.keys
	g.auth, _ = NewAuthority(netID, gen, f.freshKey, f.keys, func() time.Time { return f.now }, 0)
	g.build(1)
	altFull := core.PolicySnapshot{StateHeader: g.hdr(1, nil), MembershipVersion: 1,
		Rules: []core.Rule{{RuleID: "evil", SrcDeviceID: "dev-x", DstDeviceID: devA, Proto: "tcp", DstPort: 22}}}
	alt, _ := core.Sign(f.polKey, altFull)
	altView, _ := core.Sign(f.polKey, core.NewPolicyView(&altFull, alt, devA))
	if err := g.auth.Commit(alt, f.mem[1], f.rev[1]); err != nil {
		t.Fatal(err)
	}
	p1b, err := g.auth.IssueView(devA, altView, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Accept(Bundle{p1b, altView, f.mem[1], f.rev[1]}); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("同版本不同内容: %v", err)
	}
	if !v.HighWater().Quarantined {
		t.Error("未置隔离标志")
	}
	if _, err := v.Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]}); !errors.Is(err, ErrQuarantined) {
		t.Errorf("隔离后仍接受原状态: %v", err)
	}
	// 隔离标志随高水位持久化，重启后仍然有效。
	if _, err := f.verifier(v.HighWater()).Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]}); !errors.Is(err, ErrQuarantined) {
		t.Errorf("重启后隔离失效: %v", err)
	}
}

func TestAuthorityOnlySignsVerifiedCommittedState(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	f.build(2)
	if _, err := f.auth.Issue(0); !errors.Is(err, ErrNothingCommitted) {
		t.Errorf("未提交即签发: %v", err)
	}
	// 未受信密钥签的策略不能提交。
	rogue := mustKey(t, core.PurposePolicy)
	bad, _ := core.Sign(rogue, core.PolicySnapshot{StateHeader: f.hdr(1, nil), MembershipVersion: 1})
	if err := f.auth.Commit(bad, f.mem[1], f.rev[1]); !errors.Is(err, core.ErrUnknownKey) {
		t.Errorf("未受信密钥的策略: %v", err)
	}
	// 策略与成员版本不匹配不能提交。
	if err := f.auth.Commit(f.pol[2], f.mem[1], f.rev[1]); !errors.Is(err, ErrInconsistent) {
		t.Errorf("版本不匹配: %v", err)
	}
	if f.auth.Sequence() != 0 {
		t.Error("失败的提交推进了序号")
	}
	if err := f.auth.Commit(f.pol[1], f.mem[1], f.rev[1]); err != nil {
		t.Fatal(err)
	}
	// 重复提交同一状态不推进序号。
	f.auth.Commit(f.pol[1], f.mem[1], f.rev[1])
	if f.auth.Sequence() != 1 {
		t.Errorf("序号 %d，应为 1", f.auth.Sequence())
	}
	if err := f.auth.Commit(f.pol[2], f.mem[2], f.rev[2]); err != nil {
		t.Fatal(err)
	}
	// 回退到第 1 版被拒。
	if err := f.auth.Commit(f.pol[1], f.mem[1], f.rev[1]); !errors.Is(err, ErrRollback) {
		t.Errorf("回退: %v", err)
	}
	// 跳过父摘要链的第 3 版被拒。
	orphan, _ := core.Sign(f.polKey, core.PolicySnapshot{StateHeader: f.hdr(3, bytes.Repeat([]byte{7}, 32)), MembershipVersion: 2})
	if err := f.auth.Commit(orphan, f.mem[2], f.rev[2]); !errors.Is(err, ErrBrokenChain) {
		t.Errorf("断链: %v", err)
	}
	// 请求超长有效期被压到上限。
	raw, _ := f.auth.Issue(24 * time.Hour)
	var p core.FreshnessProof
	if err := core.Verify(raw, netID, f.keys, &p); err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(p.ExpiresAt-p.IssuedAt) * time.Second; got != DefaultMaxProofLifetime {
		t.Errorf("有效期 %v", got)
	}
	// freshness 以外用途的密钥不能当签名器。
	if _, err := NewAuthority(netID, gen, f.polKey, f.keys, nil, 0); err == nil {
		t.Error("策略密钥被接受为状态签名器")
	}
}

// 按设备的视图与证明（POL-07、ADR 0026）：端点只接受适用于本机的证明与本机的视图；
// 签名器只为与已提交全量策略重算一致的视图签证明；网关模式只接受全网证明与全量策略。
func TestPerDeviceViews(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	p1 := f.commitAndIssue(1)
	full := func(v uint64) *core.PolicySnapshot {
		var p core.PolicySnapshot
		if err := core.Verify(f.pol[v], netID, f.keys, &p); err != nil {
			t.Fatal(err)
		}
		return &p
	}
	signView := func(v core.PolicyView) []byte {
		raw, err := core.Sign(f.polKey, v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	viewB := signView(core.NewPolicyView(full(1), f.pol[1], "dev-b"))

	// 端点 devA 拿到的视图只含与它有关的规则。
	st, err := f.verifier(HighWater{}).Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]})
	if err != nil {
		t.Fatal(err)
	}
	if st.View == nil || st.View.DeviceID != devA || len(st.Policy.Rules) != 1 || st.Policy.Rules[0].RuleID != "r1" || st.Policy.Version != 1 {
		t.Fatalf("devA 的视图不对：%+v", st.Policy)
	}
	if d := core.Digest(f.pol[1]); !bytes.Equal(st.View.PolicyDigest, d[:]) {
		t.Error("视图没有指向全量策略的摘要")
	}

	// 签名器：视图与参数里的设备不符、规则多或少、全量摘要不对、非策略密钥签的，都拒签。
	if _, err := f.auth.IssueView(devA, viewB, 0); !errors.Is(err, ErrViewMismatch) {
		t.Errorf("拿 dev-b 的视图给 devA 签: %v", err)
	}
	more := core.NewPolicyView(full(1), f.pol[1], devA)
	more.Rules = full(1).Rules
	fewer := core.NewPolicyView(full(1), f.pol[1], devA)
	fewer.Rules = nil
	wrongBase := core.NewPolicyView(full(1), f.pol[1], devA)
	wrongBase.PolicyDigest = bytes.Repeat([]byte{7}, 32)
	for name, v := range map[string]core.PolicyView{"多一条规则": more, "少一条规则": fewer, "全量摘要不符": wrongBase} {
		if _, err := f.auth.IssueView(devA, signView(v), 0); !errors.Is(err, ErrViewMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	rogue := mustKey(t, core.PurposePolicy)
	forged, _ := core.Sign(rogue, core.NewPolicyView(full(1), f.pol[1], devA))
	if _, err := f.auth.IssueView(devA, forged, 0); !errors.Is(err, core.ErrUnknownKey) {
		t.Errorf("未受信密钥签的视图: %v", err)
	}
	if _, err := f.auth.IssueView(devA, f.pol[1], 0); err == nil {
		t.Error("把全量策略当视图签了证明")
	}
	if _, err := f.auth.IssueView(core.AnyDevice, f.view[1], 0); !errors.Is(err, ErrWrongScope) {
		t.Errorf("为 * 签视图证明: %v", err)
	}

	// 端点：别的设备的证明与视图、全网证明加全量策略、自己的证明配全量策略或别人的视图，都拒绝。
	pB, err := f.auth.IssueView("dev-b", viewB, 0)
	if err != nil {
		t.Fatal(err)
	}
	pAll, err := f.auth.Issue(0)
	if err != nil {
		t.Fatal(err)
	}
	forge := func(policy []byte) []byte { // 本机范围、却绑定另一份策略对象的证明（签名器不会签，这里直接用状态签名密钥造）
		var p core.FreshnessProof
		core.Verify(p1, netID, f.keys, &p)
		p.Policy = core.ContentRef{Version: 1, Digest: digestOf(policy)}
		raw, err := core.Sign(f.freshKey, p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	v := f.verifier(HighWater{})
	for name, b := range map[string]Bundle{
		"dev-b 的证明与视图":    {pB, viewB, f.mem[1], f.rev[1]},
		"全网证明与全量策略":       {pAll, f.pol[1], f.mem[1], f.rev[1]},
		"本机证明配全量策略":       {forge(f.pol[1]), f.pol[1], f.mem[1], f.rev[1]},
		"本机证明配 dev-b 的视图": {forge(viewB), viewB, f.mem[1], f.rev[1]},
	} {
		if _, err := v.Accept(b); err == nil {
			t.Errorf("%s：应拒绝", name)
		}
	}
	if v.HighWater() != (HighWater{}) {
		t.Error("失败的校验改变了高水位")
	}

	// 网关（全网模式）：只接受全网证明与全量策略。
	gw, err := NewVerifier(Config{NetworkID: netID, Generation: gen, DeviceID: core.AnyDevice, Keys: f.keys, Now: func() time.Time { return f.now }}, HighWater{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]}); !errors.Is(err, ErrWrongScope) {
		t.Errorf("网关收到按设备的证明: %v", err)
	}
	if st, err := gw.Accept(Bundle{pAll, f.pol[1], f.mem[1], f.rev[1]}); err != nil || st.View != nil || len(st.Policy.Rules) != 2 {
		t.Errorf("网关收全网状态: %v", err)
	}

	// 签名器重启后、再次提交之前，没有全量内容可供重算，不签视图证明。
	g, _ := NewAuthority(netID, gen, f.freshKey, f.keys, func() time.Time { return f.now }, 0)
	if err := g.Restore(f.auth.Saved()); err != nil {
		t.Fatal(err)
	}
	if _, err := g.IssueView(devA, f.view[1], 0); !errors.Is(err, ErrNothingCommitted) {
		t.Errorf("恢复后未提交即签视图证明: %v", err)
	}
	if err := g.Commit(f.pol[1], f.mem[1], f.rev[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := g.IssueView(devA, f.view[1], 0); err != nil {
		t.Errorf("同一状态再次提交后: %v", err)
	}
}

// Memo（网关核对一组视图时用）：同样的字节只验一次，结果与不用 Memo 时相同；不同的字节照验；
// 验不过的不记下；命中之后，版本、摘要与到期的核对照做。
func TestMemo(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	p1 := f.commitAndIssue(1)
	memo := NewMemo()
	withMemo := func() *Verifier {
		v, err := NewVerifier(Config{NetworkID: netID, Generation: gen, DeviceID: devA, Keys: f.keys, Now: func() time.Time { return f.now }, Memo: memo}, HighWater{})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	want, err := f.verifier(HighWater{}).Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		got, err := withMemo().Accept(Bundle{p1, f.view[1], f.mem[1], f.rev[1]})
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("第 %d 次：%v，结果与不用 Memo 时不同：%+v", i+1, err, got)
		}
	}
	if len(memo.m) != 3 {
		t.Fatalf("Memo 里有 %d 份，应为视图、成员、撤销各一份", len(memo.m))
	}

	// 改过一个字节的成员快照：不是同样的字节，照验，验不过；验不过的不记下，再来一次同样拒绝。
	bad := bytes.Clone(f.mem[1])
	bad[len(bad)-1] ^= 1
	for range 2 {
		if _, err := withMemo().Accept(Bundle{p1, f.view[1], bad, f.rev[1]}); err == nil {
			t.Fatal("改过的成员快照被接受")
		}
	}
	if len(memo.m) != 3 {
		t.Errorf("验不过的对象记进了 Memo：%d 份", len(memo.m))
	}

	// 命中之后照样核对它是不是证明绑定的那一份：第 2 版的证明配 Memo 里第 1 版的成员快照，拒绝。
	f.build(2)
	p2 := f.commitAndIssue(2)
	if _, err := withMemo().Accept(Bundle{p2, f.view[2], f.mem[1], f.rev[2]}); !errors.Is(err, ErrMismatch) {
		t.Errorf("第 2 版的证明配第 1 版的成员快照：%v", err)
	}
	if _, err := withMemo().Accept(Bundle{p2, f.view[2], f.mem[2], f.rev[2]}); err != nil {
		t.Errorf("第 2 版整组：%v", err)
	}
	// 到期照判。
	f.now = f.now.Add(DefaultMaxProofLifetime)
	if _, err := withMemo().Accept(Bundle{p2, f.view[2], f.mem[2], f.rev[2]}); !errors.Is(err, ErrExpired) {
		t.Errorf("到期后：%v", err)
	}
}

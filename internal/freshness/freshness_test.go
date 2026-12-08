package freshness

import (
	"bytes"
	"errors"
	"fmt"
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
	// 按版本保存的原始对象
	pol, mem, rev map[uint64][]byte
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
		now: time.Unix(1_800_000_000, 0), pol: map[uint64][]byte{}, mem: map[uint64][]byte{}, rev: map[uint64][]byte{}}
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
	f.pol[v] = sign(core.PolicySnapshot{StateHeader: f.hdr(v, parentOf(f.pol, v)), MembershipVersion: v,
		Rules: []core.Rule{{RuleID: fmt.Sprintf("r%d", v), GrantGeneration: v, SrcDeviceID: devA, DstDeviceID: "dev-b", Proto: "tcp", DstPort: 22}}})
	f.mem[v] = sign(core.MembershipSnapshot{StateHeader: f.hdr(v, parentOf(f.mem, v)),
		Members: []core.MemberRef{{DeviceID: devA, BindingDigest: bytes.Repeat([]byte{byte(v)}, 32)}}})
	f.rev[v] = sign(core.RevocationState{StateHeader: f.hdr(v, parentOf(f.rev, v)), RevokedDeviceIDs: []string{fmt.Sprintf("gone-%d", v)}})
}

func (f *fixture) commitAndIssue(v uint64) []byte {
	f.t.Helper()
	if err := f.auth.Commit(f.pol[v], f.mem[v], f.rev[v]); err != nil {
		f.t.Fatalf("提交第 %d 版: %v", v, err)
	}
	p, err := f.auth.Issue(devA, 0)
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
	st, err := v.Accept(Bundle{p1, f.pol[1], f.mem[1], f.rev[1]})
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
	if _, err := v.Accept(Bundle{p1, f.pol[1], f.mem[1], f.rev[1]}); err != nil {
		t.Errorf("重复提交同一组: %v", err)
	}
	// 到期那一刻起拒绝（T22：撤销不能被无限延长）。
	f.now = f.now.Add(DefaultMaxProofLifetime)
	if _, err := v.Accept(Bundle{p1, f.pol[1], f.mem[1], f.rev[1]}); !errors.Is(err, ErrExpired) {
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
	if _, err := v.Accept(Bundle{proof[1], f.pol[1], f.mem[1], f.rev[1]}); err != nil {
		t.Fatal(err)
	}
	hw[1] = v.HighWater()
	if _, err := v.Accept(Bundle{proof[2], f.pol[2], f.mem[2], f.rev[2]}); err != nil {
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
						_, err := f.verifier(hw[seen]).Accept(Bundle{proof[proofV], f.pol[pv], f.mem[mv], f.rev[rv]})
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
	if _, err := v.Accept(Bundle{p1, f.pol[1], f.mem[1], f.rev[1]}); err != nil {
		t.Fatal(err)
	}
	before := v.HighWater()
	if _, err := v.Accept(Bundle{p2, f.pol[1], f.mem[2], f.rev[2]}); !errors.Is(err, ErrMismatch) {
		t.Errorf("新证明 + 旧策略: %v", err)
	}
	if _, err := v.Accept(Bundle{p2, f.pol[2], f.mem[2], f.rev[1]}); !errors.Is(err, ErrMismatch) {
		t.Errorf("新证明 + 旧撤销表: %v", err)
	}
	if _, err := v.Accept(Bundle{p2, f.pol[2], f.mem[2], nil}); !errors.Is(err, ErrMismatch) {
		t.Errorf("缺撤销表: %v", err)
	}
	if v.HighWater() != before {
		t.Error("失败的提交改变了高水位")
	}
	// 升到第 2 版后，旧的整组（证明仍在有效期内）也不再接受。
	if _, err := v.Accept(Bundle{p2, f.pol[2], f.mem[2], f.rev[2]}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Accept(Bundle{p1, f.pol[1], f.mem[1], f.rev[1]}); !errors.Is(err, ErrRollback) {
		t.Errorf("回放旧的整组: %v", err)
	}
}

func TestProofFieldChecks(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	if err := f.auth.Commit(f.pol[1], f.mem[1], f.rev[1]); err != nil {
		t.Fatal(err)
	}
	b := func(p []byte) Bundle { return Bundle{p, f.pol[1], f.mem[1], f.rev[1]} }
	mk := func(mut func(*core.FreshnessProof)) []byte {
		var p core.FreshnessProof
		raw, _ := f.auth.Issue(devA, 0)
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
	// 全网批次证明可用。
	if _, err := f.verifier(HighWater{}).Accept(b(mk(func(p *core.FreshnessProof) { p.Scope = "*" }))); err != nil {
		t.Errorf("全网批次: %v", err)
	}
	// 策略密钥签的“状态证明”不被接受：签名器用途独立（POL-05）。
	var p core.FreshnessProof
	raw, _ := f.auth.Issue(devA, 0)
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
	if _, err := v.Accept(Bundle{p1, f.pol[1], f.mem[1], f.rev[1]}); err != nil {
		t.Fatal(err)
	}
	// 另一个签名器实例对“同为第 1 版但内容不同”的策略签发证明（模拟签名方被迫出两份）。
	g := newFixture(t)
	g.polKey, g.freshKey, g.keys = f.polKey, f.freshKey, f.keys
	g.auth, _ = NewAuthority(netID, gen, f.freshKey, f.keys, func() time.Time { return f.now }, 0)
	g.build(1)
	alt, _ := core.Sign(f.polKey, core.PolicySnapshot{StateHeader: g.hdr(1, nil), MembershipVersion: 1,
		Rules: []core.Rule{{RuleID: "evil", SrcDeviceID: "dev-x", DstDeviceID: devA, Proto: "tcp", DstPort: 22}}})
	if err := g.auth.Commit(alt, f.mem[1], f.rev[1]); err != nil {
		t.Fatal(err)
	}
	p1b, _ := g.auth.Issue(devA, 0)
	if _, err := v.Accept(Bundle{p1b, alt, f.mem[1], f.rev[1]}); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("同版本不同内容: %v", err)
	}
	if !v.HighWater().Quarantined {
		t.Error("未置隔离标志")
	}
	if _, err := v.Accept(Bundle{p1, f.pol[1], f.mem[1], f.rev[1]}); !errors.Is(err, ErrQuarantined) {
		t.Errorf("隔离后仍接受原状态: %v", err)
	}
	// 隔离标志随高水位持久化，重启后仍然有效。
	if _, err := f.verifier(v.HighWater()).Accept(Bundle{p1, f.pol[1], f.mem[1], f.rev[1]}); !errors.Is(err, ErrQuarantined) {
		t.Errorf("重启后隔离失效: %v", err)
	}
}

func TestAuthorityOnlySignsVerifiedCommittedState(t *testing.T) {
	f := newFixture(t)
	f.build(1)
	f.build(2)
	if _, err := f.auth.Issue(devA, 0); !errors.Is(err, ErrNothingCommitted) {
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
	raw, _ := f.auth.Issue(devA, 24*time.Hour)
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

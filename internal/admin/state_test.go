package admin_test

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// 权威状态的三份签名对象与状态签名器（internal/admin/state.go；POL-03、POL-05、POL-07、UX-06、T30）。

// approve 批准一台新设备并返回签发结果（含绑定原文）。
func (f *fixture) approve(name, ip string) *admin.Issued {
	f.t.Helper()
	return f.approveOn(f.adm, name, ip)
}

// approveOn 在给定的签发端上批准一台新设备。
func (f *fixture) approveOn(adm *admin.Admin, name, ip string) *admin.Issued {
	f.t.Helper()
	auth, err := keystore.Generate(core.PurposeDeviceAuth)
	if err != nil {
		f.t.Fatal(err)
	}
	audit, err := keystore.Generate(core.PurposeDeviceAudit)
	if err != nil {
		f.t.Fatal(err)
	}
	tun, err := keystore.GenerateTunnel()
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := core.Sign(auth, core.EnrollmentRequest{NetworkID: adm.Trust.NetworkID, Challenge: core.EnrollChallenge("invite-" + name + ip),
		RequestedName: name, TunnelPublicKey: tun.Public(), AuthPublicKey: auth.Public(), AuditPublicKey: audit.Public(), CreatedAt: f.now.Unix()})
	if err != nil {
		f.t.Fatal(err)
	}
	iss, err := adm.Approve(ctx, raw, ip, core.KeyFingerprint(auth.Public()))
	if err != nil {
		f.t.Fatalf("批准 %s: %v", name, err)
	}
	return iss
}

// objects 是验过签的当前三份对象及其原文。
type objects struct {
	raw *admin.State
	pol core.PolicySnapshot
	mem core.MembershipSnapshot
	rev core.RevocationState
}

func (f *fixture) state() *objects {
	f.t.Helper()
	st, err := f.adm.CurrentState(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	o := &objects{raw: st}
	keys, net := f.adm.Trust.Resolver(), f.adm.Trust.NetworkID
	if err := core.Verify(st.Policy, net, keys, &o.pol); err != nil {
		f.t.Fatalf("策略用信任根验证不过: %v", err)
	}
	if err := core.Verify(st.Membership, net, keys, &o.mem); err != nil {
		f.t.Fatalf("成员快照用信任根验证不过: %v", err)
	}
	if err := core.Verify(st.Revocation, net, keys, &o.rev); err != nil {
		f.t.Fatalf("撤销状态用信任根验证不过: %v", err)
	}
	return o
}

func digest(raw []byte) []byte {
	d := core.Digest(raw)
	return d[:]
}

func memberIDs(m core.MembershipSnapshot) []string {
	out := []string{}
	for _, r := range m.Members {
		out = append(out, r.DeviceID)
	}
	return out
}

func sorted(ids ...string) []string {
	out := append([]string{}, ids...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func (f *fixture) sign(rules ...admin.PolicyRule) core.PolicySnapshot {
	f.t.Helper()
	raw, _, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: rules})
	if err != nil {
		f.t.Fatalf("签署策略: %v", err)
	}
	return f.snapshot(raw)
}

func gen(t *testing.T, p core.PolicySnapshot, src, dst, proto string, port uint16) uint64 {
	t.Helper()
	for _, r := range p.Rules {
		if r.SrcDeviceID == src && r.DstDeviceID == dst && r.Proto == proto && r.DstPort == port {
			return r.GrantGeneration
		}
	}
	t.Fatalf("策略里没有 %s→%s %s/%d", src, dst, proto, port)
	return 0
}

func TestCurrentStateEmptyBeforeAnything(t *testing.T) {
	f := newFixture(t)
	st, err := f.adm.CurrentState(ctx)
	if err != nil || st == nil || st.Policy != nil || st.Membership != nil || st.Revocation != nil {
		t.Fatalf("没有任何登记时应全部为 nil: %+v %v", st, err)
	}
}

// TestUsage：两份对象的大小与条目数照当前登记簿算，撤销只增不减（第十二批：容量提醒）。
func TestUsage(t *testing.T) {
	f := newFixture(t)
	if u, err := f.adm.Usage(ctx); err != nil || u != (admin.Usage{}) {
		t.Fatalf("还没签过：%+v %v", u, err)
	}
	a := f.approve("甲", "10.77.0.2")
	f.approve("乙", "10.77.0.3")
	if err := f.adm.Revoke(ctx, a.DeviceID); err != nil {
		t.Fatal(err)
	}
	u, err := f.adm.Usage(ctx)
	st := f.state()
	if err != nil || u.Members != 1 || u.Revoked != 1 || u.MembershipBytes != len(st.raw.Membership) || u.RevocationBytes != len(st.raw.Revocation) {
		t.Fatalf("用量 %+v %v", u, err)
	}
}

// 每次签发与撤销都在同一事务里重签成员快照、撤销状态，以及绑定成员版本的策略（POL-07）。
func TestStateResignedOnApproveAndRevoke(t *testing.T) {
	f := newFixture(t)

	a := f.approve("甲", "10.77.0.2")
	s1 := f.state()
	if s1.mem.Version != 1 || len(s1.mem.ParentDigest) != 0 || !reflect.DeepEqual(memberIDs(s1.mem), []string{a.DeviceID}) ||
		!bytes.Equal(s1.mem.Members[0].BindingDigest, digest(a.Binding)) {
		t.Errorf("首份成员快照不对: 版本 %d 成员 %v", s1.mem.Version, memberIDs(s1.mem))
	}
	if s1.rev.Version != 1 || len(s1.rev.RevokedDeviceIDs) != 0 || len(s1.rev.RevokedCertFingerprints) != 0 {
		t.Errorf("首份撤销状态不对: 版本 %d %v", s1.rev.Version, s1.rev.RevokedDeviceIDs)
	}
	// 从未签过策略的网络：首份策略只有默认规则“任意设备之间都可以申请”（ADR 0016）。
	def := admin.DefaultRule()
	def.GrantGeneration = 1
	if s1.pol.Version != 1 || s1.pol.MembershipVersion != 1 || !reflect.DeepEqual(s1.pol.Rules, []core.Rule{def}) {
		t.Errorf("首份策略不对: 版本 %d 成员版本 %d 规则 %+v", s1.pol.Version, s1.pol.MembershipVersion, s1.pol.Rules)
	}
	for name, h := range map[string]core.StateHeader{"策略": s1.pol.StateHeader, "成员": s1.mem.StateHeader, "撤销": s1.rev.StateHeader} {
		if h.NetworkID != f.adm.Trust.NetworkID || h.Generation != f.adm.Trust.Generation || h.IssuedAt != f.now.Unix() {
			t.Errorf("%s对象头部不对: %+v", name, h)
		}
	}

	// 同一申请重复批准是幂等的；RefreshState 在没有变化时也不出新版本。
	if err := f.adm.RefreshState(ctx); err != nil {
		t.Fatal(err)
	}
	if again := f.state(); !reflect.DeepEqual(again.raw, s1.raw) {
		t.Error("登记簿没有变化，RefreshState 却重签了对象")
	}

	// 第二台设备：成员出新版本并接在上一版之后；策略随成员版本出新版本；撤销状态不变。
	f.now = f.now.Add(time.Minute)
	b := f.approve("乙", "10.77.0.3")
	s2 := f.state()
	if s2.mem.Version != 2 || !bytes.Equal(s2.mem.ParentDigest, digest(s1.raw.Membership)) ||
		!reflect.DeepEqual(memberIDs(s2.mem), sorted(a.DeviceID, b.DeviceID)) {
		t.Errorf("第二份成员快照不对: 版本 %d 成员 %v", s2.mem.Version, memberIDs(s2.mem))
	}
	for _, m := range s2.mem.Members {
		want := map[string][]byte{a.DeviceID: digest(a.Binding), b.DeviceID: digest(b.Binding)}[m.DeviceID]
		if !bytes.Equal(m.BindingDigest, want) {
			t.Errorf("成员 %s 的绑定摘要不是签发的那份绑定", m.DeviceID)
		}
	}
	if s2.pol.Version != 2 || s2.pol.MembershipVersion != 2 || !bytes.Equal(s2.pol.ParentDigest, digest(s1.raw.Policy)) || s2.pol.IssuedAt != f.now.Unix() {
		t.Errorf("成员变化后策略没有跟着出新版本: 版本 %d 成员版本 %d", s2.pol.Version, s2.pol.MembershipVersion)
	}
	if !bytes.Equal(s2.raw.Revocation, s1.raw.Revocation) {
		t.Error("没有撤销任何设备，撤销状态却变了")
	}

	// 撤销乙：成员里没有它，撤销名单里有它的编号与证书指纹，三份对象都出新版本并各自成链。
	var bb core.DeviceBinding
	if err := core.Verify(b.Binding, f.adm.Trust.NetworkID, f.adm.Trust.Resolver(), &bb); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Minute)
	if err := f.adm.Revoke(ctx, b.DeviceID); err != nil {
		t.Fatal(err)
	}
	s3 := f.state()
	if s3.mem.Version != 3 || !bytes.Equal(s3.mem.ParentDigest, digest(s2.raw.Membership)) || !reflect.DeepEqual(memberIDs(s3.mem), []string{a.DeviceID}) {
		t.Errorf("撤销后的成员快照不对: 版本 %d 成员 %v", s3.mem.Version, memberIDs(s3.mem))
	}
	if s3.rev.Version != 2 || !bytes.Equal(s3.rev.ParentDigest, digest(s2.raw.Revocation)) ||
		!reflect.DeepEqual(s3.rev.RevokedDeviceIDs, []string{b.DeviceID}) || !reflect.DeepEqual(s3.rev.RevokedCertFingerprints, []string{bb.CertFingerprint}) {
		t.Errorf("撤销状态不对: 版本 %d 编号 %v 指纹 %d 个", s3.rev.Version, s3.rev.RevokedDeviceIDs, len(s3.rev.RevokedCertFingerprints))
	}
	if s3.pol.Version != 3 || s3.pol.MembershipVersion != 3 || !bytes.Equal(s3.pol.ParentDigest, digest(s2.raw.Policy)) {
		t.Errorf("撤销后策略没有跟着出新版本: 版本 %d 成员版本 %d", s3.pol.Version, s3.pol.MembershipVersion)
	}

	// 撤销不存在或已撤销的设备：失败，且不产生新版本。
	if err := f.adm.Revoke(ctx, b.DeviceID); err == nil {
		t.Error("重复撤销没有报错")
	}
	if again := f.state(); !reflect.DeepEqual(again.raw, s3.raw) {
		t.Error("失败的撤销改动了权威状态")
	}

	// 再撤销甲：撤销名单累积，成员为空。
	if err := f.adm.Revoke(ctx, a.DeviceID); err != nil {
		t.Fatal(err)
	}
	s4 := f.state()
	if len(s4.mem.Members) != 0 || !reflect.DeepEqual(s4.rev.RevokedDeviceIDs, sorted(a.DeviceID, b.DeviceID)) || len(s4.rev.RevokedCertFingerprints) != 2 {
		t.Errorf("全部撤销后: 成员 %v 撤销 %v", memberIDs(s4.mem), s4.rev.RevokedDeviceIDs)
	}
	if s4.mem.Version != 4 || s4.rev.Version != 3 || s4.pol.MembershipVersion != 4 {
		t.Errorf("版本号: 成员 %d 撤销 %d 策略绑定的成员版本 %d", s4.mem.Version, s4.rev.Version, s4.pol.MembershipVersion)
	}
}

// 设备被撤销时，指向它的规则在同一事务里从策略中去掉，其余规则保留（POL-01、POL-07）。
func TestPolicyDropsRulesOfRevokedDevices(t *testing.T) {
	f := newFixture(t)
	a, b, c := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID, f.approve("丙", "10.77.0.4").DeviceID
	before := f.sign(
		admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22},
		admin.PolicyRule{Src: a, Dst: c, Proto: "tcp", Port: 22},
		admin.PolicyRule{Src: c, Dst: b, Proto: "udp", Port: 53},
	)
	if len(before.Rules) != 3 {
		t.Fatalf("规则数 %d", len(before.Rules))
	}
	if err := f.adm.Revoke(ctx, c); err != nil {
		t.Fatal(err)
	}
	s := f.state()
	if s.pol.Version != before.Version+1 || s.pol.MembershipVersion != s.mem.Version {
		t.Errorf("撤销后策略版本 %d（此前 %d），绑定成员版本 %d（成员 %d）", s.pol.Version, before.Version, s.pol.MembershipVersion, s.mem.Version)
	}
	if len(s.pol.Rules) != 1 || s.pol.Rules[0].SrcDeviceID != a || s.pol.Rules[0].DstDeviceID != b {
		t.Errorf("撤销丙之后策略里的规则: %+v", s.pol.Rules)
	}
	for _, r := range s.pol.Rules {
		if r.SrcDeviceID == c || r.DstDeviceID == c {
			t.Errorf("已撤销设备的规则仍在策略里: %+v", r)
		}
	}
	// 没被牵连的规则授权世代不变。
	if g := gen(t, s.pol, a, b, "tcp", 22); g != gen(t, before, a, b, "tcp", 22) {
		t.Errorf("无关规则的授权世代变成了 %d", g)
	}
	cur, err := f.adm.CurrentPolicy(ctx)
	if err != nil || !bytes.Equal(cur, s.raw.Policy) {
		t.Errorf("CurrentPolicy 与 CurrentState 不一致: %v", err)
	}
}

// 规则删除后重建，授权世代加一（旧的本地同意不能复用，T30）；其他变化不动它。
func TestGrantGenerationIncrementsOnlyOnRecreate(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	r1 := admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22}
	r2 := admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 80}
	r3 := admin.PolicyRule{Src: b, Dst: a, Proto: "udp", Port: 53}
	g := func(p core.PolicySnapshot, r admin.PolicyRule) uint64 {
		return gen(t, p, r.Src, r.Dst, r.Proto, uint16(r.Port))
	}

	p := f.sign(r1, r2)
	if g(p, r1) != 1 || g(p, r2) != 1 {
		t.Fatalf("新规则的授权世代应为 1: %d %d", g(p, r1), g(p, r2))
	}
	id1 := p.Rules[0].RuleID

	// 无关变化：新增别的规则、调换顺序、成员变化、原样重签。
	p = f.sign(r2, r3, r1)
	if g(p, r1) != 1 || g(p, r2) != 1 || g(p, r3) != 1 {
		t.Errorf("新增无关规则后: %d %d %d", g(p, r1), g(p, r2), g(p, r3))
	}
	c := f.approve("丙", "10.77.0.4").DeviceID
	if s := f.state(); g(s.pol, r1) != 1 || g(s.pol, r2) != 1 || g(s.pol, r3) != 1 || s.pol.Version != p.Version+1 {
		t.Errorf("成员变化后授权世代变了，或策略没有出新版本: 版本 %d", s.pol.Version)
	}
	if err := f.adm.Revoke(ctx, c); err != nil {
		t.Fatal(err)
	}
	if s := f.state(); g(s.pol, r1) != 1 || g(s.pol, r2) != 1 || g(s.pol, r3) != 1 {
		t.Error("撤销无关设备后授权世代变了")
	}
	if err := f.adm.RefreshState(ctx); err != nil {
		t.Fatal(err)
	}
	p = f.sign(r1, r2, r3)
	if g(p, r1) != 1 || g(p, r2) != 1 || g(p, r3) != 1 {
		t.Error("原样重签后授权世代变了")
	}

	// 删除 r1，再建回来：r1 的世代加一，规则编号不变；r2、r3 不动。
	p = f.sign(r2, r3)
	if len(p.Rules) != 2 {
		t.Fatalf("删除后规则数 %d", len(p.Rules))
	}
	p = f.sign(r1, r2, r3)
	if g(p, r1) != 2 || g(p, r2) != 1 || g(p, r3) != 1 {
		t.Errorf("删除后重建: r1=%d（应为 2） r2=%d r3=%d", g(p, r1), g(p, r2), g(p, r3))
	}
	found := false
	for _, r := range p.Rules {
		found = found || r.RuleID == id1
	}
	if !found {
		t.Error("重建的规则换了编号")
	}
	// 删除期间多次签署也只算一次删除；再来一轮到 3。
	f.sign(r2)
	f.sign(r2, r3)
	f.sign()
	p = f.sign(r1, r2, r3)
	if g(p, r1) != 3 || g(p, r2) != 2 || g(p, r3) != 3 {
		t.Errorf("第二轮删除重建: r1=%d（应为 3） r2=%d（应为 2） r3=%d（应为 3）", g(p, r1), g(p, r2), g(p, r3))
	}
	// 重新打开管理端后世代不丢。
	if err := f.adm.Close(); err != nil {
		t.Fatal(err)
	}
	adm, err := admin.Open(ctx, f.dir, secret, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	f.adm = adm
	t.Cleanup(func() { adm.Close() })
	f.sign(r2, r3)
	if p = f.sign(r1, r2, r3); g(p, r1) != 4 || g(p, r2) != 2 {
		t.Errorf("重新打开后删除重建: r1=%d（应为 4） r2=%d", g(p, r1), g(p, r2))
	}
}

// 规则因一端被撤销而从策略里消失，也算删除：之后同一对设备不可能再出现（撤销的设备回不来），
// 但其余规则不受影响，登记的想要的规则在下次签署时仍按活跃成员过滤。
func TestRevocationKeepsOtherGenerations(t *testing.T) {
	f := newFixture(t)
	a, b, c := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID, f.approve("丙", "10.77.0.4").DeviceID
	rab := admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22}
	f.sign(rab, admin.PolicyRule{Src: c, Dst: a, Proto: "tcp", Port: 22})
	if err := f.adm.Revoke(ctx, c); err != nil {
		t.Fatal(err)
	}
	// 又来一台新设备：成员变化触发重签，已撤销设备的规则不会回来。
	d := f.approve("丁", "10.77.0.4").DeviceID // 复用被释放的地址
	s := f.state()
	if len(s.pol.Rules) != 1 || gen(t, s.pol, a, b, "tcp", 22) != 1 {
		t.Errorf("规则: %+v", s.pol.Rules)
	}
	if !reflect.DeepEqual(memberIDs(s.mem), sorted(a, b, d)) || !reflect.DeepEqual(s.rev.RevokedDeviceIDs, []string{c}) {
		t.Errorf("成员 %v 撤销 %v", memberIDs(s.mem), s.rev.RevokedDeviceIDs)
	}
}

func TestPolicyRuleMax(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	rule := func(max string) admin.PolicyRule {
		return admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22, Max: max}
	}
	for _, tc := range []struct {
		max  string
		want uint64
	}{
		{"permanent", 0}, {"", 0}, {"1h", 3600}, {"8h", 8 * 3600}, {"24h", 24 * 3600}, {"30m", 1800}, {"90s", 90}, {"1s", 1}, {"1h30m", 5400},
	} {
		t.Run("接受 "+tc.max, func(t *testing.T) {
			p := f.sign(rule(tc.max))
			if len(p.Rules) != 1 || p.Rules[0].MaxSeconds != tc.want {
				t.Errorf("max=%q: MaxSeconds = %d，预期 %d", tc.max, p.Rules[0].MaxSeconds, tc.want)
			}
		})
	}
	base, err := f.adm.CurrentPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, max := range []string{"0s", "0", "1500ms", "999ms", "1.5s", "garbage", "-1h", "1", "3600", "Permanent", "forever", " 1h", "1h ", "1d", "∞"} {
		t.Run("拒绝 "+max, func(t *testing.T) {
			raw, ver, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{rule(max)}})
			if !errors.Is(err, admin.ErrPolicy) {
				t.Errorf("max=%q: 得到 %v，预期 ErrPolicy", max, err)
			}
			if raw != nil || ver != 0 {
				t.Errorf("max=%q: 失败时仍返回了快照", max)
			}
			if cur, err := f.adm.CurrentPolicy(ctx); err != nil || !bytes.Equal(cur, base) {
				t.Errorf("max=%q: 失败的签署改动了当前策略", max)
			}
		})
	}
	// 上限变了是规则内容变了：出新版本。
	p1 := f.sign(rule("1h"))
	p2 := f.sign(rule("30m"))
	if p2.Version != p1.Version+1 || p2.Rules[0].MaxSeconds != 1800 {
		t.Errorf("调低上限: 版本 %d → %d，MaxSeconds %d", p1.Version, p2.Version, p2.Rules[0].MaxSeconds)
	}
	// 策略文件里的 max 字段能被严格解析读到。
	pf, err := admin.ParsePolicyFile([]byte(`{"rules":[{"src":"a","dst":"b","proto":"tcp","port":22,"max":"8h"}]}`))
	if err != nil || len(pf.Rules) != 1 || pf.Rules[0].Max != "8h" {
		t.Errorf("解析 max: %+v %v", pf, err)
	}
}

// ---------- 状态签名器 ----------

func (f *fixture) signer(maxLife time.Duration) *admin.Signer {
	f.t.Helper()
	sg, err := admin.OpenSigner(ctx, f.dir, secret, func() time.Time { return f.now }, maxLife)
	if err != nil {
		f.t.Fatalf("OpenSigner: %v", err)
	}
	f.t.Cleanup(func() { sg.Close() })
	return sg
}

func (f *fixture) verifier(hw freshness.HighWater, maxLife time.Duration) *freshness.Verifier {
	f.t.Helper()
	v, err := freshness.NewVerifier(freshness.Config{NetworkID: f.adm.Trust.NetworkID, Generation: f.adm.Trust.Generation, DeviceID: core.AnyDevice,
		Keys: f.adm.Trust.Resolver(), Now: func() time.Time { return f.now }, MaxProofLifetime: maxLife}, hw)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func TestOpenSignerRequiresInitAndSecret(t *testing.T) {
	if _, err := admin.OpenSigner(ctx, t.TempDir(), secret, nil, 0); !errors.Is(err, admin.ErrNotInit) {
		t.Errorf("未初始化的目录: 得到 %v", err)
	}
	f := newFixture(t)
	if sg, err := admin.OpenSigner(ctx, f.dir, []byte("wrong secret"), nil, 0); err == nil {
		sg.Close()
		t.Error("错误的解锁口令打开了状态签名器")
	}
}

func TestSignerIssueNoStateYet(t *testing.T) {
	f := newFixture(t)
	sg := f.signer(0)
	b, err := sg.Issue(ctx, time.Minute)
	if !errors.Is(err, admin.ErrNoState) || b != nil {
		t.Fatalf("没有权威状态时: %v %v", b != nil, err)
	}
	if _, err := sg.StateKey(ctx); err != nil {
		t.Errorf("没有权威状态时 StateKey: %v", err)
	}
	// 一有状态就能签，序号从 1 起。
	f.approve("甲", "10.77.0.2")
	b, err = sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	st, err := f.verifier(freshness.HighWater{}, 0).Accept(b.Bundle)
	if err != nil || st.Proof.Sequence != 1 {
		t.Fatalf("首份证明: %v", err)
	}
}

func TestSignerIssueVerifiesAndBindsCurrentState(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	f.sign(admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22})
	sg := f.signer(0)

	bundle, err := sg.Issue(ctx, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cur := f.state()
	if !bytes.Equal(bundle.Policy, cur.raw.Policy) || !bytes.Equal(bundle.Membership, cur.raw.Membership) || !bytes.Equal(bundle.Revocation, cur.raw.Revocation) {
		t.Error("证明所附的对象不是登记簿里的当前状态")
	}
	v := f.verifier(freshness.HighWater{}, 0)
	st, err := v.Accept(bundle.Bundle)
	if err != nil {
		t.Fatalf("端点校验器不接受签名器的证明: %v", err)
	}
	p := st.Proof
	if p.Scope != "*" || p.Sequence != 1 || p.IssuedAt != f.now.Unix() || p.ExpiresAt != f.now.Add(10*time.Minute).Unix() || !st.ValidUntil.Equal(f.now.Add(10*time.Minute)) {
		t.Errorf("证明内容不对: 范围 %q 序号 %d 有效 %d 秒", p.Scope, p.Sequence, p.ExpiresAt-p.IssuedAt)
	}
	if p.Policy.Version != cur.pol.Version || !bytes.Equal(p.Policy.Digest, digest(cur.raw.Policy)) ||
		p.Membership.Version != cur.mem.Version || !bytes.Equal(p.Membership.Digest, digest(cur.raw.Membership)) ||
		p.Revocation.Version != cur.rev.Version || !bytes.Equal(p.Revocation.Digest, digest(cur.raw.Revocation)) {
		t.Error("证明绑定的版本或摘要不是当前三份对象")
	}
	// 证明是 freshness 密钥签的：换一把同用途的密钥当信任根就验不过。
	other, err := keystore.Generate(core.PurposeFreshness)
	if err != nil {
		t.Fatal(err)
	}
	wrong := *f.adm.Trust
	wrong.FreshnessKey = other.Public()
	wv, err := freshness.NewVerifier(freshness.Config{NetworkID: wrong.NetworkID, Generation: wrong.Generation, DeviceID: core.AnyDevice,
		Keys: wrong.Resolver(), Now: func() time.Time { return f.now }}, freshness.HighWater{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wv.Accept(bundle.Bundle); err == nil {
		t.Error("另一把状态签名密钥作信任根时证明仍被接受")
	}

	// 状态没变再签：续签，序号不变，签发时间前进；同一校验器照常接受。
	f.now = f.now.Add(time.Minute)
	renew, err := sg.Issue(ctx, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	st, err = v.Accept(renew.Bundle)
	if err != nil || st.Proof.Sequence != 1 || st.Proof.IssuedAt != f.now.Unix() {
		t.Errorf("续签: %v", err)
	}
	// 状态变了：序号加一，证明绑定新策略。
	key1, err := sg.StateKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := sg.StateKey(ctx); again != key1 {
		t.Error("状态没变 StateKey 却变了")
	}
	f.sign()
	key2, err := sg.StateKey(ctx)
	if err != nil || key2 == key1 {
		t.Errorf("策略变了 StateKey 没变: %v", err)
	}
	next, err := sg.Issue(ctx, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	st, err = v.Accept(next.Bundle)
	if err != nil || st.Proof.Sequence != 2 || st.Policy.Version != cur.pol.Version+1 {
		t.Errorf("状态变化后的证明: %v", err)
	}
	// 撤销也会让 StateKey 变化（撤销不应被续签间隔拖住）。
	if err := f.adm.Revoke(ctx, b); err != nil {
		t.Fatal(err)
	}
	if key3, err := sg.StateKey(ctx); err != nil || key3 == key2 {
		t.Errorf("撤销后 StateKey 没变: %v", err)
	}
	// 旧的一组在见过新一组的端点上是回退。
	if _, err := v.Accept(bundle.Bundle); !errors.Is(err, freshness.ErrRollback) {
		t.Errorf("旧证明: 得到 %v，预期 ErrRollback", err)
	}
}

// 提交序号落盘：重新打开签名器后不从头开始，端点不会把新证明当作回退，也不会把旧序号配上新内容。
// 两轮之间登记簿出了多个新版本（接连批准、续证、撤销）：签名器按顺序逐个提交，父摘要链不断；
// 中间版本被改过时照样拒绝。
func TestSignerCatchesUpSeveralVersions(t *testing.T) {
	f := newFixture(t)
	a := f.approve("甲", "10.77.0.2").DeviceID
	sg := f.signer(0)
	if _, err := sg.Issue(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	v := f.verifier(freshness.HighWater{}, 0)
	b := f.approve("乙", "10.77.0.3").DeviceID
	c := f.approve("丙", "10.77.0.4").DeviceID
	if _, err := f.adm.Renew(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := f.adm.Revoke(ctx, b); err != nil {
		t.Fatal(err)
	}
	f.sign(admin.PolicyRule{Src: a, Dst: c, Proto: "tcp", Port: 22})
	bundle, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatalf("多个新版本之后签不出证明: %v", err)
	}
	cur := f.state()
	if !bytes.Equal(bundle.Policy, cur.raw.Policy) || !bytes.Equal(bundle.Membership, cur.raw.Membership) || !bytes.Equal(bundle.Revocation, cur.raw.Revocation) {
		t.Error("追上之后证明所附的不是当前状态")
	}
	if _, err := v.Accept(bundle.Bundle); err != nil {
		t.Fatalf("端点不接受追上之后的证明: %v", err)
	}
	// 中间缺了一版：链条断开，拒绝。
	f.approve("丁", "10.77.0.5")
	f.approve("戊", "10.77.0.6")
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(f.dir, "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`delete from state_objects where kind = 'membership' and version = (select max(version) - 1 from state_objects where kind = 'membership')`); err != nil {
		t.Fatal(err)
	}
	if _, err := sg.Issue(ctx, time.Minute); !errors.Is(err, freshness.ErrBrokenChain) {
		t.Errorf("中间缺了一版成员快照: 得到 %v，预期 ErrBrokenChain", err)
	}
}

func TestSignerSequencePersistsAcrossReopen(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	v := f.verifier(freshness.HighWater{}, 0)
	seq := func(bd *admin.IssuedState) uint64 {
		t.Helper()
		st, err := v.Accept(bd.Bundle)
		if err != nil {
			t.Fatalf("端点不接受: %v", err)
		}
		return st.Proof.Sequence
	}

	sg, err := admin.OpenSigner(ctx, f.dir, secret, func() time.Time { return f.now }, 0)
	if err != nil {
		t.Fatal(err)
	}
	b1, err := sg.Issue(ctx, 0)
	if err != nil || seq(b1) != 1 {
		t.Fatalf("第一份: %v", err)
	}
	f.sign(admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22})
	b2, err := sg.Issue(ctx, 0)
	if err != nil || seq(b2) != 2 {
		t.Fatalf("第二份: %v", err)
	}
	if err := sg.Close(); err != nil {
		t.Fatal(err)
	}

	// 重新打开，状态没变：仍是序号 2（不是 1，也不是 3）。
	f.now = f.now.Add(time.Minute)
	sg, err = admin.OpenSigner(ctx, f.dir, secret, func() time.Time { return f.now }, 0)
	if err != nil {
		t.Fatal(err)
	}
	b3, err := sg.Issue(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := seq(b3); got != 2 {
		t.Errorf("重新打开后续签的序号是 %d，应为 2", got)
	}
	if !bytes.Equal(b3.Policy, b2.Policy) {
		t.Error("重新打开后续签附带的策略变了")
	}
	if err := sg.Close(); err != nil {
		t.Fatal(err)
	}

	// 关着的时候状态变了：重新打开后序号接着走到 3。
	f.sign()
	sg = f.signer(0)
	b4, err := sg.Issue(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := seq(b4); got != 3 {
		t.Errorf("重新打开后新状态的序号是 %d，应为 3", got)
	}
	// 全新的端点（没有高水位）也接受它；老的几份对见过第 3 号的端点都是回退。
	if st, err := f.verifier(freshness.HighWater{}, 0).Accept(b4.Bundle); err != nil || st.Proof.Sequence != 3 {
		t.Errorf("全新端点: %v", err)
	}
	for i, old := range []*admin.IssuedState{b1, b2, b3} {
		if _, err := v.Accept(old.Bundle); !errors.Is(err, freshness.ErrRollback) {
			t.Errorf("第 %d 份旧证明: 得到 %v，预期 ErrRollback", i+1, err)
		}
	}
}

// 证明的有效期不会超过上限：要求更长的被截到上限，端点对超过自己上限的证明一律拒绝（POL-05）。
func TestSignerLifetimeCapped(t *testing.T) {
	f := newFixture(t)
	f.approve("甲", "10.77.0.2")
	life := func(b *admin.IssuedState) time.Duration {
		t.Helper()
		// 证明本身用 freshness 公钥验签后读出有效期。
		var p core.FreshnessProof
		if err := core.Verify(b.Proof, f.adm.Trust.NetworkID, f.adm.Trust.Resolver(), &p); err != nil {
			t.Fatal(err)
		}
		if p.IssuedAt != f.now.Unix() {
			t.Errorf("签发时间 %d，当前 %d", p.IssuedAt, f.now.Unix())
		}
		return time.Duration(p.ExpiresAt-p.IssuedAt) * time.Second
	}

	// 上限给得比规格上限还大：按规格上限算（只可调短）。
	sg := f.signer(24 * time.Hour)
	for _, ask := range []time.Duration{24 * time.Hour, freshness.DefaultMaxProofLifetime + time.Second, 0, -time.Minute} {
		b, err := sg.Issue(ctx, ask)
		if err != nil {
			t.Fatal(err)
		}
		if got := life(b); got != freshness.DefaultMaxProofLifetime {
			t.Errorf("要求 %s: 证明有效期 %s，应为上限 %s", ask, got, freshness.DefaultMaxProofLifetime)
		}
		if _, err := f.verifier(freshness.HighWater{}, 0).Accept(b.Bundle); err != nil {
			t.Errorf("要求 %s: 端点不接受: %v", ask, err)
		}
	}
	if b, err := sg.Issue(ctx, 5*time.Minute); err != nil || life(b) != 5*time.Minute {
		t.Errorf("要求 5 分钟: %v", err)
	}
	sg.Close()

	// 上限调短到 2 分钟：要求更长的一律截到 2 分钟。
	short := f.signer(2 * time.Minute)
	for _, ask := range []time.Duration{10 * time.Minute, 2*time.Minute + time.Second, 0} {
		b, err := short.Issue(ctx, ask)
		if err != nil {
			t.Fatal(err)
		}
		if got := life(b); got != 2*time.Minute {
			t.Errorf("上限 2 分钟、要求 %s: 证明有效期 %s", ask, got)
		}
	}
	short.Close()

	// 端点上限比证明有效期短：拒绝（ErrLifetime），不是悄悄按短的算。
	full := f.signer(0)
	b, err := full.Issue(ctx, freshness.DefaultMaxProofLifetime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier(freshness.HighWater{}, 5*time.Minute).Accept(b.Bundle); !errors.Is(err, freshness.ErrLifetime) {
		t.Errorf("端点上限 5 分钟、证明 15 分钟: 得到 %v，预期 ErrLifetime", err)
	}
	// 过了截止时刻：拒绝。
	f.now = f.now.Add(freshness.DefaultMaxProofLifetime)
	if _, err := f.verifier(freshness.HighWater{}, 0).Accept(b.Bundle); !errors.Is(err, freshness.ErrExpired) {
		t.Errorf("到期的证明: 得到 %v，预期 ErrExpired", err)
	}
}

// 默认规则只在从未签过策略时签入：closed 的网络没有它；管理员清空规则后不会自己回来（ADR 0016）。
func TestDefaultPolicyOnlyOnFirstSign(t *testing.T) {
	closed := newFixture(t)
	closed.adm.DefaultOpen = false
	closed.approve("甲", "10.77.0.2")
	if n := len(closed.state().pol.Rules); n != 0 {
		t.Errorf("closed 的网络首份策略有 %d 条规则", n)
	}
	// 之后即使打开开关也不补签：这个网络已经签过策略。
	closed.adm.DefaultOpen = true
	closed.approve("乙", "10.77.0.3")
	if n := len(closed.state().pol.Rules); n != 0 {
		t.Errorf("已签过策略的网络被补上了默认规则（%d 条）", n)
	}

	open := newFixture(t)
	open.approve("甲", "10.77.0.2")
	open.approve("乙", "10.77.0.3")
	if n := len(open.state().pol.Rules); n != 1 {
		t.Fatalf("默认规则应当保留: %d 条", n)
	}
	if _, _, err := open.adm.SignPolicy(ctx, &admin.PolicyFile{}); err != nil {
		t.Fatal(err)
	}
	open.approve("丙", "10.77.0.4")
	if n := len(open.state().pol.Rules); n != 0 {
		t.Errorf("管理员清空规则后默认规则又回来了（%d 条）", n)
	}
	// 禁止“全部端口”的写法：两条协议通配。
	if _, _, err := open.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{
		{Src: "*", Dst: "*", Proto: "tcp", Port: core.RulePortAny}, {Src: "*", Dst: "*", Proto: "udp", Port: core.RulePortAny}}}); err != nil {
		t.Fatal(err)
	}
	rules := open.state().pol.Rules
	if len(rules) != 2 || core.MatchRule(rules, "x", "y", core.ProtoAny, 0) != nil || core.MatchRule(rules, "x", "y", "tcp", 22) == nil {
		t.Errorf("协议通配规则不对: %+v", rules)
	}
}

// 两个签发端进程同时批准同一份入网申请（T13“同时审批同一邀请”）：登记簿事务串行，按授权公钥幂等，
// 只产生一个设备编号、一条登记、一个地址；换一个候选地址再批准同一份申请被拒。
func TestConcurrentApproveSameRequest(t *testing.T) {
	f := newFixture(t)
	other, err := admin.Open(ctx, f.dir, secret, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	auth, err := keystore.Generate(core.PurposeDeviceAuth)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := keystore.Generate(core.PurposeDeviceAudit)
	if err != nil {
		t.Fatal(err)
	}
	tun, err := keystore.GenerateTunnel()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := core.Sign(auth, core.EnrollmentRequest{NetworkID: f.adm.Trust.NetworkID, Challenge: core.EnrollChallenge("invite-e"),
		RequestedName: "node-e", TunnelPublicKey: tun.Public(), AuthPublicKey: auth.Public(), AuditPublicKey: audit.Public(), CreatedAt: f.now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	fp := core.KeyFingerprint(auth.Public())
	const n = 16
	type result struct {
		id  string
		err error
	}
	out := make(chan result, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		adm := f.adm
		if i%2 == 1 {
			adm = other
		}
		go func() {
			<-start
			iss, err := adm.Approve(ctx, raw, "10.77.0.9", fp)
			if err != nil {
				out <- result{err: err}
				return
			}
			out <- result{id: iss.DeviceID}
		}()
	}
	close(start)
	ids := map[string]bool{}
	for i := 0; i < n; i++ {
		r := <-out
		if r.err != nil {
			t.Logf("一方失败：%v", r.err)
			continue
		}
		ids[r.id] = true
	}
	if len(ids) != 1 {
		t.Fatalf("同一份申请产生了 %d 个设备编号：%v", len(ids), ids)
	}
	devs, err := f.adm.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].VirtualIP != "10.77.0.9" {
		t.Fatalf("登记簿应只有一台 10.77.0.9 的设备：%+v", devs)
	}
	if _, err := other.Approve(ctx, raw, "10.77.0.10", fp); err == nil {
		t.Fatal("同一份申请换个地址又被批准了一次")
	}
}

// 签名器的库写不进时（T12）：提交序号落不了盘就不签，报存储故障，不误报“被别人改动”而退出；
// 恢复可写后自动接着签，序号不回退，端点照常接受。
func TestSignerStorageFailureResumes(t *testing.T) {
	f := newFixture(t)
	a, b := f.approve("甲", "10.77.0.2").DeviceID, f.approve("乙", "10.77.0.3").DeviceID
	v := f.verifier(freshness.HighWater{}, 0)
	sg := f.signer(0)
	b1, err := sg.Issue(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Accept(b1.Bundle); err != nil {
		t.Fatal(err)
	}
	readOnly := func(on bool) {
		t.Helper()
		q := `pragma query_only = 0`
		if on {
			q = `pragma query_only = 1`
		}
		if err := admin.SignerDB(sg).View(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q); return err }); err != nil {
			t.Fatal(err)
		}
	}
	f.sign(admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22}) // 新状态：内存里的提交会前进
	readOnly(true)
	for i := 0; i < 2; i++ {
		bd, err := sg.Issue(ctx, 0)
		if bd != nil || !store.IsStorage(err) || errors.Is(err, admin.ErrSignerStale) {
			t.Fatalf("第 %d 次：库写不进时应不签并报存储故障：%v", i+1, err)
		}
	}
	readOnly(false)
	b2, err := sg.Issue(ctx, 0)
	if err != nil {
		t.Fatalf("恢复可写后应自动接着签：%v", err)
	}
	st, err := v.Accept(b2.Bundle)
	if err != nil || st.Proof.Sequence != 2 {
		t.Fatalf("恢复后的证明：%v", err)
	}
}

// ---------- 按端点的策略视图与证明（POL-07、ADR 0026） ----------

// 每台设备一份视图与证明，序号与全网证明相同；视图只含与本机有关的规则；设备模式的校验器只接受本机那份。
// 视图每个（版本，设备）只签一次；缺视图的设备被列出、不签；视图被换成别的设备的那份时整轮不发。
func TestSignerPerDeviceViews(t *testing.T) {
	f := newFixture(t)
	a := f.approve("甲", "10.77.0.2").DeviceID
	b := f.approve("乙", "10.77.0.3").DeviceID
	c := f.approve("丙", "10.77.0.4").DeviceID
	pol := f.sign(admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22})
	sg := f.signer(0)
	out, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	full, err := f.verifier(freshness.HighWater{}, 0).Accept(out.Bundle)
	if err != nil {
		t.Fatalf("全网证明: %v", err)
	}
	if len(out.Missing) != 0 || len(out.Views) != 3 {
		t.Fatalf("视图 %d 份，缺 %v", len(out.Views), out.Missing)
	}
	devVerifier := func(id string) *freshness.Verifier {
		v, err := freshness.NewVerifier(freshness.Config{NetworkID: f.adm.Trust.NetworkID, Generation: f.adm.Trust.Generation, DeviceID: id,
			Keys: f.adm.Trust.Resolver(), Now: func() time.Time { return f.now }}, freshness.HighWater{})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	hasAB := func(rules []core.Rule) bool {
		for _, r := range rules {
			if r.SrcDeviceID == a && r.DstDeviceID == b {
				return true
			}
		}
		return false
	}
	byID := map[string]freshness.ViewProof{}
	for _, vp := range out.Views {
		byID[vp.DeviceID] = vp
		st, err := devVerifier(vp.DeviceID).Accept(freshness.Bundle{Proof: vp.Proof, Policy: vp.Policy, Membership: out.Membership, Revocation: out.Revocation})
		if err != nil {
			t.Fatalf("%s 的证明与视图: %v", vp.DeviceID, err)
		}
		if st.Proof.Scope != vp.DeviceID || st.Proof.Sequence != full.Proof.Sequence || st.Policy.Version != pol.Version {
			t.Errorf("%s: 范围 %q 序号 %d（全网 %d）版本 %d", vp.DeviceID, st.Proof.Scope, st.Proof.Sequence, full.Proof.Sequence, st.Policy.Version)
		}
		if want := vp.DeviceID != c; hasAB(st.Policy.Rules) != want {
			t.Errorf("%s 的视图里有没有 A→B 规则: %v，预期 %v", vp.DeviceID, !want, want)
		}
		// 别的设备拿到这一份：拒绝。
		other := a
		if vp.DeviceID == a {
			other = b
		}
		if _, err := devVerifier(other).Accept(freshness.Bundle{Proof: vp.Proof, Policy: vp.Policy, Membership: out.Membership, Revocation: out.Revocation}); !errors.Is(err, freshness.ErrWrongScope) {
			t.Errorf("%s 接受了 %s 的证明: %v", other, vp.DeviceID, err)
		}
	}
	// 端点不接受全网证明。
	if _, err := devVerifier(a).Accept(out.Bundle); !errors.Is(err, freshness.ErrWrongScope) {
		t.Errorf("端点接受了全网证明: %v", err)
	}

	// 只签一次：再刷新一遍，视图原文不变。
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(f.dir, "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := f.adm.RefreshState(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := raw.QueryRow(`select count(*) from policy_views where version = ?`, pol.Version).Scan(&n); err != nil || n != 3 {
		t.Fatalf("这一版的视图: %d 份 %v", n, err)
	}
	again, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, vp := range again.Views {
		if !bytes.Equal(vp.Policy, byID[vp.DeviceID].Policy) {
			t.Errorf("%s 的视图被重签了", vp.DeviceID)
		}
	}

	// 缺视图：列出，不签，其余照常。
	if _, err := raw.Exec(`delete from policy_views where version = ? and device_id = ?`, pol.Version, c); err != nil {
		t.Fatal(err)
	}
	miss, err := sg.Issue(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(miss.Missing, []string{c}) || len(miss.Views) != 2 {
		t.Errorf("缺视图: 列出 %v，签了 %d 份", miss.Missing, len(miss.Views))
	}
	// 视图被换成别的设备的那份：签名器重算对不上，整轮不发。
	if _, err := raw.Exec(`update policy_views set raw = ? where version = ? and device_id = ?`, byID[b].Policy, pol.Version, a); err != nil {
		t.Fatal(err)
	}
	if bad, err := sg.Issue(ctx, time.Minute); !errors.Is(err, freshness.ErrViewMismatch) || bad != nil {
		t.Errorf("视图被换: 得到 %v", err)
	}

	// 签出新的一版：每台设备一份新视图，旧版本的删去。
	next := f.sign(admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22}, admin.PolicyRule{Src: b, Dst: c, Proto: "tcp", Port: 443})
	var cur, old int
	if err := raw.QueryRow(`select count(*) from policy_views where version = ?`, next.Version).Scan(&cur); err != nil || cur != 3 {
		t.Fatalf("新一版的视图: %d 份 %v", cur, err)
	}
	if err := raw.QueryRow(`select count(*) from policy_views where version < ?`, next.Version).Scan(&old); err != nil || old != 0 {
		t.Errorf("旧版本的视图还留着 %d 份 %v", old, err)
	}
	if fresh, err := sg.Issue(ctx, time.Minute); err != nil || len(fresh.Views) != 3 || len(fresh.Missing) != 0 {
		t.Errorf("新一版: %v", err)
	}
}

package admin_test

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sort"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
)

// 可信管理端的策略签署与网关证书签发（internal/admin/policy.go；POL-03、GW-02、ID-01、ID-02）。

var (
	ctx     = context.Background()
	kdf     = keystore.KDFParams{Time: 1, MemKiB: 19 << 10, Threads: 1}
	secret  = []byte("unlock-for-tests")
	overlay = netip.MustParsePrefix("10.77.0.0/24")
)

type fixture struct {
	t   testing.TB
	dir string // 管理端状态目录（状态签名器从这里打开）
	adm *admin.Admin
	now time.Time
}

func newFixture(t *testing.T) *fixture { return newFixtureOn(t, overlay) }

// newFixtureOn 在给定的组网网段上初始化管理端（基准测试要比 /24 多的设备）。
func newFixtureOn(t testing.TB, overlay netip.Prefix) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Now().Truncate(time.Second)}
	clock := func() time.Time { return f.now }
	dir := t.TempDir()
	if _, err := admin.Init(ctx, dir, overlay, secret, kdf, clock); err != nil {
		t.Fatal(err)
	}
	adm, err := admin.Open(ctx, dir, secret, clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { adm.Close() })
	f.adm, f.dir = adm, dir
	return f
}

// device 直接在登记簿里批准一台设备（跳过网关），返回设备编号与它的隧道公钥。
func (f *fixture) device(name, ip string) (deviceID string, tunnelPub []byte) {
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
	raw, err := core.Sign(auth, core.EnrollmentRequest{NetworkID: f.adm.Trust.NetworkID, Challenge: core.EnrollChallenge("invite-" + name + ip),
		RequestedName: name, TunnelPublicKey: tun.Public(), AuthPublicKey: auth.Public(), AuditPublicKey: audit.Public(), CreatedAt: f.now.Unix()})
	if err != nil {
		f.t.Fatal(err)
	}
	iss, err := f.adm.Approve(ctx, raw, ip, core.KeyFingerprint(auth.Public()))
	if err != nil {
		f.t.Fatalf("批准 %s: %v", name, err)
	}
	return iss.DeviceID, tun.Public()
}

func tunnelPub(t *testing.T) []byte {
	t.Helper()
	k, err := keystore.GenerateTunnel()
	if err != nil {
		t.Fatal(err)
	}
	return k.Public()
}

func (f *fixture) snapshot(raw []byte) core.PolicySnapshot {
	f.t.Helper()
	var p core.PolicySnapshot
	if err := core.Verify(raw, f.adm.Trust.NetworkID, f.adm.Trust.Resolver(), &p); err != nil {
		f.t.Fatalf("签出的策略用信任根验证不过: %v", err)
	}
	return p
}

func TestGatewayCertIdempotentForSameKey(t *testing.T) {
	f := newFixture(t)
	pub := tunnelPub(t)
	first, err := f.adm.GatewayCert(ctx, pub, false)
	if err != nil {
		t.Fatal(err)
	}
	info, err := nebcert.VerifyDevice([]byte(f.adm.Trust.CACertPEM), first, f.now)
	if err != nil {
		t.Fatalf("网关证书用根证书验证不过: %v", err)
	}
	if info.DeviceID != admin.GatewayName || info.IP != preflight.GatewayAddr(overlay) || !bytes.Equal(info.TunnelPublicKey, pub) {
		t.Errorf("证书内容不对: 名称 %q 地址 %s", info.DeviceID, info.IP)
	}
	if got := info.NotAfter.Sub(info.NotBefore); got > nebcert.MaxDeviceCertLifetime {
		t.Errorf("有效期 %s 超过上限", got)
	}
	// replace 取真或假，同一把公钥都得到同一张证书。
	for _, replace := range []bool{false, true} {
		f.now = f.now.Add(time.Hour)
		again, err := f.adm.GatewayCert(ctx, pub, replace)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, again) {
			t.Errorf("replace=%v: 同一把公钥重复调用得到了不同的证书", replace)
		}
	}
}

func TestGatewayCertRenewsWhenNearExpiry(t *testing.T) {
	f := newFixture(t)
	pub := tunnelPub(t)
	first, err := f.adm.GatewayCert(ctx, pub, false)
	if err != nil {
		t.Fatal(err)
	}
	// 剩余有效期仍多于三分之一：不换。
	f.now = f.now.Add(nebcert.MaxDeviceCertLifetime / 2)
	same, err := f.adm.GatewayCert(ctx, pub, false)
	if err != nil || !bytes.Equal(first, same) {
		t.Fatalf("剩余一半有效期时不应续签: %v", err)
	}
	// 剩余不足三分之一：续签，新证书在此刻有效且到期更晚。
	f.now = f.now.Add(nebcert.MaxDeviceCertLifetime / 4)
	renewed, err := f.adm.GatewayCert(ctx, pub, false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, renewed) {
		t.Fatal("剩余有效期不足三分之一时没有续签")
	}
	oldInfo, err := nebcert.VerifyDevice([]byte(f.adm.Trust.CACertPEM), first, f.now)
	if err != nil {
		t.Fatal(err)
	}
	newInfo, err := nebcert.VerifyDevice([]byte(f.adm.Trust.CACertPEM), renewed, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !newInfo.NotAfter.After(oldInfo.NotAfter) || !bytes.Equal(newInfo.TunnelPublicKey, pub) {
		t.Errorf("续签的证书不对: 旧到期 %s 新到期 %s", oldInfo.NotAfter, newInfo.NotAfter)
	}
}

func TestGatewayCertRefusesDifferentKeyUnlessReplace(t *testing.T) {
	f := newFixture(t)
	k1, k2 := tunnelPub(t), tunnelPub(t)
	c1, err := f.adm.GatewayCert(ctx, k1, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.adm.GatewayCert(ctx, k2, false); !errors.Is(err, admin.ErrGatewayKey) {
		t.Fatalf("另一把公钥、未指定 replace: 得到 %v", err)
	}
	// 被拒绝的调用不能改动登记：原公钥仍得到原证书。
	if again, err := f.adm.GatewayCert(ctx, k1, false); err != nil || !bytes.Equal(c1, again) {
		t.Fatalf("被拒绝的更换改动了登记: %v", err)
	}
	c2, err := f.adm.GatewayCert(ctx, k2, true)
	if err != nil {
		t.Fatal(err)
	}
	info, err := nebcert.VerifyDevice([]byte(f.adm.Trust.CACertPEM), c2, f.now)
	if err != nil || !bytes.Equal(info.TunnelPublicKey, k2) {
		t.Fatalf("更换后的证书不是给新公钥的: %v", err)
	}
	// 更换之后，旧公钥成了“另一把”，同样须显式指定才能换回。
	if _, err := f.adm.GatewayCert(ctx, k1, false); !errors.Is(err, admin.ErrGatewayKey) {
		t.Errorf("更换后用旧公钥、未指定 replace: 得到 %v", err)
	}
	if again, err := f.adm.GatewayCert(ctx, k2, false); err != nil || !bytes.Equal(c2, again) {
		t.Errorf("更换后新公钥不幂等: %v", err)
	}
}

func TestGatewayCertRejectsBadKeys(t *testing.T) {
	f := newFixture(t)
	_, devTunnel := f.device("甲", "10.77.0.2")
	for name, pub := range map[string][]byte{"空": nil, "过短": make([]byte, 31), "过长": make([]byte, 33)} {
		if _, err := f.adm.GatewayCert(ctx, pub, true); err == nil {
			t.Errorf("%s的公钥被接受", name)
		}
	}
	// 一把密钥不能既是设备的又是网关的（ID-02）。
	for _, replace := range []bool{false, true} {
		if _, err := f.adm.GatewayCert(ctx, devTunnel, replace); !errors.Is(err, identity.ErrKeyReuse) {
			t.Errorf("replace=%v: 设备的隧道公钥被用作网关公钥，得到 %v", replace, err)
		}
	}
}

// 反过来：网关用过的隧道公钥（包括已被换下的）不能再登记为设备的。
func TestGatewayKeyCannotBecomeDeviceKey(t *testing.T) {
	f := newFixture(t)
	old, cur := tunnelPub(t), tunnelPub(t)
	if _, err := f.adm.GatewayCert(ctx, old, false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.adm.GatewayCert(ctx, cur, true); err != nil {
		t.Fatal(err)
	}
	for name, tun := range map[string][]byte{"现用": cur, "已换下": old} {
		auth, _ := keystore.Generate(core.PurposeDeviceAuth)
		audit, _ := keystore.Generate(core.PurposeDeviceAudit)
		raw, err := core.Sign(auth, core.EnrollmentRequest{NetworkID: f.adm.Trust.NetworkID, Challenge: core.EnrollChallenge("x"),
			RequestedName: "冒用者", TunnelPublicKey: tun, AuthPublicKey: auth.Public(), AuditPublicKey: audit.Public(), CreatedAt: f.now.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.adm.Approve(ctx, raw, "10.77.0.9", core.KeyFingerprint(auth.Public())); !errors.Is(err, identity.ErrKeyReuse) {
			t.Errorf("%s的网关隧道公钥被登记为设备公钥: %v", name, err)
		}
	}
}

func TestCurrentPolicyEmpty(t *testing.T) {
	f := newFixture(t)
	raw, err := f.adm.CurrentPolicy(ctx)
	if err != nil || raw != nil {
		t.Fatalf("没有策略时应返回 nil: %v %v", raw != nil, err)
	}
}

// curVer 是当前策略版本。每签发或撤销一台设备，策略都会随成员快照出一个新版本（POL-07），
// 所以下面的断言都相对它来写。
func (f *fixture) curVer() (uint64, []byte) {
	f.t.Helper()
	raw, err := f.adm.CurrentPolicy(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	if raw == nil {
		return 0, nil
	}
	return f.snapshot(raw).Version, raw
}

func TestSignPolicyResolvesByIDOrName(t *testing.T) {
	f := newFixture(t)
	a, _ := f.device("甲", "10.77.0.2")
	b, _ := f.device("乙", "10.77.0.3")
	c, _ := f.device("丙", "10.77.0.4")
	v0, raw0 := f.curVer()
	d0 := core.Digest(raw0)

	raw, ver, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{
		{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22},  // 都用名称
		{Src: b, Dst: c, Proto: "udp", Port: 53},      // 都用编号
		{Src: "丙", Dst: a, Proto: "tcp", Port: 65535}, // 混用
		{Src: a, Dst: "乙", Proto: "tcp", Port: 22},    // 与第一条是同一条规则，只是写法不同
	}})
	if err != nil {
		t.Fatal(err)
	}
	if ver != v0+1 {
		t.Errorf("版本号是 %d，应为 %d", ver, v0+1)
	}
	p := f.snapshot(raw)
	if p.Version != v0+1 || p.Generation != f.adm.Trust.Generation || !bytes.Equal(p.ParentDigest, d0[:]) || p.IssuedAt != f.now.Unix() || p.MembershipVersion == 0 {
		t.Errorf("首版头部不对: 版本 %d 世代 %d 父摘要 %d 字节", p.Version, p.Generation, len(p.ParentDigest))
	}
	type key struct {
		src, dst, proto string
		port            uint16
	}
	got := map[key]bool{}
	for _, r := range p.Rules {
		if r.RuleID == "" || r.GrantGeneration == 0 {
			t.Errorf("规则缺少编号或授权世代: %+v", r)
		}
		got[key{r.SrcDeviceID, r.DstDeviceID, r.Proto, r.DstPort}] = true
	}
	want := []key{{a, b, "tcp", 22}, {b, c, "udp", 53}, {c, a, "tcp", 65535}}
	if len(p.Rules) != len(want) {
		t.Fatalf("规则数 %d，预期 %d（重复规则应合并）", len(p.Rules), len(want))
	}
	for _, k := range want {
		if !got[k] {
			t.Errorf("缺少规则 %+v", k)
		}
	}
	if !sort.SliceIsSorted(p.Rules, func(i, j int) bool { return p.Rules[i].RuleID < p.Rules[j].RuleID }) {
		t.Error("规则没有按编号排序，同样的输入得不到同样的快照")
	}
	cur, err := f.adm.CurrentPolicy(ctx)
	if err != nil || !bytes.Equal(cur, raw) {
		t.Errorf("CurrentPolicy 不是刚签的那份: %v", err)
	}
}

func TestSignPolicyRejectsInvalidRules(t *testing.T) {
	f := newFixture(t)
	a, _ := f.device("甲", "10.77.0.2")
	b, _ := f.device("乙", "10.77.0.3")
	gone, _ := f.device("已撤销", "10.77.0.4")
	if err := f.adm.Revoke(ctx, gone); err != nil {
		t.Fatal(err)
	}
	// 登记簿不强制名称唯一（那是网关的事）：两台同名设备只能用编号指代。
	twin1, _ := f.device("双胞胎", "10.77.0.5")
	f.device("双胞胎", "10.77.0.6")

	good := admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22}
	base, baseVer, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{good}})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		rule admin.PolicyRule
	}{
		{"来源不存在", admin.PolicyRule{Src: "nobody", Dst: b, Proto: "tcp", Port: 22}},
		{"目的不存在", admin.PolicyRule{Src: a, Dst: "dev-000000000000000000000000", Proto: "tcp", Port: 22}},
		{"来源为空", admin.PolicyRule{Src: "", Dst: b, Proto: "tcp", Port: 22}},
		{"来源已撤销（按编号）", admin.PolicyRule{Src: gone, Dst: b, Proto: "tcp", Port: 22}},
		{"目的已撤销（按名称）", admin.PolicyRule{Src: a, Dst: "已撤销", Proto: "tcp", Port: 22}},
		{"名称对应多台设备", admin.PolicyRule{Src: "双胞胎", Dst: b, Proto: "tcp", Port: 22}},
		{"网关不是设备", admin.PolicyRule{Src: admin.GatewayName, Dst: b, Proto: "tcp", Port: 22}},
		{"协议 icmp", admin.PolicyRule{Src: a, Dst: b, Proto: "icmp", Port: 22}},
		{"协议大写", admin.PolicyRule{Src: a, Dst: b, Proto: "TCP", Port: 22}},
		{"协议为空", admin.PolicyRule{Src: a, Dst: b, Proto: "", Port: 22}},
		{"协议通配", admin.PolicyRule{Src: a, Dst: b, Proto: "*", Port: 22}},
		{"端口 0", admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 0}},
		{"端口为负", admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: -2}},
		{"any 带具体端口", admin.PolicyRule{Src: a, Dst: b, Proto: "any", Port: 22}},
		{"任意设备访问自己以外写法不合规（协议）", admin.PolicyRule{Src: "*", Dst: "*", Proto: "icmp", Port: core.RulePortAny}},
		{"端口 65536", admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 65536}},
		{"端口溢出后落在合法范围", admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 65536 + 22}},
		{"访问自己（编号）", admin.PolicyRule{Src: a, Dst: a, Proto: "tcp", Port: 22}},
		{"访问自己（名称与编号）", admin.PolicyRule{Src: "甲", Dst: a, Proto: "tcp", Port: 22}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 坏规则夹在好规则后面：整份文件都不能签。
			raw, ver, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{good, tc.rule}})
			if !errors.Is(err, admin.ErrPolicy) {
				t.Errorf("得到 %v，预期 ErrPolicy", err)
			}
			if raw != nil || ver != 0 {
				t.Errorf("失败时仍返回了快照（版本 %d）", ver)
			}
			cur, err := f.adm.CurrentPolicy(ctx)
			if err != nil || !bytes.Equal(cur, base) {
				t.Errorf("失败的签署改动了当前策略: %v", err)
			}
		})
	}
	// 同名设备用编号可以指代。
	if _, ver, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{good, {Src: twin1, Dst: b, Proto: "udp", Port: 53}}}); err != nil || ver != baseVer+1 {
		t.Errorf("同名设备按编号指代: 版本 %d %v", ver, err)
	}
}

func TestSignPolicyVersioning(t *testing.T) {
	f := newFixture(t)
	a, _ := f.device("甲", "10.77.0.2")
	b, _ := f.device("乙", "10.77.0.3")
	r1 := admin.PolicyRule{Src: a, Dst: b, Proto: "tcp", Port: 22}
	r2 := admin.PolicyRule{Src: b, Dst: a, Proto: "udp", Port: 53}

	v0, _ := f.curVer()
	raw1, v1, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{r1, r2}})
	if err != nil || v1 != v0+1 {
		t.Fatalf("首版: %d %v", v1, err)
	}

	// 规则集不变（换顺序、换写法、带重复）：不产生新版本，返回的就是当前那份原文。
	f.now = f.now.Add(time.Minute)
	for name, rules := range map[string][]admin.PolicyRule{
		"原样":  {r1, r2},
		"换顺序": {r2, r1},
		"带重复": {r1, r2, r1},
		"用名称": {{Src: "甲", Dst: "乙", Proto: "tcp", Port: 22}, r2},
	} {
		raw, ver, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: rules})
		if err != nil || ver != v1 || !bytes.Equal(raw, raw1) {
			t.Errorf("%s: 规则未变却得到版本 %d（%v）", name, ver, err)
		}
	}
	// 重复而 max 不同：不悄悄丢掉后一条，报错。
	dup := r1
	dup.Max = "1h"
	if _, _, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{r1, r2, dup}}); !errors.Is(err, admin.ErrPolicy) {
		t.Errorf("重复而 max 不同: %v", err)
	}

	// 规则集变了：版本加一，父摘要指向上一版原文。
	raw2, v2, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{r1}})
	if err != nil || v2 != v1+1 {
		t.Fatalf("第二版: %d %v", v2, err)
	}
	p2 := f.snapshot(raw2)
	d1 := core.Digest(raw1)
	if p2.Version != v2 || !bytes.Equal(p2.ParentDigest, d1[:]) || p2.IssuedAt != f.now.Unix() || len(p2.Rules) != 1 {
		t.Errorf("第二版头部不对: 版本 %d 规则 %d 条", p2.Version, len(p2.Rules))
	}

	// 清空规则也是一次变更：必须产生新版本，否则收回访问的操作发不出去。
	raw3, v3, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{})
	if err != nil || v3 != v2+1 {
		t.Fatalf("清空规则: %d %v", v3, err)
	}
	if p3 := f.snapshot(raw3); len(p3.Rules) != 0 {
		t.Errorf("清空后仍有 %d 条规则", len(p3.Rules))
	}
	if raw, ver, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{}}); err != nil || ver != v3 || !bytes.Equal(raw, raw3) {
		t.Errorf("再次签署空规则集: 版本 %d %v", ver, err)
	}

	// 恢复成第一版的规则集：仍是新版本，不复用旧版本号。
	raw4, v4, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{Rules: []admin.PolicyRule{r1, r2}})
	if err != nil || v4 != v3+1 || bytes.Equal(raw4, raw1) {
		t.Fatalf("恢复旧规则集: %d %v", v4, err)
	}
	cur, err := f.adm.CurrentPolicy(ctx)
	if err != nil || !bytes.Equal(cur, raw4) {
		t.Errorf("CurrentPolicy 不是最新版本: %v", err)
	}
}

// 首次签署的就是空规则集：也要有版本 1（网关和设备据此知道“策略存在且为空”）。
func TestSignPolicyEmptyFirstVersion(t *testing.T) {
	f := newFixture(t)
	raw, ver, err := f.adm.SignPolicy(ctx, &admin.PolicyFile{})
	if err != nil || ver != 1 {
		t.Fatalf("版本 %d %v", ver, err)
	}
	if p := f.snapshot(raw); p.Version != 1 || len(p.Rules) != 0 {
		t.Errorf("版本 %d 规则 %d 条", p.Version, len(p.Rules))
	}
}

// 设备被撤销后，原来指向它的规则文件不能再签（规则只能指向活跃设备）。
func TestSignPolicyAfterRevocation(t *testing.T) {
	f := newFixture(t)
	a, _ := f.device("甲", "10.77.0.2")
	b, _ := f.device("乙", "10.77.0.3")
	file := &admin.PolicyFile{Rules: []admin.PolicyRule{{Src: a, Dst: b, Proto: "tcp", Port: 22}}}
	if _, _, err := f.adm.SignPolicy(ctx, file); err != nil {
		t.Fatal(err)
	}
	if err := f.adm.Revoke(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.adm.SignPolicy(ctx, file); !errors.Is(err, admin.ErrPolicy) {
		t.Errorf("规则指向已撤销设备: 得到 %v", err)
	}
	if _, err := f.adm.DeviceIP(ctx, b); err == nil {
		t.Error("DeviceIP 返回了已撤销设备的地址")
	}
	if ip, err := f.adm.DeviceIP(ctx, a); err != nil || ip != netip.MustParseAddr("10.77.0.2") {
		t.Errorf("DeviceIP: %s %v", ip, err)
	}
}

func TestParsePolicyFile(t *testing.T) {
	cases := []struct {
		name, in string
		ok       bool
		rules    int
	}{
		{"正常", `{"rules":[{"src":"a","dst":"b","proto":"tcp","port":22}]}`, true, 1},
		{"空规则", `{"rules":[]}`, true, 0},
		{"空对象", `{}`, true, 0},
		{"未知的顶层字段", `{"rules":[],"allow_all":true}`, false, 0},
		{"未知的规则字段", `{"rules":[{"src":"a","dst":"b","proto":"tcp","port":22,"ports":"1-65535"}]}`, false, 0},
		{"端口是字符串", `{"rules":[{"src":"a","dst":"b","proto":"tcp","port":"22"}]}`, false, 0},
		{"端口是小数", `{"rules":[{"src":"a","dst":"b","proto":"tcp","port":22.5}]}`, false, 0},
		{"不是 JSON", `rules: []`, false, 0},
		{"空文件", ``, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := admin.ParsePolicyFile([]byte(tc.in))
			if tc.ok {
				if err != nil || len(f.Rules) != tc.rules {
					t.Errorf("得到 %v", err)
				}
				return
			}
			if !errors.Is(err, admin.ErrPolicy) {
				t.Errorf("得到 %v，预期 ErrPolicy", err)
			}
		})
	}
}

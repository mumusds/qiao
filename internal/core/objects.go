package core

import (
	"bytes"
	"errors"
	"strconv"
)

// 本文件定义 M0-B 涉及的签名对象。字段以整数键编码，模式见 api/schema/objects.cddl。
// 时间一律为 UTC 的 Unix 秒。所有对象都带 NetworkID，Verify 会核对它。

// DeviceBinding 把设备的各用途公钥、虚拟地址与网络绑定在一起，由身份签发密钥签署（ID-01、ID-02）。
type DeviceBinding struct {
	NetworkID       string `cbor:"1,keyasint"`
	DeviceID        string `cbor:"2,keyasint"` // 不可变、不透明；也是隧道证书的 name
	VirtualIP       string `cbor:"3,keyasint"` // 单个 IPv4 地址
	TunnelPublicKey []byte `cbor:"4,keyasint"` // 隧道 DH 公钥，只用于握手
	AuthPublicKey   []byte `cbor:"5,keyasint"` // 授权签名公钥（device-auth）
	AuditPublicKey  []byte `cbor:"6,keyasint"` // 审计签名公钥（device-audit）
	CertFingerprint string `cbor:"7,keyasint"` // 当前隧道证书指纹，随续证变化
	BindingVersion  uint64 `cbor:"8,keyasint"`
	NameVersion     uint64 `cbor:"9,keyasint"` // 显示名是独立的带版本元数据，不在此对象内
	NotBefore       int64  `cbor:"10,keyasint"`
	NotAfter        int64  `cbor:"11,keyasint"`
}

func (DeviceBinding) MsgType() MsgType  { return MsgDeviceBinding }
func (b DeviceBinding) Network() string { return b.NetworkID }

// DeviceName 是一台设备的显示名：独立于设备绑定的带版本元数据（UX-01）。
// 初始名称在批准入网时由签发密钥签署；改名产生更高的 NameVersion（M2-A）。
// 名称只是显示属性：授权、判定、批准的继承都不看它，只看 device_id、身份公钥与地址。
type DeviceName struct {
	NetworkID   string `cbor:"1,keyasint"`
	DeviceID    string `cbor:"2,keyasint"`
	Name        string `cbor:"3,keyasint"` // 已规范化的显示名
	NameVersion uint64 `cbor:"4,keyasint"` // 从 1 起；不低于设备绑定里的 NameVersion 才采用
	IssuedAt    int64  `cbor:"5,keyasint"`
}

func (DeviceName) MsgType() MsgType  { return MsgDeviceName }
func (n DeviceName) Network() string { return n.NetworkID }

// EnrollmentRequest 由新设备用自己的授权签名密钥签署，证明持有该密钥并把三把公钥绑到同一次申请（ID-01）。
// 隧道 DH 密钥的持有证明在激活阶段通过认证握手完成，见 docs/dev/11。
type EnrollmentRequest struct {
	NetworkID       string `cbor:"1,keyasint"`
	Challenge       []byte `cbor:"2,keyasint"` // 网关按邀请下发的一次性挑战
	RequestedName   string `cbor:"3,keyasint"`
	TunnelPublicKey []byte `cbor:"4,keyasint"`
	AuthPublicKey   []byte `cbor:"5,keyasint"`
	AuditPublicKey  []byte `cbor:"6,keyasint"`
	CreatedAt       int64  `cbor:"7,keyasint"`
}

func (EnrollmentRequest) MsgType() MsgType  { return MsgEnrollmentRequest }
func (r EnrollmentRequest) Network() string { return r.NetworkID }

// StateHeader 是策略、成员、撤销三类内容对象共有的版本字段（POL-03）。
type StateHeader struct {
	NetworkID    string `cbor:"1,keyasint"`
	Generation   uint64 `cbor:"2,keyasint"` // 网络信任世代
	Version      uint64 `cbor:"3,keyasint"` // 单调递增
	ParentDigest []byte `cbor:"4,keyasint"` // 上一版本原始字节的 SHA-256；首版为空
	IssuedAt     int64  `cbor:"5,keyasint"`
	ExpiresAt    int64  `cbor:"6,keyasint"`
}

// Rule 是一条中央授权上限：来源设备可以申请访问目的设备的某协议端口。
type Rule struct {
	RuleID          string `cbor:"1,keyasint"`
	GrantGeneration uint64 `cbor:"2,keyasint"` // 授权世代；删除后重建必须递增
	SrcDeviceID     string `cbor:"3,keyasint"` // 设备编号，或 "*"
	DstDeviceID     string `cbor:"4,keyasint"`
	Proto           string `cbor:"5,keyasint"` // "tcp"、"udp"，或 "any"（端口须为 0）
	DstPort         uint16 `cbor:"6,keyasint"` // 0 表示任意端口
	MaxSeconds      uint64 `cbor:"7,keyasint"` // 0 表示允许永久
}

type PolicySnapshot struct {
	StateHeader
	MembershipVersion uint64 `cbor:"7,keyasint"`
	Rules             []Rule `cbor:"8,keyasint"`
}

func (PolicySnapshot) MsgType() MsgType  { return MsgPolicySnapshot }
func (p PolicySnapshot) Network() string { return p.NetworkID }

// PolicyView 是全量策略里与一台设备有关的那部分，由策略密钥签署，只发给这台设备（POL-07、ADR 0026）。
// 头部取自全量策略（ParentDigest 为空：视图不成链），PolicyDigest 指向它所派生自的全量策略原文。
// 只能由 NewPolicyView 构造；签名器与网关重算后逐字节比较。
type PolicyView struct {
	StateHeader
	MembershipVersion uint64 `cbor:"7,keyasint"`
	Rules             []Rule `cbor:"8,keyasint"`
	DeviceID          string `cbor:"9,keyasint"`  // 适用设备
	PolicyDigest      []byte `cbor:"10,keyasint"` // 全量策略原始字节的 SHA-256
}

func (PolicyView) MsgType() MsgType  { return MsgPolicyView }
func (v PolicyView) Network() string { return v.NetworkID }

// ViewRules 挑出与 device 有关的规则：来源或目的是它或 "*"。顺序与字段（含 RuleID、授权世代）不变。
// 本机只会用到“自己是来源或目的”的规则，一对设备的全部候选规则两端的视图里都有，
// 所以 MatchRule 在视图上与在全量上选出同一条（TestViewMatchesFull）。
func ViewRules(rules []Rule, device string) []Rule {
	var out []Rule
	for _, r := range rules {
		if r.SrcDeviceID == device || r.SrcDeviceID == AnyDevice || r.DstDeviceID == device || r.DstDeviceID == AnyDevice {
			out = append(out, r)
		}
	}
	return out
}

// NewPolicyView 从全量策略（已验签的内容与它的原始字节）构造一台设备的视图。
func NewPolicyView(full *PolicySnapshot, fullRaw []byte, device string) PolicyView {
	d := Digest(fullRaw)
	return PolicyView{
		StateHeader: StateHeader{NetworkID: full.NetworkID, Generation: full.Generation, Version: full.Version,
			IssuedAt: full.IssuedAt, ExpiresAt: full.ExpiresAt},
		MembershipVersion: full.MembershipVersion,
		Rules:             ViewRules(full.Rules, device),
		DeviceID:          device,
		PolicyDigest:      d[:],
	}
}

// SameView 报告 got 与按 full 重算的 device 视图逐字节相同（按规范编码比较）。
func SameView(got *PolicyView, full *PolicySnapshot, fullRaw []byte, device string) bool {
	want := NewPolicyView(full, fullRaw, device)
	a, err1 := encMode.Marshal(got)
	b, err2 := encMode.Marshal(want)
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// Snapshot 把视图换成策略快照的形状，供只关心规则与版本的地方（端点的 World）使用。
// 它不是签名对象，不能再编码去验签。
func (v *PolicyView) Snapshot() PolicySnapshot {
	return PolicySnapshot{StateHeader: v.StateHeader, MembershipVersion: v.MembershipVersion, Rules: v.Rules}
}

type MembershipSnapshot struct {
	StateHeader
	// 每个成员的 DeviceBinding 原始字节的 SHA-256，按 DeviceID 排序。
	Members []MemberRef `cbor:"7,keyasint"`
}

type MemberRef struct {
	DeviceID      string `cbor:"1,keyasint"`
	BindingDigest []byte `cbor:"2,keyasint"`
}

func (MembershipSnapshot) MsgType() MsgType  { return MsgMembership }
func (m MembershipSnapshot) Network() string { return m.NetworkID }

type RevocationState struct {
	StateHeader
	RevokedCertFingerprints []string `cbor:"7,keyasint"`
	RevokedDeviceIDs        []string `cbor:"8,keyasint"`
}

func (RevocationState) MsgType() MsgType  { return MsgRevocationState }
func (r RevocationState) Network() string { return r.NetworkID }

// ContentRef 是状态证明对一份内容对象的绑定：版本加原始字节摘要。
type ContentRef struct {
	Version uint64 `cbor:"1,keyasint"`
	Digest  []byte `cbor:"2,keyasint"`
}

// FreshnessProof 是状态签名器对“它已提交的当前状态”签发的短期证明（POL-05、POL-07）。
type FreshnessProof struct {
	NetworkID  string     `cbor:"1,keyasint"`
	Generation uint64     `cbor:"2,keyasint"`
	Sequence   uint64     `cbor:"3,keyasint"` // 签名器的提交序号，单调递增
	Scope      string     `cbor:"4,keyasint"` // 适用端点的 DeviceID；"*" 表示全网批次
	IssuedAt   int64      `cbor:"5,keyasint"`
	ExpiresAt  int64      `cbor:"6,keyasint"`
	Policy     ContentRef `cbor:"7,keyasint"`
	Membership ContentRef `cbor:"8,keyasint"`
	Revocation ContentRef `cbor:"9,keyasint"`
}

func (FreshnessProof) MsgType() MsgType  { return MsgFreshnessProof }
func (p FreshnessProof) Network() string { return p.NetworkID }

// 通配写法（ADR 0016）。不增加字段，旧版本遇到它们只会更严：跳过这条规则，或拒收这份申请。
const (
	// AnyDevice 用在规则的来源或目的：任意已入网设备。
	AnyDevice = "*"
	// ProtoAny 与端口 0 一起出现：全部 TCP 与 UDP 端口。
	ProtoAny = "any"
)

// ValidRuleScope 判定规则的协议端口写法：tcp/udp 加具体端口；tcp/udp 加 0（该协议任意单个端口）；any 加 0（全部）。
func ValidRuleScope(proto string, port uint16) bool {
	switch proto {
	case "tcp", "udp":
		return true
	case ProtoAny:
		return port == 0
	}
	return false
}

// ValidGrantScope 判定申请、决定、回执的协议端口写法：tcp/udp 加具体端口，或 any 加 0（这台设备的全部 TCP+UDP 端口）。
func ValidGrantScope(proto string, port uint16) bool {
	return ((proto == "tcp" || proto == "udp") && port != 0) || (proto == ProtoAny && port == 0)
}

// Wide 报告规则的来源或目的是否写成了任意设备。
func (r *Rule) Wide() bool { return r.SrcDeviceID == AnyDevice || r.DstDeviceID == AnyDevice }

// rank 给出这条规则对一次访问的贴合程度；-1 表示不覆盖。端口越具体越优先，其次是设备写得具体。
func (r *Rule) rank(src, dst, proto string, port uint16) int {
	if src == dst || !ValidRuleScope(r.Proto, r.DstPort) || !ValidGrantScope(proto, port) {
		return -1
	}
	if (r.SrcDeviceID != src && r.SrcDeviceID != AnyDevice) || (r.DstDeviceID != dst && r.DstDeviceID != AnyDevice) {
		return -1
	}
	n := 0
	switch {
	case r.Proto == ProtoAny: // 覆盖一切，含“全部端口”的申请
	case proto == ProtoAny:
		return -1 // “全部端口”的申请只有 any/0 的规则能覆盖
	case r.Proto != proto:
		return -1
	case r.DstPort == 0:
		n = 4
	case r.DstPort == port:
		n = 8
	default:
		return -1
	}
	if r.SrcDeviceID == src {
		n += 2
	}
	if r.DstDeviceID == dst {
		n++
	}
	return n
}

// MatchRule 找出覆盖这次访问的规则里最具体的一条；没有则为 nil（默认拒绝）。
func MatchRule(rules []Rule, src, dst, proto string, port uint16) *Rule {
	var best *Rule
	bestRank := -1
	for i := range rules {
		if n := rules[i].rank(src, dst, proto, port); n > bestRank {
			best, bestRank = &rules[i], n
		}
	}
	return best
}

// Relates 报告这条规则是否把 a、b 两台设备联系在一起（任一方向）。
func (r *Rule) Relates(a, b string) bool {
	if a == b || !ValidRuleScope(r.Proto, r.DstPort) {
		return false
	}
	m := func(pat, id string) bool { return pat == id || pat == AnyDevice }
	return (m(r.SrcDeviceID, a) && m(r.DstDeviceID, b)) || (m(r.SrcDeviceID, b) && m(r.DstDeviceID, a))
}

// RulePort 是策略文件与草稿里的端口：1～65535，或写成 "*" 表示任意端口。
// 缺省不写得到 0，是不合法的——漏写端口不会被当成任意端口。
type RulePort int

// RulePortAny 是 "*" 在内存里的值。
const RulePortAny RulePort = -1

func (p RulePort) MarshalJSON() ([]byte, error) {
	if p == RulePortAny {
		return []byte(`"*"`), nil
	}
	return []byte(strconv.Itoa(int(p))), nil
}

func (p *RulePort) UnmarshalJSON(b []byte) error {
	if string(b) == `"*"` {
		*p = RulePortAny
		return nil
	}
	n, err := strconv.Atoi(string(b))
	if err != nil || n < 1 || n > 65535 {
		return errors.New(`端口须为 1～65535 的数字或 "*"`)
	}
	*p = RulePort(n)
	return nil
}

// Wire 换成规则对象里的端口值。ok 为假：没写端口。
func (p RulePort) Wire() (port uint16, ok bool) {
	switch {
	case p == RulePortAny:
		return 0, true
	case p >= 1 && p <= 65535:
		return uint16(p), true
	}
	return 0, false
}

// RulePortOf 是 Wire 的反向。
func RulePortOf(port uint16) RulePort {
	if port == 0 {
		return RulePortAny
	}
	return RulePort(port)
}

package core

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
	SrcDeviceID     string `cbor:"3,keyasint"`
	DstDeviceID     string `cbor:"4,keyasint"`
	Proto           string `cbor:"5,keyasint"` // "tcp" 或 "udp"
	DstPort         uint16 `cbor:"6,keyasint"`
	MaxSeconds      uint64 `cbor:"7,keyasint"` // 0 表示允许永久
}

type PolicySnapshot struct {
	StateHeader
	MembershipVersion uint64 `cbor:"7,keyasint"`
	Rules             []Rule `cbor:"8,keyasint"`
}

func (PolicySnapshot) MsgType() MsgType  { return MsgPolicySnapshot }
func (p PolicySnapshot) Network() string { return p.NetworkID }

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

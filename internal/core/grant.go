package core

import (
	"errors"
	"unicode/utf8"
)

// 本文件定义授权流程的签名对象（UX-02、UX-03、POL-02～POL-04）。都由设备的授权密钥签署（device-auth），
// 接收方用对端已验证的设备绑定里的授权公钥验证。模式见 api/schema/objects.cddl。
//
// 流程：源端 A 签 AccessRequest → 目的端 B 签 Decision（批准 / 拒绝 / 撤回）→
// B 把批准确实应用到本机并读回之后签 Receipt（生效回执）→ A 验证回执后才显示“已允许”。
// 网关或任何中间人转述的“成功”都不算数。

// 决定的动作。
const (
	ActionApprove  = "approve"
	ActionDeny     = "deny"
	ActionWithdraw = "withdraw" // 批准之后撤回
)

// AccessRequest 是源端对“访问目的端某协议端口”的申请。同一申请的修改递增 Revision。
type AccessRequest struct {
	NetworkID       string `cbor:"1,keyasint"`
	Generation      uint64 `cbor:"2,keyasint"`  // 网络信任世代
	RequestID       string `cbor:"3,keyasint"`  // 源端生成的随机编号，全网唯一
	Revision        uint64 `cbor:"4,keyasint"`  // 从 1 起；取消也是一次修订
	SrcDeviceID     string `cbor:"5,keyasint"`  // 签名者
	DstDeviceID     string `cbor:"6,keyasint"`  // 接收者
	Proto           string `cbor:"7,keyasint"`  // "tcp"、"udp"，或 "any"（全部端口，ADR 0016）
	Port            uint16 `cbor:"8,keyasint"`  // 目的端口；Proto 为 "any" 时为 0
	Seconds         uint64 `cbor:"9,keyasint"`  // 申请的时长；0 表示永久
	RuleID          string `cbor:"10,keyasint"` // 所依据的中央规则
	GrantGeneration uint64 `cbor:"11,keyasint"` // 该规则的授权世代
	IssuedAt        int64  `cbor:"12,keyasint"`
	ExpiresAt       int64  `cbor:"13,keyasint"` // 待处理截止；过期后不得再批准
	Cancelled       bool   `cbor:"14,keyasint"` // 源端取消
	// Note 是申请说明（UX-02）：来源端操作者写给目的端的一句话，已按 identity.NormalizeNote 规范化，
	// 至多 200 个字符。只给人看，不参与任何判定。没有时省略：编码与没有这个字段的旧对象逐字节相同。
	Note string `cbor:"15,keyasint,omitempty"`
}

// MaxNoteRunes 是申请说明的字符上限（与 identity.NoteMaxRunes 相同；字符规则在 identity 里核对）。
const MaxNoteRunes = 200

func (AccessRequest) MsgType() MsgType  { return MsgAccessRequest }
func (r AccessRequest) Network() string { return r.NetworkID }

// Decision 是目的端对一份申请的决定。Seq 在同一申请上单调递增：
// 接收方只采用 Seq 高于已见值的对象，所以迟到或重放的旧批准、旧回执不能恢复权限。
type Decision struct {
	NetworkID       string `cbor:"1,keyasint"`
	Generation      uint64 `cbor:"2,keyasint"`
	RequestID       string `cbor:"3,keyasint"`
	Revision        uint64 `cbor:"4,keyasint"`
	SrcDeviceID     string `cbor:"5,keyasint"` // 申请者
	DstDeviceID     string `cbor:"6,keyasint"` // 签名者
	Proto           string `cbor:"7,keyasint"`
	Port            uint16 `cbor:"8,keyasint"`
	Action          string `cbor:"9,keyasint"`
	Seq             uint64 `cbor:"10,keyasint"`
	NotBefore       int64  `cbor:"11,keyasint"` // 批准起点：首次有效批准的时间，之后不重置（UX-06）
	NotAfter        int64  `cbor:"12,keyasint"` // 绝对截止；0 表示永久（仍受中央状态约束）
	RuleID          string `cbor:"13,keyasint"`
	GrantGeneration uint64 `cbor:"14,keyasint"`
	PolicyVersion   uint64 `cbor:"15,keyasint"` // 作出决定时本机生效的策略版本
	IssuedAt        int64  `cbor:"16,keyasint"`
}

func (Decision) MsgType() MsgType  { return MsgDecision }
func (d Decision) Network() string { return d.NetworkID }

// Receipt 是目的端的生效回执：批准已写进本机数据面并读回核实之后才签。
// 它绑定申请、双方身份与地址、方向（源 → 目的）、协议端口、批准起止与策略版本（UX-03）。
type Receipt struct {
	NetworkID       string `cbor:"1,keyasint"`
	Generation      uint64 `cbor:"2,keyasint"`
	RequestID       string `cbor:"3,keyasint"`
	Revision        uint64 `cbor:"4,keyasint"`
	SrcDeviceID     string `cbor:"5,keyasint"`
	DstDeviceID     string `cbor:"6,keyasint"` // 签名者
	SrcIP           string `cbor:"7,keyasint"`
	DstIP           string `cbor:"8,keyasint"`
	Proto           string `cbor:"9,keyasint"`
	Port            uint16 `cbor:"10,keyasint"`
	Seq             uint64 `cbor:"11,keyasint"` // 与所依据的批准决定相同
	NotBefore       int64  `cbor:"12,keyasint"`
	NotAfter        int64  `cbor:"13,keyasint"`
	RuleID          string `cbor:"14,keyasint"`
	GrantGeneration uint64 `cbor:"15,keyasint"`
	PolicyVersion   uint64 `cbor:"16,keyasint"`
	IssuedAt        int64  `cbor:"17,keyasint"`
}

func (Receipt) MsgType() MsgType  { return MsgReceipt }
func (r Receipt) Network() string { return r.NetworkID }

// PolicyAck 是端点对“某个策略版本在本机的应用结果”的签名确认（GW-03 三态的数据来源）。
type PolicyAck struct {
	NetworkID     string `cbor:"1,keyasint"`
	DeviceID      string `cbor:"2,keyasint"`
	PolicyVersion uint64 `cbor:"3,keyasint"`
	Applied       bool   `cbor:"4,keyasint"`
	Reason        string `cbor:"5,keyasint"` // 未应用时的原因，不含秘密
	IssuedAt      int64  `cbor:"6,keyasint"`
	// RevocationVersion 是本机已按其执行的撤销名单版本（T07：网站据此标出还没确认撤销的设备）；只在 Applied 为真时非零。
	// 为零时省略：不带它的确认与原先的编码逐字节相同。
	RevocationVersion uint64 `cbor:"7,keyasint,omitempty"`
}

func (PolicyAck) MsgType() MsgType  { return MsgPolicyAck }
func (a PolicyAck) Network() string { return a.NetworkID }

// TruncateReason 把说明文字截到至多 max 字节，且不截在一个字符中间（否则不是合法 UTF-8，签名对象解不开）。
func TruncateReason(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

var ErrBadGrantObject = errors.New("core: 授权对象字段不合法")

func validProtoPort(proto string, port uint16) bool { return ValidGrantScope(proto, port) }

// MaxGrantIDLen 是授权对象里各编号（申请、设备、规则）的长度上限，与审计批次对同名字段的上限相同：
// 收下的对象要记进审计事件，超长的编号会让含它的批次永远封不了。
const MaxGrantIDLen = 64

func idsOK(ids ...string) bool {
	for _, s := range ids {
		if len(s) > MaxGrantIDLen {
			return false
		}
	}
	return true
}

// Validate 检查申请的自洽性。签名、身份、过期由调用方结合上下文判断。
func (r *AccessRequest) Validate() error {
	if r.RequestID == "" || !idsOK(r.RequestID, r.SrcDeviceID, r.DstDeviceID, r.RuleID) || r.Revision == 0 || r.SrcDeviceID == "" || r.DstDeviceID == "" ||
		r.SrcDeviceID == r.DstDeviceID || !validProtoPort(r.Proto, r.Port) || r.RuleID == "" || r.GrantGeneration == 0 ||
		r.IssuedAt <= 0 || r.ExpiresAt <= r.IssuedAt || !utf8.ValidString(r.Note) || utf8.RuneCountInString(r.Note) > MaxNoteRunes {
		return ErrBadGrantObject
	}
	return nil
}

func (d *Decision) Validate() error {
	if d.RequestID == "" || !idsOK(d.RequestID, d.SrcDeviceID, d.DstDeviceID, d.RuleID) || d.Revision == 0 || d.SrcDeviceID == "" || d.DstDeviceID == "" || d.SrcDeviceID == d.DstDeviceID ||
		!validProtoPort(d.Proto, d.Port) || d.Seq == 0 || d.IssuedAt <= 0 {
		return ErrBadGrantObject
	}
	switch d.Action {
	case ActionApprove:
		if d.NotBefore <= 0 || (d.NotAfter != 0 && d.NotAfter <= d.NotBefore) || d.RuleID == "" || d.GrantGeneration == 0 {
			return ErrBadGrantObject
		}
	case ActionDeny, ActionWithdraw:
	default:
		return ErrBadGrantObject
	}
	return nil
}

func (r *Receipt) Validate() error {
	if r.RequestID == "" || !idsOK(r.RequestID, r.SrcDeviceID, r.DstDeviceID, r.RuleID) || r.Revision == 0 || r.SrcDeviceID == "" || r.DstDeviceID == "" || r.SrcDeviceID == r.DstDeviceID ||
		r.SrcIP == "" || r.DstIP == "" || !validProtoPort(r.Proto, r.Port) || r.Seq == 0 || r.NotBefore <= 0 ||
		(r.NotAfter != 0 && r.NotAfter <= r.NotBefore) || r.RuleID == "" || r.GrantGeneration == 0 || r.IssuedAt <= 0 {
		return ErrBadGrantObject
	}
	return nil
}

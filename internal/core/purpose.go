package core

import "fmt"

// Purpose 是签名密钥的用途。一把密钥只有一个用途，不得跨用途使用（ID-02）。
type Purpose string

const (
	PurposeIdentityIssue Purpose = "identity-issue" // 可信管理端：设备身份绑定
	PurposePolicy        Purpose = "policy"         // 可信管理端：策略、成员、撤销内容
	PurposeFreshness     Purpose = "freshness"      // 状态签名器：短期状态证明
	PurposeRelease       Purpose = "release"        // 发布者：发布清单
	PurposeReleaseRoot   Purpose = "release-root"   // 发布者：发布根（签发布根与轮换，ADR 0027）
	PurposeDeviceAuth    Purpose = "device-auth"    // 端点：入网请求、访问申请、决定、回执、撤回
	PurposeDeviceAudit   Purpose = "device-audit"   // 端点：审计批次
)

// MsgType 是签名对象的消息类型，写入受签名保护的头部。
type MsgType string

const (
	MsgDeviceBinding     MsgType = "qiao.device-binding.v1"
	MsgPolicySnapshot    MsgType = "qiao.policy-snapshot.v1"
	MsgPolicyView        MsgType = "qiao.policy-view.v1"
	MsgMembership        MsgType = "qiao.membership-snapshot.v1"
	MsgRevocationState   MsgType = "qiao.revocation-state.v1"
	MsgFreshnessProof    MsgType = "qiao.freshness-proof.v1"
	MsgEnrollmentRequest MsgType = "qiao.enrollment-request.v1"
	MsgIssuerRequest     MsgType = "qiao.issuer-request.v1"
	MsgDeviceRequest     MsgType = "qiao.device-request.v1"
	MsgAccessRequest     MsgType = "qiao.access-request.v1"
	MsgDecision          MsgType = "qiao.decision.v1"
	MsgReceipt           MsgType = "qiao.receipt.v1"
	MsgPolicyAck         MsgType = "qiao.policy-ack.v1"
	MsgDeviceName        MsgType = "qiao.device-name.v1"
	MsgAuditBatch        MsgType = "qiao.audit-batch.v1"
)

// msgPurpose 规定每种消息只能由哪种用途的密钥签署。未登记的消息类型一律拒绝。
var msgPurpose = map[MsgType]Purpose{
	MsgDeviceBinding:     PurposeIdentityIssue,
	MsgPolicySnapshot:    PurposePolicy,
	MsgPolicyView:        PurposePolicy,
	MsgMembership:        PurposePolicy,
	MsgRevocationState:   PurposePolicy,
	MsgFreshnessProof:    PurposeFreshness,
	MsgEnrollmentRequest: PurposeDeviceAuth,
	MsgIssuerRequest:     PurposeIdentityIssue,
	MsgDeviceRequest:     PurposeDeviceAuth,
	MsgAccessRequest:     PurposeDeviceAuth,
	MsgDecision:          PurposeDeviceAuth,
	MsgReceipt:           PurposeDeviceAuth,
	MsgPolicyAck:         PurposeDeviceAuth,
	MsgDeviceName:        PurposeIdentityIssue,
	MsgAuditBatch:        PurposeDeviceAudit,
}

// PurposeOf 返回签署某消息类型所需的密钥用途。
func PurposeOf(t MsgType) (Purpose, error) {
	p, ok := msgPurpose[t]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrUnknownMsgType, t)
	}
	return p, nil
}

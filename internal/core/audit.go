package core

import "errors"

// 审计批次（AUD-01、AUD-03；ADR 0017）。端点用独立的日志签名密钥（device-audit）签署，不用隧道密钥或授权密钥。
// 首版事件只有授权类：申请、送达、批准、生效、拒绝、撤回、到期。连接类事件另立任务卡。
// 事件只含元数据：没有业务正文，没有任何秘密。

// 授权事件的种类。来源端（方向 out）与目的端（方向 in）各自记录自己观察到的事。
const (
	AuditRequestSent      = "request.sent"      // out：本机签发了一份申请（新申请或新修订）
	AuditRequestCancelled = "request.cancelled" // out：本机取消了申请；in：对方取消了申请
	AuditRequestDelivered = "request.delivered" // out：对方确认已收下申请
	AuditRequestReceived  = "request.received"  // in：收到对方的申请（新申请或新修订）
	AuditRequestExpired   = "request.expired"   // in/out：申请过了待处理截止，没有人批准
	AuditGrantApproved    = "grant.approved"    // in：本机所有者批准
	AuditGrantApplied     = "grant.applied"     // in：规则确已写入数据面并读回，签发了生效回执
	AuditGrantActive      = "grant.active"      // out：本机验证并采用了对方的生效回执
	AuditGrantDenied      = "grant.denied"      // in：本机拒绝；out：收到对方的拒绝
	AuditGrantWithdrawn   = "grant.withdrawn"   // in：本机撤回；out：收到对方的撤回
	AuditGrantExpired     = "grant.expired"     // in/out：批准到期
	AuditGrantShortened   = "grant.shortened"   // in：本机缩短了已批准的时长；out：本机采用了对方缩短后的生效回执
)

// AuditEvent 是一条审计事件。
type AuditEvent struct {
	Seq           uint64 `cbor:"1,keyasint"`  // 本机队列内单调递增，从 1 起
	At            int64  `cbor:"2,keyasint"`  // 观察到的时刻（本机时钟，UTC 秒）
	Kind          string `cbor:"3,keyasint"`  // 上面的种类之一
	Direction     string `cbor:"4,keyasint"`  // "out"：本机是访问来源；"in"：本机是目的
	RequestID     string `cbor:"5,keyasint"`  //
	Revision      uint64 `cbor:"6,keyasint"`  //
	PeerDeviceID  string `cbor:"7,keyasint"`  // 对端设备编号
	Proto         string `cbor:"8,keyasint"`  // tcp、udp，或 any（全部端口）
	Port          uint16 `cbor:"9,keyasint"`  //
	Seconds       uint64 `cbor:"10,keyasint"` // 申请的时长；0 = 永久
	NotBefore     int64  `cbor:"11,keyasint"` // 批准的起点；未批准时为 0
	NotAfter      int64  `cbor:"12,keyasint"` // 批准的截止；0 = 永久或未批准
	RuleID        string `cbor:"13,keyasint"` // 所依据的中央规则
	PolicyVersion uint64 `cbor:"14,keyasint"` // 记录时本机生效的策略版本
}

// AuditBatch 是一批事件。同一设备的批次按 (QueueID, BatchSeq) 连成一条链：
// 每批写明上一批原文的摘要，中央据此发现缺口与改动。
type AuditBatch struct {
	NetworkID  string       `cbor:"1,keyasint"`
	Generation uint64       `cbor:"2,keyasint"`
	DeviceID   string       `cbor:"3,keyasint"`
	QueueID    string       `cbor:"4,keyasint"`  // 本机队列的标识：队列新建时随机生成。队列丢失后重建会得到新的标识，中央据此看出历史断开
	BootID     string       `cbor:"5,keyasint"`  // 签这一批的那次进程启动的标识
	BatchSeq   uint64       `cbor:"6,keyasint"`  // 队列内从 1 起连续递增
	PrevDigest []byte       `cbor:"7,keyasint"`  // 上一批原文的 SHA-256；BatchSeq 为 1 时为空
	FirstSeq   uint64       `cbor:"8,keyasint"`  // 本批首末事件的序号；事件序号在批次之间连续
	LastSeq    uint64       `cbor:"9,keyasint"`  //
	Events     []AuditEvent `cbor:"10,keyasint"` //
	IssuedAt   int64        `cbor:"11,keyasint"` //
}

func (AuditBatch) MsgType() MsgType  { return MsgAuditBatch }
func (b AuditBatch) Network() string { return b.NetworkID }

// MaxAuditBatchEvents 是一批最多装多少条事件。
const MaxAuditBatchEvents = 64

var ErrBadAuditBatch = errors.New("core: 审计批次字段不合法")

var auditKinds = map[string]bool{AuditRequestSent: true, AuditRequestCancelled: true, AuditRequestDelivered: true, AuditRequestReceived: true,
	AuditRequestExpired: true, AuditGrantApproved: true, AuditGrantApplied: true, AuditGrantActive: true, AuditGrantDenied: true,
	AuditGrantWithdrawn: true, AuditGrantExpired: true, AuditGrantShortened: true}

// Validate 检查批次的自洽性：序号连续、种类与范围合法、长度受限。签名与链由调用方核对。
func (b *AuditBatch) Validate() error {
	if b.DeviceID == "" || b.QueueID == "" || len(b.QueueID) > 64 || len(b.BootID) > 64 || b.BatchSeq == 0 || b.IssuedAt <= 0 ||
		len(b.Events) == 0 || len(b.Events) > MaxAuditBatchEvents || b.FirstSeq == 0 || b.LastSeq != b.FirstSeq+uint64(len(b.Events))-1 {
		return ErrBadAuditBatch
	}
	if (b.BatchSeq == 1) != (len(b.PrevDigest) == 0) || (len(b.PrevDigest) != 0 && len(b.PrevDigest) != 32) {
		return ErrBadAuditBatch
	}
	for i := range b.Events {
		e := &b.Events[i]
		if e.Seq != b.FirstSeq+uint64(i) || e.At <= 0 || !auditKinds[e.Kind] || (e.Direction != "out" && e.Direction != "in") ||
			e.RequestID == "" || len(e.RequestID) > 64 || e.PeerDeviceID == "" || len(e.PeerDeviceID) > 64 || e.PeerDeviceID == b.DeviceID ||
			!ValidGrantScope(e.Proto, e.Port) || len(e.RuleID) > 64 || (e.NotAfter != 0 && e.NotAfter <= e.NotBefore) {
			return ErrBadAuditBatch
		}
	}
	return nil
}

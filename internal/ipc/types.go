package ipc

import (
	"errors"
	"fmt"

	"github.com/mumusds/qiao/internal/grants"
)

// DefaultSocket 是本机接口套接字的默认路径（docs/dev/03）。
const DefaultSocket = "/run/qiao/qiaod.sock"

// SocketFor 给出状态目录对应的套接字路径：默认目录用系统路径；其他目录（测试、实验网里
// 同一台机器上的多个实例）用目录内的路径。显式给了 flag 时以它为准。
func SocketFor(dir, defaultDir, flag string) string {
	if flag != "" {
		return flag
	}
	if dir == defaultDir {
		return DefaultSocket
	}
	return dir + "/qiaod.sock"
}

// 状态的来源（UX-04：在线、许可、路径、服务连通性各自注明来源和时间）。
const (
	SourceLocal   = "local"   // 本机观察
	SourceGateway = "gateway" // 网关上报：只是提示，网关可以伪造，不参与任何授权判定
	SourcePeer    = "peer"    // 对端签名的对象
)

// Self 是本机身份。
type Self struct {
	DeviceID        string `json:"device_id"`
	Name            string `json:"name"`
	IP              string `json:"ip"`
	Fingerprint     string `json:"fingerprint"`      // 身份（授权公钥）指纹，不随续证变化
	CertFingerprint string `json:"cert_fingerprint"` // 当前隧道证书指纹，随续证变化
	CertNotAfter    int64  `json:"cert_not_after"`   // 当前隧道证书的截止时间
	// CertWarn：证书剩余有效期已不足 qiaod --cert-warn-before，界面提示联系管理员续证（T19）。
	CertWarn bool `json:"cert_warn,omitempty"`
}

// Peer 是一台对端及到它的数据路径。不含对端的真实地址。
type Peer struct {
	DeviceID        string `json:"device_id"`
	Name            string `json:"name,omitempty"` // 已验签的显示名；没有时界面显示组网地址
	IP              string `json:"ip"`
	Fingerprint     string `json:"fingerprint"`
	CertFingerprint string `json:"cert_fingerprint,omitempty"`
	// Related：与本机之间有中央规则（可以申请访问）。为假的只是成员目录里的条目。
	Related bool `json:"related"`
	// Path：direct 直连；relay 经自有网关中继；none 没有可用数据路径；
	// idle 尚未连接——与它还没有申请或授权往来，本机不主动探测（ADR 0016）。来源是本机观察。
	Path  string `json:"path,omitempty"`
	Since int64  `json:"since,omitempty"`
	// Online：网关上报的在线状态（online / stale / unknown）及其时间；没有资料时为 unknown。
	Online   string `json:"online,omitempty"`
	OnlineAt int64  `json:"online_at,omitempty"`
	// Reason：路径为 none 时最近的失败原因；Retry：本机每隔多少秒自动重试一次（规格 L328“报告该设备对不可达并退避重试”）。
	Reason string `json:"reason,omitempty"`
	Retry  int    `json:"retry,omitempty"`
}

// Status.Control、Status.Relay、Status.Signer、Status.Storage 的取值。
const (
	StorageGateway   = "gateway"
	StorageLocal     = "local"
	ControlOnline    = "online"
	ControlOffline   = "offline"
	RelayAvailable   = "available"
	RelayOff         = "off"
	RelayUnreachable = "unreachable"
	SignerOK         = "ok"
	SignerLate       = "late"
	Unknown          = "unknown"
)

// PathIdle 见 Peer.Path。
const PathIdle = "idle"

// 一行所处的阶段（UX-03）。许可、等待谁、执行失败分别表达，不合并成一个“状态”。
const (
	StageDraft       = "draft"        // 草稿，尚未发出
	StageQueued      = "queued"       // 已申请，尚未送达对端（对端不在线或路径不通，排队重送）
	StageWaitPeer    = "wait_peer"    // 已送达，待对端批准
	StageWaitMe      = "wait_me"      // 待本机处理
	StageApplyFailed = "apply_failed" // 本机已同意，规则未能生效：未签回执，来源端不会显示已允许
	StageWaitNotify  = "wait_notify"  // 本机已生效，回执或通知尚未送达对端
	StageAllowed     = "allowed"      // 已允许且此刻放行
	StageSuspended   = "suspended"    // 已允许，但此刻不放行（原因见 reason：证明过期、待与对端核对等）
	StageEnded       = "ended"        // 已拒绝 / 已取消 / 已撤回 / 已过期
)

// Service 是对已授权目标做的一次连接检查的结果。端口获得授权不等于服务正在监听（UX-04）。
type Service struct {
	// State：open 有服务应答；refused 对端主机拒绝（没有服务在监听）；timeout 无响应；
	// no_path 没有可用数据路径；not_allowed 此刻不放行，未检查；unsupported 不支持检查（UDP）。
	State string `json:"state"`
	At    int64  `json:"at"`
}

// Row 是两栏里的一行：授权库里的记录加上本机此刻的真实判定与显示所需的对端资料。
type Row struct {
	grants.Row
	Direction string `json:"direction"` // in：别人访问本机；out：本机访问别人
	// 嵌入的 Digest 在本机接口上是“卡片摘要”：申请原文摘要与对端此刻显示名一起的 SHA-256（见 cmd/qiaod 的 cardDigest）。
	// 对端改名后它随之变化，按旧卡片给出的修订与摘要不再匹配（UX-01、T19）。
	PeerName        string `json:"peer_name,omitempty"`
	PeerIP          string `json:"peer_ip"`
	PeerFingerprint string `json:"peer_fingerprint,omitempty"`
	Effective       bool   `json:"effective"`        // 本机此刻是否放行
	Reason          string `json:"reason,omitempty"` // 不放行的理由
	Stage           string `json:"stage"`
	StageText       string `json:"stage_text"` // 同一段文字供 CLI、托盘共用
	// CapSeconds 是中央策略对这条访问的上限；HasRule 为假表示中央没有覆盖它的规则。0 = 允许永久。
	CapSeconds uint64   `json:"cap_seconds"`
	HasRule    bool     `json:"has_rule"`
	Service    *Service `json:"service,omitempty"`
}

// CentralRule 是一条中央规则。Src、Dst 是设备编号或 "*"（任意设备）；Port 为 0 时，tcp/udp 表示该协议任意单个端口，
// any 表示可申请全部端口（ADR 0016）。MaxSeconds 是单次批准的上限，0 表示可永久。
type CentralRule struct {
	RuleID          string `json:"rule_id"`
	GrantGeneration uint64 `json:"grant_generation"`
	Src             string `json:"src"`
	Dst             string `json:"dst"`
	Proto           string `json:"proto"`
	Port            uint16 `json:"port"`
	MaxSeconds      uint64 `json:"max_seconds"`
}

// Status 是本机服务的运行状态。CLI、托盘使用同一份字段。不含秘密，不含真实地址。
type Status struct {
	UpdatedAt int64  `json:"updated_at"`
	Version   string `json:"version"` // qiaod 的程序版本（升级后的健康检查据此确认新程序已在运行）
	Self      Self   `json:"self"`
	Gateway   string `json:"gateway"` // connected / unreachable：到网关隧道（发现与中继）的会话，本机观察
	// Relay：available 可经网关中继；off 网关按配置不提供中继；unreachable 到网关隧道不通，无法中继。本机观察
	// （“不提供”来自网关的同步应答）。与各对端的当前路径分开显示（故障表第 1 行）。
	Relay string `json:"relay"`
	// Control：online 控制通路（HTTPS 同步）正常；offline 连续 3 次同步失败（“控制面离线”，故障表第 2 行），
	// 此时已建连接可用到 ProofValidUntil（安全截止）；unknown 启动后还没有成功同步过。本机观察。
	Control       string `json:"control"`
	PolicyVersion uint64 `json:"policy_version"`
	LastSyncOK    int64  `json:"last_sync_ok"`
	LastSyncError string `json:"last_sync_error,omitempty"`
	Peers         []Peer `json:"peers"`
	// 状态证明：截止时间（0 = 没有可用证明，业务全部拒绝）、提交序号、不可用的原因。
	ProofValidUntil int64  `json:"proof_valid_until"`
	ProofSequence   uint64 `json:"proof_sequence"`
	ProofProblem    string `json:"proof_problem,omitempty"`
	// ProofIssuedAt 是证明的签发时间。Signer：ok 证明按时续签；late 控制通路正常、证明却已超过寿命的一半没有续签，
	// 签名器可能停机（故障表第 4 行），到 ProofValidUntil 业务全部停止；unknown 无从判断（控制面不在线或还没有证明）。
	ProofIssuedAt int64  `json:"proof_issued_at,omitempty"`
	Signer        string `json:"signer"`
	// NoDataPath：控制通路正常，但到网关隧道（UDP）不通，与任何对端也没有直连——没有可用数据路径（NET-01）。
	// 首版不能只靠 HTTPS 组网；本地撤回照常可用。
	NoDataPath bool `json:"no_data_path,omitempty"`
	// Storage：gateway 网关的库写不进（同步时网关回 storage_unavailable），取不到新证明，已建连接按截止运行；
	// local 本机库写不进（磁盘已满或读写出错）。空 = 正常。有存储故障时 Signer 为 unknown（不把它说成签名器停机）。
	Storage  string `json:"storage,omitempty"`
	Outbound []Row  `json:"outbound"`
	Inbound  []Row  `json:"inbound"`
	// CentralRules 是本机策略视图里的中央规则：来源或目的是本机或“任意设备”的那些（POL-06、ADR 0026）。
	// 它们决定本机可以申请、可以批准什么；真正放行还要两端同意（Outbound、Inbound）。
	CentralRules []CentralRule `json:"central_rules"`
	// 待办数：入口待本机处理的、出口仍在等对端的。
	PendingIn  int `json:"pending_in"`
	PendingOut int `json:"pending_out"`
	// Unfinished 非空：最近一次下发规则失败，相关范围保持阻断（POL-04）。
	Unfinished string `json:"unfinished,omitempty"`
	// Halt 非空：本机此刻暂停全部业务访问的原因——时钟失信（POL-05）或启动时本机库写不进（规格 L279）。
	// 与 ProofProblem 分开：证明可能仍然有效，暂停的是本机这一端。
	Halt string `json:"halt,omitempty"`
	// Conflict 非空：运行中出现的组网网段冲突——冲突的本机接口或路由与前缀（规格 L220、CL-02）。
	// 冲突范围内的对端暂停组网通信，冲突消失后自动恢复；范围外的对端不受影响。
	Conflict string `json:"conflict,omitempty"`
	EventSeq int64  `json:"event_seq"` // 最新事件序号
	// Audit 是本机审计队列的概况（AUD-04）：未传到网关的批数、用量、是否已满。
	Audit grants.AuditStatus `json:"audit"`
	// 闸门丢弃计数：发往未获准地址的出站包、源地址不是本机的出站包、来自未获准来源的入站包。
	DropOutDst uint64 `json:"drop_out_dst"`
	DropOutSrc uint64 `json:"drop_out_src"`
	DropInSrc  uint64 `json:"drop_in_src"`
	// Caller 是服务端按内核凭据认定的调用者角色：read 或 operate。
	Caller string `json:"caller"`
}

// Link 是本机连接日志里的一条（勘误 D1、D2）：与某个对端的隧道何时建立、何时断开。只在本机，不上传。
type Link struct {
	grants.Link
	PeerName string `json:"peer_name,omitempty"`
	PeerIP   string `json:"peer_ip,omitempty"`
}

// 操作种类。
const (
	OpRequest  = "request"  // 出口：新建并发出申请
	OpDraft    = "draft"    // 出口：只建草稿
	OpSubmit   = "submit"   // 出口：发出草稿
	OpEdit     = "edit"     // 出口：修改（已发出的成为新修订，原批准作废）
	OpCancel   = "cancel"   // 出口：取消
	OpApprove  = "approve"  // 入口：批准
	OpDeny     = "deny"     // 入口：拒绝待处理的申请
	OpWithdraw = "withdraw" // 入口：立即阻断已批准的访问
	OpShorten  = "shorten"  // 入口：把已批准的截止提前到从现在起 seconds 之后（只能缩短）
	OpDelete   = "delete"   // 从列表删除已结束的行
)

// Op 是一次本机操作。
type Op struct {
	Kind      string `json:"kind"`
	ID        string `json:"id,omitempty"`
	Direction string `json:"direction,omitempty"` // delete 用：in / out
	Peer      string `json:"peer,omitempty"`      // 设备编号、组网地址或显示名
	Proto     string `json:"proto,omitempty"`
	Port      int    `json:"port,omitempty"`
	Seconds   uint64 `json:"seconds"`
	// Note 是申请说明（request、draft、edit；UX-02），至多 200 个字符，qiaod 按显示名的字符规则规范化。
	// edit 时不给表示不改，给空串表示删除说明。
	Note *string `json:"note,omitempty"`
	// 批准必须带：操作者所见申请的修订号与摘要。拒绝、撤回与缩短可以不带（收紧不应被拦住）；带了就必须相符。
	ExpectRevision uint64 `json:"expect_revision,omitempty"`
	ExpectDigest   string `json:"expect_digest,omitempty"`
	// OTP 是目的设备此刻的六位动态码（request、submit、edit；勘误 D4）。只随这一次提交送给目的设备一次，
	// 不落盘、不进日志。目的设备没有启用或码不对时，申请照常等对方的人处理。
	OTP string `json:"otp,omitempty"`
}

// OpResult 是操作结果。
type OpResult struct {
	RequestID string `json:"request_id"`
}

// 错误码。CLI 的退出码与之一一对应。
const (
	CodeBadRequest  = "bad_request"
	CodeForbidden   = "forbidden" // 调用者的 OS 账户无此权限
	CodeNotFound    = "not_found"
	CodeConflict    = "conflict"    // 申请已变化或状态不允许：重新查看后再操作
	CodeFailed      = "failed"      // 已受理但未能完成（例如规则未生效）
	CodeUnavailable = "unavailable" // 服务未运行或繁忙
)

// Error 是接口返回的错误。
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// Errf 构造一个带错误码的错误。
func Errf(code, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// AsError 把后端返回的错误归到错误码上。
func AsError(err error) *Error {
	var e *Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &e):
		return e
	case errors.Is(err, grants.ErrNotFound):
		return &Error{CodeNotFound, err.Error()}
	case errors.Is(err, grants.ErrBadRequest), errors.Is(err, grants.ErrDuration), errors.Is(err, grants.ErrNoPeer), errors.Is(err, grants.ErrNoRule),
		errors.Is(err, grants.ErrNotShorter):
		return &Error{CodeBadRequest, err.Error()}
	case errors.Is(err, grants.ErrState), errors.Is(err, grants.ErrStale), errors.Is(err, grants.ErrMismatch),
		errors.Is(err, grants.ErrDuplicate), errors.Is(err, grants.ErrTooManyPending), // 状态不允许：已有有效授权、待处理已到上限（UX-03）
		errors.Is(err, grants.ErrAuditFull): // 审计队列已满（AUD-04）：等日志传到网关后再试
		return &Error{CodeConflict, err.Error()}
	}
	return &Error{CodeFailed, err.Error()}
}

var stageText = map[string]string{
	StageDraft: "草稿", StageQueued: "已申请 · 待送达对端", StageWaitPeer: "已送达 · 待对端批准", StageWaitMe: "待本机处理",
	StageApplyFailed: "已同意 · 待生效（本机执行未完成）", StageWaitNotify: "已生效 · 待通知对端", StageAllowed: "✓ 已允许",
	StageSuspended: "已允许 · 当前不放行",
}

var endedText = map[string]string{grants.StDenied: "已拒绝", grants.StWithdrawn: "已撤回", grants.StCancelled: "已取消", grants.StExpired: "已过期"}

// Classify 由一行的记录状态、本机判定与是否仍在待发队列，得出它所处的阶段与显示文字。
// 绿勾（StageAllowed）只在“记录为已允许/已批准且已生效，且本机此刻判定放行”时出现（T27）。
func Classify(inbound bool, r *grants.Row, effective, queued bool) (stage, text string) {
	switch {
	case grants.Ended(r.State):
		text = endedText[r.State]
		// 本机拒绝或撤回的入口：另列通知进度（规格 L277）。阻断自本机执行时已生效，进度只说明对端是否已获知。
		if inbound && (r.State == grants.StDenied || r.State == grants.StWithdrawn) {
			if r.State == grants.StWithdrawn {
				text = "本机已阻断"
			}
			switch {
			case queued:
				text += " · 通知待发送"
			case r.NoticeAt > 0:
				text += " · 通知已送达"
			}
		}
		return StageEnded, text
	case r.State == grants.StDraft:
		stage = StageDraft
	case r.State == grants.StRequested && queued:
		stage = StageQueued
	case r.State == grants.StRequested:
		stage = StageWaitPeer
	case r.State == grants.StPending:
		stage = StageWaitMe
	case r.State == grants.StApproved && !r.Applied:
		stage = StageApplyFailed
	case !effective:
		stage = StageSuspended
	case inbound && queued:
		stage = StageWaitNotify
	case r.State == grants.StApproved || r.State == grants.StAllowed:
		stage = StageAllowed
	default:
		return StageEnded, r.State
	}
	return stage, stageText[stage]
}

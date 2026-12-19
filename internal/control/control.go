// Package control 是设备与可信管理端访问网关控制接口的客户端，以及双方共用的报文定义。
//
// 控制通路独立于业务隧道：走 TLS 1.3，目的地址是安装时固定的网关地址（PRIV-01），
// 服务端身份靠引导文件里的公钥指纹确认，不使用系统根证书、不访问任何公共服务。
// 通路只保护传输；经它取回的对象一律另行验签（docs/dev/11 第 5 节）。
//
// 需求：CL-01、GW-01、POL-05（冷启动控制通路不依赖业务授权）、PRIV-01。
package control

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
)

// 路径。邀请码与凭据只放请求体，不进 URL（GW-01、PRIV-01）。
const (
	PathHealth       = "/v1/health"
	PathEnroll       = "/v1/enroll"
	PathAdminPending = "/v1/admin/enroll/pending"
	PathAdminIssue   = "/v1/admin/enroll/issue"
	PathAdminReject  = "/v1/admin/enroll/reject"
	// 续证与改名（T19、ADR 0019）：签发端签好的新绑定与证书、新的显示名对象交给网关。
	PathAdminRenew = "/v1/admin/devices/renew"
	PathAdminName  = "/v1/admin/devices/name"
	// 签发端从备份恢复后取证据：网关手里的状态与全部登记（T10、ADR 0020）。只读。
	PathAdminStateExport = "/v1/admin/state/export"
	// 网关从备份恢复后补登它不知道的已签发设备（ADR 0020）。
	PathAdminRedeliver = "/v1/admin/devices/redeliver"

	PathAdminPolicy = "/v1/admin/policy/publish"
	// 网站提交的策略草稿：管理端拉取、处理（GW-03）。
	PathAdminDrafts       = "/v1/admin/policy/drafts"
	PathAdminDraftResolve = "/v1/admin/policy/drafts/resolve"
	PathState             = "/v1/state"
	PathSync              = "/v1/sync"
	// 状态提示（GW-03“常规推送加周期拉取”）：设备挂着的长轮询，网关收到新的一组状态即答，设备随即同步。
	PathWatch        = "/v1/watch"
	PathAuditBatches = "/v1/audit/batches"
	// 退网（CL-06、L343）：设备经控制通路告诉网关“我要退网”，网关记为待撤销，网站与 qiao-admin pending 列出。
	// 撤销仍由签发端做；这一步只是通知，不改变任何授权。
	PathLeave       = "/v1/leave"
	PathAdminLeaves = "/v1/admin/devices/leaves"

	ActionPolicy       = "policy.publish"
	ActionDrafts       = "policy.drafts"
	ActionDraftResolve = "policy.draft.resolve"
	ActionSync         = "sync"
	ActionWatch        = "state.watch"
	ActionAuditUpload  = "audit.upload"
	ActionPending      = "enroll.pending"
	ActionIssue        = "enroll.issue"
	ActionReject       = "enroll.reject"
	ActionRenew        = "device.renew"
	ActionName         = "device.name"
	ActionStateExport  = "state.export"
	ActionRedeliver    = "device.redeliver"
	ActionLeave        = "device.leave"
	ActionLeaves       = "device.leaves"

	MaxBody = 128 << 10
)

// EnrollRequest 是设备提交入网申请的请求体。
type EnrollRequest struct {
	Invite  string `json:"invite"`
	Request []byte `json:"request"` // 设备签名的 EnrollmentRequest 原文
}

// EnrollStatus 是入网申请的当前状态。
type EnrollStatus struct {
	EnrollmentID string `json:"enrollment_id"`
	State        string `json:"state"` // pending / issued / rejected
	Name         string `json:"name"`
	VirtualIP    string `json:"virtual_ip"`
	Binding      []byte `json:"binding,omitempty"`
	CertPEM      string `json:"cert_pem,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// AdminEnvelope 是管理调用的请求体：正文加上签发端对它的签名凭据。
type AdminEnvelope struct {
	Auth    []byte `json:"auth"`    // 签名的 IssuerRequest
	Payload []byte `json:"payload"` // 具体动作的 JSON 正文
}

type PendingItem struct {
	EnrollmentID string `json:"enrollment_id"`
	CandidateIP  string `json:"candidate_ip"`
	Request      []byte `json:"request"`
	CreatedAt    int64  `json:"created_at"`
}

type PendingResponse struct {
	Items []PendingItem `json:"items"`
}

type IssuePayload struct {
	EnrollmentID string `json:"enrollment_id"`
	Binding      []byte `json:"binding"`
	CertPEM      string `json:"cert_pem"`
	// Name 是签发密钥签署的显示名对象（core.DeviceName）。网关验签后保存并随同步下发。
	Name []byte `json:"name,omitempty"`
}

// RenewPayload 是续证的正文：签发端为同一设备签的新绑定与新证书。
type RenewPayload struct {
	Binding []byte `json:"binding"`
	CertPEM string `json:"cert_pem"`
}

// RedeliverPayload 是补登的正文：已签发设备的绑定、证书与显示名对象，全部由签发端签署（ADR 0020）。
type RedeliverPayload struct {
	Binding []byte `json:"binding"`
	CertPEM string `json:"cert_pem"`
	Name    []byte `json:"name"`
}

// NamePayload 是改名的正文：签发密钥签署的新显示名对象（core.DeviceName）。
type NamePayload struct {
	Name []byte `json:"name"`
}

type RejectPayload struct {
	EnrollmentID string `json:"enrollment_id"`
	Reason       string `json:"reason"`
}

// PolicyPayload 是发布策略的正文：签名的策略快照原文。
type PolicyPayload struct {
	Policy []byte `json:"policy"`
}

// SyncRequest 是设备同步请求：设备授权密钥签署的 DeviceRequest。
type SyncRequest struct {
	Auth []byte `json:"auth"`
	// Ack 可选：设备对“某个策略版本在本机的应用结果”的签名确认（qiao.policy-ack.v1，GW-03）。
	Ack []byte `json:"ack,omitempty"`
	// Version 可选：设备上报的程序版本。不签名，只供网站显示（L152）；网关只收合规的写法（ValidVersion）。
	Version string `json:"version,omitempty"`
}

// WatchRequest 是状态提示（长轮询）的请求体。Auth 是授权密钥签署的 DeviceRequest（动作 state.watch）；
// Sequence 是设备已知的状态序号。
type WatchRequest struct {
	Auth     []byte `json:"auth"`
	Sequence uint64 `json:"sequence"`
}

// WatchResponse 是状态提示的应答：网关当前的状态序号，大于请求里的即表示有新状态，设备应马上同步。
// 应答不带任何对象、不经签名，只是提示；设备照常经签名同步取得新状态并自己验证。网关恢复模式中答 0（不提示）。
type WatchResponse struct {
	Sequence uint64 `json:"sequence"`
}

// WatchHold 是网关挂住一次状态提示请求的最长时间。须短于客户端的整体超时（20 秒）与网关的写超时（30 秒）。
const WatchHold = 15 * time.Second

// MaxWatchers 是网关同时挂住的状态提示请求的上限。超出时回 429，设备改按同步周期拉取，只是慢一些。
const MaxWatchers = 2048

// LeaveRequest 是设备申请退网的请求体。Auth 是授权密钥签署的 DeviceRequest（动作 device.leave）。
type LeaveRequest struct {
	Auth []byte `json:"auth"`
}

// LeaveItem 是网关记下的一条退网申请：设备已申请退网、签发端还没有撤销它。
type LeaveItem struct {
	DeviceID    string `json:"device_id"`
	RequestedAt int64  `json:"requested_at"`
}

type LeavesResponse struct {
	Items []LeaveItem `json:"items"`
}

var versionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$`)

// ValidVersion 判断设备上报的程序版本是否是可以显示的写法（如 v1.0.0-rc.1、dev）。
func ValidVersion(v string) bool { return versionRE.MatchString(v) }

// AuditUpload 是设备上传审计批次的请求体（AUD-01、AUD-03；ADR 0017）。
// Auth 是授权密钥签署的 DeviceRequest（动作 audit.upload）；Batches 是日志签名密钥签署的批次原文，按批次序号递增。
type AuditUpload struct {
	Auth    []byte   `json:"auth"`
	Batches [][]byte `json:"batches"`
}

// 一份批次的处理结果。
const (
	AuditAccepted  = "accepted"  // 已保存
	AuditDuplicate = "duplicate" // 网关已有逐字节相同的一份
	AuditRejected  = "rejected"  // 拒收：签名不符、内容不合法，或与已保存的链矛盾
)

// AuditResult 与请求里的批次一一对应。
type AuditResult struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// AuditUploadResponse 是上传的应答。
type AuditUploadResponse struct {
	Results []AuditResult `json:"results"`
}

// MaxAuditUploadBatches 是一次请求最多带多少份批次。
const MaxAuditUploadBatches = 8

// StateBundle 是状态签名器交给网关转发的整组对象：一份全网的短期证明与它所绑定的全量策略、成员、撤销，
// 以及每台设备一份只适用于它的证明与它的策略视图（POL-05、POL-07、ADR 0026）。
// 上传不需要调用凭据：每份对象都有签名，网关逐份验证，版本与提交序号不回退；任何一份视图不对，整包拒收。
type StateBundle struct {
	Proof      []byte `json:"proof"`
	Policy     []byte `json:"policy"`
	Membership []byte `json:"membership"`
	Revocation []byte `json:"revocation"`
	// Views 是每台设备的证明与策略视图。成员与撤销与全网的那一组相同。
	Views []StateView `json:"views"`
	// AuditHeads：签名器要写独立检查点时置位（AUD-03、ADR 0020）。网关只在这份证明严格新于它已有的一份时
	// 在应答里给出各审计链的最新批次；重放旧证明拿不到。
	AuditHeads bool `json:"audit_heads,omitempty"`
}

// StateView 是一台设备的证明（适用范围是这台设备）与它的策略视图（策略密钥签署，ADR 0026）。
type StateView struct {
	DeviceID string `json:"device_id"`
	Proof    []byte `json:"proof"`
	Policy   []byte `json:"policy"`
}

// MaxStateViews 是一次推送最多带多少份视图（每台登记的设备一份）。
const MaxStateViews = 10000

// MaxStateBody 是状态推送（POST /v1/state）的请求体上限。每台设备一份视图与证明，JSON 里约 0.9 KiB；
// 1,000 台设备、100 条规则实测约 0.95 MiB（ADR 0026），这里留出约四倍余量。其他接口仍是 MaxBody。
const MaxStateBody = 4 << 20

// StateResult 是网关对状态推送的应答。AuditHeads 是各设备每条审计链最新一批的原文（设备的日志密钥签署）；
// 网关没有给出时为 null，给出了但一条链也没有时为空表。
type StateResult struct {
	AuditHeads [][]byte `json:"audit_heads"`
}

// MaxStateResult 是状态推送应答的上限：各链最新批次可能有几兆字节。
const MaxStateResult = 32 << 20

// SyncResponse 是网关给一台设备的同步数据。全部是签名对象的原文，设备逐个验证，不信网关的转述。
// Peers 只含与请求设备之间存在规则的对端的绑定（GW-02：只提供必要的信息）。
//
// Proof 是只适用于请求设备的证明，Policy 是这台设备的策略视图（ADR 0026），Membership、Revocation 是全网的；
// 四者是签名器证明所绑定的同一组对象。网关没有这台设备的证明与视图时四者都为空，设备此时不放行任何业务流量。
type SyncResponse struct {
	Policy     []byte   `json:"policy,omitempty"`
	Peers      [][]byte `json:"peers"`
	Proof      []byte   `json:"proof,omitempty"`
	Membership []byte   `json:"membership,omitempty"`
	Revocation []byte   `json:"revocation,omitempty"`
	// 成员目录（ADR 0008）。Directory 是与本机没有规则的其他成员的绑定，只在网关开启
	// directory.visible_to_members 时给出；Names 是可见设备（对端与目录）的显示名对象。
	// 两者都是签名对象，端点验签并对照成员快照后才显示。Presence 是网关自己观察到的同步时间，
	// 没有签名，只作提示，不参与任何判定。目录不含真实地址、策略或授权关系。
	Directory [][]byte   `json:"directory,omitempty"`
	Names     [][]byte   `json:"names,omitempty"`
	Presence  []Presence `json:"presence,omitempty"`
	// SelfBinding、SelfCert 是请求设备自己的绑定与隧道证书，取成员快照登记的那一份（T19）。
	// 端点按续证规则复核（同编号、同三把公钥、同地址、版本更高、根证书验过）才换上，验不过不采用。
	SelfBinding []byte `json:"self_binding,omitempty"`
	SelfCert    string `json:"self_cert,omitempty"`
	// AuditReceived 是网关对请求设备每条审计链已收到（或已过保留期删除）的最高批次序号（AUD-03）。
	// 端点发现网关落后于本机已确认的批次时（网关从备份恢复），把本机仍留存的那些批次重新上传。
	// 没有这一项（null）表示网关没有给出，端点什么也不做；空表表示网关一批也没有。
	AuditReceived []AuditHead `json:"audit_received"`
	// Recovering：网关处于恢复模式（ADR 0020），这份应答里什么都没有。设备不改动本机任何状态，
	// 继续按已接受的执行。不带签名：设备见到它只会少做事。
	Recovering bool `json:"recovering,omitempty"`
	// RelayOff：网关按配置不提供中继（relay: false）。不带签名，只用于显示中继健康（故障表“分别显示当前业务路径和中继健康”），
	// 不参与任何判定。没有这一项表示提供中继。
	RelayOff bool `json:"relay_off,omitempty"`
}

// AuditHead 是一条审计链在网关上的最高批次序号。
type AuditHead struct {
	QueueID  string `json:"queue_id"`
	BatchSeq uint64 `json:"batch_seq"`
}

// DraftRule 是策略草稿里的一条规则，与 qiao-admin policy 读取的策略文件同一格式。
type DraftRule struct {
	Src   string        `json:"src"`
	Dst   string        `json:"dst"`
	Proto string        `json:"proto"`
	Port  core.RulePort `json:"port"`
	Max   string        `json:"max,omitempty"`
}

// DraftFile 是草稿正文。
type DraftFile struct {
	Rules []DraftRule `json:"rules"`
}

// DurationText 把时长写成“8 小时”“1 小时 30 分钟”这样的中文；界面与差异文字都用它，
// 不直接显示 Go 的 8h0m0s。
func DurationText(d time.Duration) string {
	if d <= 0 {
		return "0 秒"
	}
	d = d.Round(time.Second)
	var parts []string
	if h := int(d / time.Hour); h > 0 {
		parts = append(parts, fmt.Sprintf("%d 小时", h))
	}
	if m := int(d % time.Hour / time.Minute); m > 0 {
		parts = append(parts, fmt.Sprintf("%d 分钟", m))
	}
	if s := int(d % time.Minute / time.Second); s > 0 {
		parts = append(parts, fmt.Sprintf("%d 秒", s))
	}
	return strings.Join(parts, " ")
}

// RuleLine 把一条规则写成一行文字。网站、管理端比较差异时都用这同一种写法。
func RuleLine(src, dst, proto string, port uint16, maxSeconds uint64) string {
	max := "不限时长"
	if maxSeconds > 0 {
		max = "单次最长 " + DurationText(time.Duration(maxSeconds)*time.Second)
	}
	return fmt.Sprintf("%s → %s  %s  %s", DeviceText(src), DeviceText(dst), ScopeText(proto, port, true), max)
}

// DeviceText 把规则里的 "*" 写成人话；其余原样。
func DeviceText(s string) string {
	if s == core.AnyDevice {
		return "任意设备"
	}
	return s
}

// ScopeText 把协议端口写成一段文字。rule 为真是中央规则的口径（tcp/0 表示该协议任意单个端口）。
func ScopeText(proto string, port uint16, rule bool) string {
	switch {
	case proto == core.ProtoAny:
		if rule {
			return "任意端口（可申请全部端口）"
		}
		return "全部端口"
	case port == 0 && rule:
		return proto + " 任意单个端口"
	}
	return fmt.Sprintf("%s/%d", proto, port)
}

// Line 给出草稿规则的一行文字。
func (r DraftRule) Line() string {
	var sec uint64
	if d, err := time.ParseDuration(r.Max); err == nil && d > 0 {
		sec = uint64(d / time.Second)
	}
	port, _ := r.Port.Wire()
	return RuleLine(r.Src, r.Dst, r.Proto, port, sec)
}

// Draft 是一份策略草稿：网站上提交的意图。它本身不是策略，签署与发布在可信管理端。
type Draft struct {
	ID            int64       `json:"id"`
	BaseVersion   uint64      `json:"base_version"`
	Rules         []DraftRule `json:"rules"`
	Note          string      `json:"note,omitempty"`
	Author        string      `json:"author"`
	State         string      `json:"state"` // pending / signed / rejected
	ResultVersion uint64      `json:"result_version,omitempty"`
	ResolvedBy    string      `json:"resolved_by,omitempty"`
	Reason        string      `json:"reason,omitempty"`
	CreatedAt     int64       `json:"created_at"`
	ResolvedAt    int64       `json:"resolved_at,omitempty"`
	// Stale：待处理，但已发布的版本已经越过它的基线；不能再签署，只能重提。
	Stale bool `json:"stale,omitempty"`
}

// Lines 给出草稿各条规则的文字，已排序。
func (d *Draft) Lines() []string {
	out := make([]string, 0, len(d.Rules))
	for _, r := range d.Rules {
		out = append(out, r.Line())
	}
	sort.Strings(out)
	return out
}

// DraftsRequest 列出草稿；ID 非零时只取这一份。All 为假时只列待处理的。
type DraftsRequest struct {
	ID  int64 `json:"id,omitempty"`
	All bool  `json:"all,omitempty"`
}

// MaxDraftsBody 是草稿列表应答的上限：网关一次最多列 200 份，每份规则部分不超过 64 KiB（dev/10“策略草稿大小”）。
// 用普通接口的 MaxBody 的话，两份大草稿就会让列表报“响应过大”。
const MaxDraftsBody = 16 << 20

type DraftsResponse struct {
	Published uint64  `json:"published"` // 网关当前发布的策略版本
	Drafts    []Draft `json:"drafts"`
}

// DraftResolve 把一份待处理的草稿记为已签署（附结果版本）或已拒绝（附原因）。
type DraftResolve struct {
	ID      int64  `json:"id"`
	State   string `json:"state"`
	Reason  string `json:"reason,omitempty"`
	Version uint64 `json:"version,omitempty"`
}

// Presence 是网关记录的一台设备最近一次通过认证的同步时间（网关上报，未签名）。
type Presence struct {
	DeviceID string `json:"device_id"`
	LastSync int64  `json:"last_sync"` // 0：从未同步
	// Tunnel：网关的隧道此刻与这台设备有没有已建立的会话，PresenceTunnelUp / PresenceTunnelDown；空 = 网关没有给出
	// （没有起隧道，或旧版网关）。与 LastSync 一样未签名、只作提示：端点只用它决定要不要重建自己到网关的会话
	// （qiaod --relay-reset-after），不参与放行与授权。
	Tunnel string `json:"tunnel,omitempty"`
}

const (
	PresenceTunnelUp   = "up"
	PresenceTunnelDown = "down"
)

type Health struct {
	NetworkID string `json:"network_id"`
	Time      int64  `json:"time"`
	// 以下由客户端按这次连接实际协商的结果填写，不来自应答正文。
	TLSVersion uint16      `json:"-"`
	TLSGroup   tls.CurveID `json:"-"`
}

// TLSGroups 是控制通路 TLS 唯一接受的密钥交换组：X25519MLKEM768（混合：X25519 加 ML-KEM-768，ADR 0023）。
// 客户端与控制服务两边都显式设定，只给经典组的一方握手失败，不会被降级到只有 X25519；
// 显式设定也不受 GODEBUG=tlsmlkem=0 影响（那个开关只改 Go 的默认列表）。后台网站不用它，浏览器各自协商。
func TLSGroups() []tls.CurveID { return []tls.CurveID{tls.X25519MLKEM768} }

// ServerTLS 是控制服务的 TLS 配置：只用 TLS 1.3 与 TLSGroups。
func ServerTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: TLSGroups()}
}

// APIError 是网关返回的错误。Code 稳定，供程序判断；Message 给人看。
type APIError struct {
	Status     int    `json:"-"`
	Code       string `json:"error"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion,omitempty"`
}

func (e *APIError) Error() string { return fmt.Sprintf("网关返回 %s：%s", e.Code, e.Message) }

// 错误码。
const (
	CodeInviteInvalid = "invite_invalid"
	CodeBadRequest    = "bad_request"
	CodeNameTaken     = "name_taken"
	CodePoolFull      = "pool_full"
	CodeNotFound      = "not_found"
	CodeState         = "state_conflict"
	CodeAdminAuth     = "admin_auth"
	CodeDeviceAuth    = "device_auth"
	CodeStale         = "stale_version"
	CodeInternal      = "internal"
	CodeRateLimited   = "rate_limited"        // 来源地址请求过于频繁（HTTP 429）
	CodeRecovering    = "recovering"          // 网关处于恢复模式（HTTP 409，ADR 0020）
	CodeRollback      = "rollback"            // 推送的状态低于网关已见过的（HTTP 409）
	CodeFork          = "fork"                // 推送的状态与网关已有的同一版本内容不同（HTTP 409）
	CodeStorage       = "storage_unavailable" // 网关的库写不进或读不出（磁盘已满、只读、读写出错；HTTP 503）
)

// StorageText 是网关存储故障时回给调用方的说明。
const StorageText = "网关存储故障：库写不进或读不出（磁盘已满、只读或读写出错）。已建连接按状态证明的截止运行；腾出空间或修复磁盘后自动恢复"

// ErrPin 表示对端出示的 TLS 公钥不是引导文件里登记的那一把。
var ErrPin = errors.New("control: 网关 TLS 公钥与引导信息中的指纹不符")

// ErrNegotiate 表示 TCP 连上了、TLS 没谈成：对端不接受 TLS 1.3 · X25519MLKEM768（版本过旧、只给经典组），
// 或者中间有改写 TLS 的设备。本机不会为了连上而退回经典组（ADR 0023、X02）。返回的错误带着 TLS 层的原话。
var ErrNegotiate = errors.New("control: 控制通路 TLS 协商失败：对端不接受 TLS 1.3 · X25519MLKEM768，本机不退回经典组")

// handshakeErr 把握手失败分成三类：公钥钉选不符（ErrPin）；网络层的失败（连接被重置、超时、对方直接关闭），原样返回；
// 其余都是 TLS 层的协商失败——对端发来告警，或本端发现对端选了不支持的组、版本，或对端说的不是 TLS。
func handshakeErr(err error) error {
	if errors.Is(err, ErrPin) {
		return ErrPin
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "remote error" { // 对端发来的 TLS 告警
		return fmt.Errorf("%w（%v）", ErrNegotiate, err)
	}
	if oe != nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	return fmt.Errorf("%w（%v）", ErrNegotiate, err)
}

// Client 是控制接口客户端。
type Client struct {
	base string
	http *http.Client
	// Version 是同步时上报的本机程序版本（只供网站显示，L152）；空表示不上报。
	Version string
}

// NewClient 创建只接受指定公钥指纹的客户端。
func NewClient(gatewayURL, pinHex string) (*Client, error) {
	pin, err := hex.DecodeString(pinHex)
	if err != nil || len(pin) != 32 {
		return nil, fmt.Errorf("control: 指纹格式不正确")
	}
	if !strings.HasPrefix(gatewayURL, "https://") {
		return nil, fmt.Errorf("control: 网关地址必须是 https://")
	}
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: TLSGroups(), // ADR 0023
		// 不用系统根证书链；身份完全由下面的公钥指纹比对确定。
		InsecureSkipVerify: true, //nolint:gosec // 见 VerifyPeerCertificate
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return ErrPin
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return ErrPin
			}
			got, _ := hex.DecodeString(keystore.TLSPin(leaf))
			if subtle.ConstantTimeCompare(got, pin) != 1 {
				return ErrPin
			}
			return nil
		},
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		Proxy: nil, // 不读环境变量里的代理：控制通路的目的地是固定的
		// 自己做 TLS 握手，以便把协商失败与网络不通分开报告（X02）。配置与 http.Transport 自己握手时相同。
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			c := cfg.Clone()
			if host, _, err := net.SplitHostPort(addr); err == nil {
				c.ServerName = host
			}
			hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			tc := tls.Client(raw, c)
			if err := tc.HandshakeContext(hctx); err != nil {
				raw.Close()
				return nil, handshakeErr(err)
			}
			return tc, nil
		},
		ForceAttemptHTTP2: false,
		MaxIdleConns:      2,
		IdleConnTimeout:   30 * time.Second,
	}
	return &Client{base: strings.TrimRight(gatewayURL, "/"), http: &http.Client{Transport: tr, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	return c.doLimit(ctx, method, path, in, out, MaxBody)
}

func (c *Client) doLimit(ctx context.Context, method, path string, in, out any, limit int) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, ErrPin) || strings.Contains(err.Error(), ErrPin.Error()) {
			return ErrPin
		}
		var ue *url.Error
		if errors.Is(err, ErrNegotiate) && errors.As(err, &ue) {
			return ue.Err // 去掉“Get https://…”这层包装：协商失败的原话本身已经说清楚
		}
		return fmt.Errorf("control: 无法连接网关 %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return err
	}
	if len(data) > limit {
		return fmt.Errorf("control: 响应过大")
	}
	if resp.StatusCode != http.StatusOK {
		ae := &APIError{Status: resp.StatusCode, Code: CodeInternal, Message: resp.Status}
		_ = json.Unmarshal(data, ae)
		return ae
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// Health 探测网关控制接口。
func (c *Client) Health(ctx context.Context) (*Health, error) {
	var h Health
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		if tc, ok := i.Conn.(*tls.Conn); ok {
			cs := tc.ConnectionState()
			h.TLSVersion, h.TLSGroup = cs.Version, cs.CurveID
		}
	}})
	return &h, c.do(ctx, http.MethodGet, PathHealth, nil, &h)
}

// Enroll 提交（或重复提交以查询）入网申请。
func (c *Client) Enroll(ctx context.Context, invite string, rawRequest []byte) (*EnrollStatus, error) {
	var s EnrollStatus
	return &s, c.do(ctx, http.MethodPost, PathEnroll, EnrollRequest{Invite: invite, Request: rawRequest}, &s)
}

// Signer 为管理调用生成凭据；由 internal/admin 实现。
type Signer interface {
	SignRequest(action string, body []byte) ([]byte, error)
}

func (c *Client) admin(ctx context.Context, s Signer, path, action string, payload, out any) error {
	return c.adminLimit(ctx, s, path, action, payload, out, MaxBody)
}

func (c *Client) adminLimit(ctx context.Context, s Signer, path, action string, payload, out any, limit int) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	auth, err := s.SignRequest(action, body)
	if err != nil {
		return err
	}
	return c.doLimit(ctx, http.MethodPost, path, AdminEnvelope{Auth: auth, Payload: body}, out, limit)
}

// Redeliver 把网关缺少的一台已签发设备重新交给网关。
func (c *Client) Redeliver(ctx context.Context, s Signer, p RedeliverPayload) error {
	return c.admin(ctx, s, PathAdminRedeliver, ActionRedeliver, p, nil)
}

// ExportState 取网关手里的状态与全部登记（检查点格式），供签发端核对。
func (c *Client) ExportState(ctx context.Context, s Signer) (*checkpoint.File, error) {
	var f checkpoint.File
	return &f, c.adminLimit(ctx, s, PathAdminStateExport, ActionStateExport, struct{}{}, &f, MaxStateResult)
}

// Pending 拉取等待签发的申请。
func (c *Client) Pending(ctx context.Context, s Signer) ([]PendingItem, error) {
	var r PendingResponse
	err := c.admin(ctx, s, PathAdminPending, ActionPending, struct{}{}, &r)
	return r.Items, err
}

// Issue 把签发结果送回网关。
func (c *Client) Issue(ctx context.Context, s Signer, p IssuePayload) error {
	return c.admin(ctx, s, PathAdminIssue, ActionIssue, p, nil)
}

// Renew 把续证结果交给网关。
func (c *Client) Renew(ctx context.Context, s Signer, p RenewPayload) error {
	return c.admin(ctx, s, PathAdminRenew, ActionRenew, p, nil)
}

// Rename 把新的显示名对象交给网关。
func (c *Client) Rename(ctx context.Context, s Signer, p NamePayload) error {
	return c.admin(ctx, s, PathAdminName, ActionName, p, nil)
}

func (c *Client) Reject(ctx context.Context, s Signer, p RejectPayload) error {
	return c.admin(ctx, s, PathAdminReject, ActionReject, p, nil)
}

// PublishPolicy 把签名的策略快照交给网关分发。
func (c *Client) PublishPolicy(ctx context.Context, s Signer, policy []byte) error {
	return c.admin(ctx, s, PathAdminPolicy, ActionPolicy, PolicyPayload{Policy: policy}, nil)
}

// Drafts 拉取网站提交的策略草稿。
func (c *Client) Drafts(ctx context.Context, s Signer, req DraftsRequest) (*DraftsResponse, error) {
	var r DraftsResponse
	return &r, c.adminLimit(ctx, s, PathAdminDrafts, ActionDrafts, req, &r, MaxDraftsBody)
}

// ResolveDraft 回报一份草稿的处理结果。
func (c *Client) ResolveDraft(ctx context.Context, s Signer, p DraftResolve) error {
	return c.admin(ctx, s, PathAdminDraftResolve, ActionDraftResolve, p, nil)
}

// Sync 拉取本设备的同步数据。auth 是设备签署的 DeviceRequest。
func (c *Client) Sync(ctx context.Context, auth []byte) (*SyncResponse, error) {
	return c.SyncAck(ctx, auth, nil)
}

// SyncAck 同步并顺带交上本机的策略应用确认。
func (c *Client) SyncAck(ctx context.Context, auth, ack []byte) (*SyncResponse, error) {
	var r SyncResponse
	err := c.do(ctx, http.MethodPost, PathSync, SyncRequest{Auth: auth, Ack: ack, Version: c.Version}, &r)
	return &r, err
}

// Watch 挂一次状态提示：known 是本机已知的状态序号，返回网关当前的序号（最长等 WatchHold）。
func (c *Client) Watch(ctx context.Context, auth []byte, known uint64) (uint64, error) {
	var r WatchResponse
	err := c.do(ctx, http.MethodPost, PathWatch, WatchRequest{Auth: auth, Sequence: known}, &r)
	return r.Sequence, err
}

// Leave 告诉网关本机要退网（CL-06）。网关记为待撤销；撤销由签发端执行。
func (c *Client) Leave(ctx context.Context, auth []byte) error {
	return c.do(ctx, http.MethodPost, PathLeave, LeaveRequest{Auth: auth}, nil)
}

// Leaves 列出已申请退网、还没有被撤销的设备。
func (c *Client) Leaves(ctx context.Context, s Signer) ([]LeaveItem, error) {
	var r LeavesResponse
	err := c.admin(ctx, s, PathAdminLeaves, ActionLeaves, struct{}{}, &r)
	return r.Items, err
}

// AuditUpload 上传审计批次。
func (c *Client) AuditUpload(ctx context.Context, auth []byte, batches [][]byte) (*AuditUploadResponse, error) {
	var r AuditUploadResponse
	err := c.do(ctx, http.MethodPost, PathAuditBatches, AuditUpload{Auth: auth, Batches: batches}, &r)
	return &r, err
}

// PushState 把签名器的一组对象交给网关。
func (c *Client) PushState(ctx context.Context, b StateBundle) (*StateResult, error) {
	var r StateResult
	err := c.doLimit(ctx, http.MethodPost, PathState, b, &r, MaxStateResult)
	return &r, err
}

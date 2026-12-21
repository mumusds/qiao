package grants

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/store"
)

// 本文件是授权状态机（UX-02～UX-07、POL-01～POL-04、CL-03）。
//
// 一台设备同时是别人的访问来源（出口，outbound）和别人的访问目的（入口，inbound）。
// 两张表各自保存本机见过的、验证过的签名对象原文与由它们推出的状态；状态只是索引，
// 每次判定都回到原文与当前的中央状态重新核对（judge）。
//
// 不变式：
//   - 默认拒绝。judge 的任何一项不成立都是拒绝。
//   - 目的端是执行点。入口行只有 state=approved 才可能放行；拒绝、撤回对该修订是终态，
//     想再次获准必须由源端提交新的修订，再由目的端重新批准。
//   - 来自对端的决定与回执只在 Seq 高于本行已见值时才被采用，所以迟到、重放的旧批准不能恢复权限。
//   - 批准的起点与绝对截止在第一次批准时确定，之后任何重送、重启、续租都不改它（UX-06）。
//   - 拒绝或撤回与它的待发通知在同一个事务里落盘（POL-04）。
//   - 已批准的截止只能提前（缩短，Shorten），不能推后；来源端只采用截止不晚于原截止的更新回执。

// Migrations 是授权库的模式。
var Migrations = []store.Migration{{Version: 1, SQL: `
CREATE TABLE outbound (
  request_id TEXT PRIMARY KEY,
  revision   INTEGER NOT NULL,
  peer       TEXT NOT NULL,
  proto      TEXT NOT NULL,
  port       INTEGER NOT NULL,
  seconds    INTEGER NOT NULL,
  rule_id    TEXT NOT NULL DEFAULT '',
  grant_gen  INTEGER NOT NULL DEFAULT 0,
  state      TEXT NOT NULL,
  seq        INTEGER NOT NULL DEFAULT 0,
  not_before INTEGER NOT NULL DEFAULT 0,
  not_after  INTEGER NOT NULL DEFAULT 0,
  expires    INTEGER NOT NULL DEFAULT 0,
  request_raw BLOB,
  notice_raw  BLOB,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL
);
CREATE TABLE inbound (
  request_id TEXT PRIMARY KEY,
  revision   INTEGER NOT NULL,
  peer       TEXT NOT NULL,
  proto      TEXT NOT NULL,
  port       INTEGER NOT NULL,
  seconds    INTEGER NOT NULL,
  rule_id    TEXT NOT NULL,
  grant_gen  INTEGER NOT NULL,
  state      TEXT NOT NULL,
  seq        INTEGER NOT NULL DEFAULT 0,
  not_before INTEGER NOT NULL DEFAULT 0,
  not_after  INTEGER NOT NULL DEFAULT 0,
  expires    INTEGER NOT NULL,
  applied    INTEGER NOT NULL DEFAULT 0,
  request_raw BLOB NOT NULL,
  notice_raw  BLOB,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL
);
CREATE TABLE outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  peer TEXT NOT NULL,
  request_id TEXT NOT NULL,
  kind INTEGER NOT NULL,
  raw BLOB NOT NULL,
  created INTEGER NOT NULL,
  UNIQUE (peer, request_id)
);
CREATE TABLE meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
CREATE TABLE intents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  args TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  result TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL
);
`}, {Version: 2, SQL: `
-- M1-D：本机操作改经本机受限接口（internal/ipc），意图表不再使用。
DROP TABLE intents;
-- hidden = 被操作者从列表里删除时的修订号 + 1（0 = 未删除）。同一申请出现新修订时自动重新显示。
ALTER TABLE outbound ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;
ALTER TABLE inbound ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;
-- 本机事件（OPS-04）：新申请、异常、越权尝试。seq 在新增与恢复时递增，供界面增量读取。
CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  seq INTEGER NOT NULL,
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL,
  resolved INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX events_key ON events (key);
CREATE INDEX events_seq ON events (seq);
`}}

// 行状态。
const (
	StDraft     = "draft"     // 出口：只在本机，尚未发出
	StRequested = "requested" // 出口：已发出，等目的端决定
	StAllowed   = "allowed"   // 出口：已验证目的端的生效回执
	StPending   = "pending"   // 入口：等本机决定
	StApproved  = "approved"  // 入口：本机已批准
	StDenied    = "denied"
	StWithdrawn = "withdrawn"
	StCancelled = "cancelled" // 源端取消
	StExpired   = "expired"
)

// 对端消息的种类。发送方自报，只用来选解析类型；真正的类型以签名头部为准。
const (
	KindRequest  = 1
	KindDecision = 2
	KindReceipt  = 3
	// KindRequestOTP 是“申请 + 动态码”（勘误 D4、ADR 0030）：6 个数字后面接签名申请原文。动态码不在签名对象里，
	// 也不进待发队列；不认识这个种类的旧版本会要求重送，重送时就是一份普通申请。
	KindRequestOTP = 4
	// KindOTPRefused 只出现在对 KindRequestOTP 的应答里（没有对象）：申请已收下，但没有凭动态码批准，仍等人处理。
	// 不说明原因。
	KindOTPRefused = 5
)

// 默认值（UX-06）。
const (
	// DefaultPendingTTL 是本机发出的申请等待批准的期限，过了对方就不能再批准（规格没有给数，取 24 小时）。
	// 可用 qiaod --request-ttl 改，允许范围 MinPendingTTL～MaxPendingTTL（docs/dev/10）。
	DefaultPendingTTL = 24 * time.Hour
	MinPendingTTL     = time.Hour          // 不短于最短的批准时长：留给对方查看与核对指纹的时间
	MaxPendingTTL     = 7 * 24 * time.Hour // 不让过时的申请长期挂着：其间中央规则与成员可能都已变化
	// DefaultMaxPendingPerPeer 是同一对端之间待处理申请的条数上限（UX-03“限制重复提交与通知频率”；
	// 规格没有给数，本项目取 10，见 docs/dev/10）。来源端超出时不提交，目的端超出时拒收、对方稍后重送。
	DefaultMaxPendingPerPeer = 10
	// 申请的默认时长：0 表示永久（直到任一方撤回）。规格 UX-06 的建议值是 8 小时；
	// 负责人决定默认取永久（ADR 0015）。中央上限更短时实际期限仍以上限为准，申请时可用 --for 另选。
	DefaultSeconds = 0
	clockSkew      = 30 * time.Second
)

var (
	ErrNotFound = errors.New("grants: 没有这条记录")
	ErrState    = errors.New("grants: 当前状态不允许这个操作")
	ErrNoRule   = errors.New("grants: 中央策略没有覆盖这次访问的规则：待管理员在中央策略里加上")
	ErrNoPeer   = errors.New("grants: 对端身份未知或无效")
	ErrNotForMe = errors.New("grants: 对象不是发给本机的，或签名者与内容不符")
	ErrStale    = errors.New("grants: 对象已过期或是旧版本")
	ErrDuration = errors.New("grants: 时长须为 1h、8h、24h 或 permanent，且不超过申请与中央上限")
	// ErrNotShorter：缩短后的截止不早于现在的截止。要延长须由来源端重新申请、目的端重新批准（UX-07）。
	ErrNotShorter = errors.New("grants: 只能缩短：新的截止须早于现在的截止；要延长请由对方重新申请")
	ErrMismatch   = errors.New("grants: 对象与本机记录的申请不一致")
	ErrNotFresh   = errors.New("grants: 没有有效的中央状态证明")
	ErrBadRequest = errors.New("grants: 参数不合法")
	// ErrDuplicate：同一对端、协议与端口已有有效授权（UX-03“直接定位原行”）。
	ErrDuplicate = errors.New("grants: 对这台设备的这个端口已有有效授权，不另行申请")
	// ErrTooManyPending：与这台设备之间待对方处理的申请已到上限（UX-03）。
	ErrTooManyPending = errors.New("grants: 与这台设备之间待处理的申请已到上限，等目的端处理一些之后再提交")
)

// World 是判定所依据的、已经验证过的当前中央状态。由调用方（internal/endpoint）
// 从本机落盘的签名对象重新验证后给出；本包不读文件、不联网。
type World struct {
	NetworkID  string
	Generation uint64
	Self       core.DeviceBinding
	Peers      map[string]core.DeviceBinding // 已由签发密钥验证、未撤销、在有效期内
	Policy     *core.PolicySnapshot          // nil：还没有策略
	// ValidUntil 是“状态证明与本机证书”两者较早的截止时刻。零值表示没有可用的证明：一律拒绝。
	ValidUntil time.Time
	// SelfRevoked：本机在已验签的撤销状态里，或证明可用但本机不在成员快照里。它与证明是否新鲜无关，
	// 所以 Evaluate 的“只差证明”（proofAssumed）不会把它当成可以自己恢复的情形。
	SelfRevoked bool
}

func (w *World) rule(src, dst, proto string, port uint16) *core.Rule {
	if w.Policy == nil {
		return nil
	}
	// 取最具体的一条：具体端口先于协议通配，再先于 any/0；“全部端口”的申请只有 any/0 能覆盖（ADR 0016）。
	return core.MatchRule(w.Policy.Rules, src, dst, proto, port)
}

func (w *World) policyVersion() uint64 {
	if w.Policy == nil {
		return 0
	}
	return w.Policy.Version
}

// peerKeys 只信任该对端绑定里的授权公钥。
func (w *World) peerKeys(id string) core.KeyResolver {
	b, ok := w.Peers[id]
	return func(keyID []byte) (core.TrustedKey, bool) {
		if !ok || len(b.AuthPublicKey) == 0 {
			return core.TrustedKey{}, false
		}
		if string(core.KeyID(core.PurposeDeviceAuth, b.AuthPublicKey)) != string(keyID) {
			return core.TrustedKey{}, false
		}
		return core.TrustedKey{Public: b.AuthPublicKey, Purpose: core.PurposeDeviceAuth}, true
	}
}

// Row 是出口或入口的一行。
type Row struct {
	RequestID string `json:"request_id"`
	Revision  uint64 `json:"revision"`
	Peer      string `json:"peer"` // 对端设备编号
	Proto     string `json:"proto"`
	Port      uint16 `json:"port"`
	Seconds   uint64 `json:"seconds"` // 申请的时长；0 = 永久
	RuleID    string `json:"rule_id"`
	GrantGen  uint64 `json:"grant_generation"`
	State     string `json:"state"`
	Seq       uint64 `json:"seq"`
	NotBefore int64  `json:"not_before"`
	NotAfter  int64  `json:"not_after"` // 0 = 永久
	Expires   int64  `json:"expires"`   // 待处理截止
	Applied   bool   `json:"applied"`   // 入口：批准已在本机数据面生效并签了回执
	// NoticeAt 是入口行最近一份拒绝或撤回通知被对端收下的时刻（0 = 还没送达；POL-04 规格 L277 的通知进度）。
	NoticeAt int64 `json:"notice_at,omitempty"`
	// Via 是入口行这次批准的方式：ViaOperator（本机操作者）或 ViaOTP（凭动态码，勘误 D4）。未批准时为空。
	Via     string `json:"via,omitempty"`
	Created int64  `json:"created"`
	Updated int64  `json:"updated"`
	// Digest 是本行所依据的签名申请原文的 SHA-256（十六进制）。本机批准时须回传它与修订号，
	// 保证批准的就是操作者看到的那一份（OPS-02）。草稿没有原文，为空。
	Digest string `json:"digest,omitempty"`
	// Note 是申请说明（UX-02）：来源端操作者写的一句话，已规范化。入口行取自已验签的申请原文。只给人看，不参与判定。
	Note string `json:"note,omitempty"`

	requestRaw, noticeRaw []byte
	hidden                uint64
}

// Book 是一台设备的授权库。
type Book struct {
	db     *store.DB
	signer core.Signer // 本机授权密钥；只读打开时为 nil
	now    func() time.Time

	mu sync.Mutex
	// synced 记录本次运行中已与目的端核对过的出口行。重启或与对端的路径断开后清空：
	// 重新连上以后，先同步对端的最新决定，再恢复出站（POL-04）。
	synced map[string]bool
	// auditMax 是审计队列的字节上限（AUD-04）；0 = 不限。
	auditMax int64
	// maxPending 是同一对端待处理申请的条数上限（UX-03）；0 = 不限。
	maxPending int
	// pendingTTL 是本机发出的申请等待批准的期限；0 = DefaultPendingTTL。
	pendingTTL time.Duration
	// historyKeep 是终态行的保留时长（historySet 为假时取 DefaultHistoryKeep；0 = 不清理）；pruned 是上次清理的时刻。
	historyKeep time.Duration
	historySet  bool
	pruned      int64
	// held 记录“本机已在数据面封住、但拒绝、撤回或取消还没能写进库”的申请（见 heldKey；值是操作者所见的修订号，0 = 不核对）。
	// 在写成功之前判定一律不放行（规格 L279“持久写入……失败时维持阻断并明确提示‘未完成’”）。只在内存：
	// 服务重启后库里仍是原状态，调用方须如实告诉操作者重启前要再操作一次。
	held map[heldKey]uint64
	// cuts 记录“本机判定已按更早的截止、但缩短还没写进库”的入口申请（见 Shorten）。与 held 一样只在内存，
	// 写成或遇到终态错误后撤掉；在此之前 JudgeIn 与 Evaluate 取库里截止与它两者中较早的。
	cuts map[string]cut
	// otp 是凭动态码批准的种子与参数（见 otp.go）；没有种子即未启用。
	otp otpState
}

// cut 是一次还没写进库的缩短：操作者所见的修订号与新截止（Unix 秒）。
type cut struct {
	rev   uint64
	until int64
}

// heldKey 区分入口（拒绝、撤回）与出口（取消）：同一个申请编号在两个方向上是两条记录。
type heldKey struct {
	out bool
	id  string
}

// SetPendingLimit 设定同一对端之间待处理申请的条数上限；0 表示不限。
func (b *Book) SetPendingLimit(n int) {
	b.mu.Lock()
	b.maxPending = n
	b.mu.Unlock()
}

// SetPendingTTL 设定本机发出的申请等待批准的期限（只影响之后签发的申请与取消）；0 表示取默认值。
// 范围由调用方核对（MinPendingTTL～MaxPendingTTL）。
func (b *Book) SetPendingTTL(d time.Duration) {
	b.mu.Lock()
	b.pendingTTL = d
	b.mu.Unlock()
}

func (b *Book) requestTTL() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pendingTTL <= 0 {
		return DefaultPendingTTL
	}
	return b.pendingTTL
}

func (b *Book) pendingLimit() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.maxPending
}

// CheckNotAllowed 在本机新建申请之前调用：同一对端、协议与端口已有“已允许”的出口记录时返回 ErrDuplicate
// （带那条记录的编号），由界面直接定位原行，不另建一条（UX-03）。只看已允许的：申请中的重复不拦，
// 由每对端的待处理上限限制。
func (b *Book) CheckNotAllowed(ctx context.Context, peer, proto string, port uint16) error {
	return b.db.View(ctx, func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRow(`SELECT request_id FROM outbound WHERE peer = ? AND proto = ? AND port = ? AND state = ? LIMIT 1`,
			peer, proto, port, StAllowed).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("%w：%s", ErrDuplicate, id)
	})
}

// newPerHour 是同一对端一小时内可以新开的申请编号数：待处理上限的 6 倍（默认 60）。待处理不设上限时按默认上限算。
func (b *Book) newPerHour() int {
	max := b.pendingLimit()
	if max <= 0 {
		max = DefaultMaxPendingPerPeer
	}
	return 6 * max
}

// tooManyPending 判断与 peer 之间（除 id 本身之外）处于 state 的记录是否已到上限。
func (b *Book) tooManyPending(tx *sql.Tx, table, peer, state, id string) error {
	max := b.pendingLimit()
	if max <= 0 {
		return nil
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM `+table+` WHERE peer = ? AND state = ? AND request_id <> ?`, peer, state, id).Scan(&n); err != nil {
		return err
	}
	if n >= max {
		return fmt.Errorf("%w（已有 %d 条）", ErrTooManyPending, n)
	}
	return nil
}

// Open 打开授权库。signer 为 nil 时只能读。
func Open(ctx context.Context, path string, signer core.Signer, now func() time.Time) (*Book, error) {
	if signer != nil && signer.Purpose() != core.PurposeDeviceAuth {
		return nil, errors.New("grants: 需要授权签名密钥")
	}
	db, err := store.Open(ctx, path, Migrations)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Book{db: db, signer: signer, now: now, synced: map[string]bool{}, held: map[heldKey]uint64{}, cuts: map[string]cut{}}, nil
}

func (b *Book) Close() error { return b.db.Close() }

const rowCols = `request_id, revision, peer, proto, port, seconds, rule_id, grant_gen, state, seq, not_before, not_after, expires, created, updated, request_raw, notice_raw, hidden, note`

func scanRow(sc interface{ Scan(...any) error }, r *Row, applied *int) error {
	dst := []any{&r.RequestID, &r.Revision, &r.Peer, &r.Proto, &r.Port, &r.Seconds, &r.RuleID, &r.GrantGen, &r.State, &r.Seq,
		&r.NotBefore, &r.NotAfter, &r.Expires, &r.Created, &r.Updated, &r.requestRaw, &r.noticeRaw, &r.hidden, &r.Note}
	if applied != nil {
		dst = append(dst, applied, &r.NoticeAt, &r.Via)
	}
	if err := sc.Scan(dst...); err != nil {
		return err
	}
	if r.requestRaw != nil {
		d := core.Digest(r.requestRaw)
		r.Digest = hex.EncodeToString(d[:])
	}
	return nil
}

func getRow(tx *sql.Tx, table, id string) (*Row, error) {
	r := &Row{}
	var err error
	if table == "inbound" {
		var ap int
		err = scanRow(tx.QueryRow(`SELECT `+rowCols+`, applied, notice_at, via FROM inbound WHERE request_id = ?`, id), r, &ap)
		r.Applied = ap != 0
	} else {
		err = scanRow(tx.QueryRow(`SELECT `+rowCols+` FROM outbound WHERE request_id = ?`, id), r, nil)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// listRows 读一张表的行。给了 states 时只读这些状态的：每秒都要走的路径（Evaluate、Rebind）只关心还没终结的行，
// 终态的申请行会一直攒着，不该让它们拖慢主循环。
func listRows(tx *sql.Tx, table string, states ...string) ([]Row, error) {
	q := `SELECT ` + rowCols
	if table == "inbound" {
		q += `, applied, notice_at, via`
	}
	q += ` FROM ` + table
	args := make([]any, len(states))
	if len(states) > 0 {
		q += ` WHERE state IN (?` + strings.Repeat(`,?`, len(states)-1) + `)`
		for i, st := range states {
			args[i] = st
		}
	}
	rows, err := tx.Query(q+` ORDER BY created, request_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Row{}
	for rows.Next() {
		var r Row
		if table == "inbound" {
			var ap int
			if err := scanRow(rows, &r, &ap); err != nil {
				return nil, err
			}
			r.Applied = ap != 0
		} else if err := scanRow(rows, &r, nil); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Outbound 与 Inbound 列出两栏（不含操作者已从列表里删除的行）。
func (b *Book) Outbound(ctx context.Context) (out []Row, err error) {
	err = b.db.View(ctx, func(tx *sql.Tx) error { out, err = listRows(tx, "outbound"); return err })
	return visible(out), err
}

func (b *Book) Inbound(ctx context.Context) (out []Row, err error) {
	err = b.db.View(ctx, func(tx *sql.Tx) error { out, err = listRows(tx, "inbound"); return err })
	return visible(out), err
}

func visible(rows []Row) []Row {
	out := rows[:0]
	for _, r := range rows {
		if r.hidden != r.Revision+1 {
			out = append(out, r)
		}
	}
	return out
}

// Ended 报告一行是否已是终态（不再可能放行）。
func Ended(state string) bool {
	switch state {
	case StDenied, StWithdrawn, StCancelled, StExpired:
		return true
	}
	return false
}

// Hide 把一条已结束的行从列表里删除（UX-07）。记录本身保留：它的序号水位仍用来拒绝旧对象。
// 仍可能放行的行不能删，须先撤回或取消。
func (b *Book) Hide(ctx context.Context, inbound bool, id string) error {
	table := "outbound"
	if inbound {
		table = "inbound"
	}
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, table, id)
		if err != nil {
			return err
		}
		if !Ended(r.State) && r.State != StDraft {
			return ErrState
		}
		_, err = tx.Exec(`UPDATE `+table+` SET hidden = ? WHERE request_id = ?`, r.Revision+1, id)
		return err
	})
}

// Queued 给出待发队列里还没送达对端的申请编号（界面据此区分“已送达”与“待送达”）。
func (b *Book) Queued(ctx context.Context) (map[string]bool, error) {
	items, err := b.PendingFor(ctx, "")
	out := make(map[string]bool, len(items))
	for _, o := range items {
		out[o.RequestID] = true
	}
	return out, err
}

func newID() string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(err)
	}
	return "req-" + hex.EncodeToString(raw[:])
}

func validSeconds(s uint64) bool {
	return s == 0 || s == 3600 || s == 8*3600 || s == 24*3600
}

func enqueue(tx *sql.Tx, peer, id string, kind int, raw []byte, now int64) error {
	_, err := tx.Exec(`INSERT INTO outbox (peer, request_id, kind, raw, created) VALUES (?,?,?,?,?)
		ON CONFLICT (peer, request_id) DO UPDATE SET kind = excluded.kind, raw = excluded.raw, created = excluded.created`,
		peer, id, kind, raw, now)
	return err
}

// migrationNote：申请说明（UX-02）。出口行是本机写的（草稿也有），入口行取自已验签的申请原文。
var migrationNote = store.Migration{Version: 6, SQL: `
ALTER TABLE outbound ADD COLUMN note TEXT NOT NULL DEFAULT '';
ALTER TABLE inbound ADD COLUMN note TEXT NOT NULL DEFAULT '';
`}

// SetNote 改一条草稿的申请说明（已按 identity.NormalizeNote 规范化；空串 = 没有说明）。说明随下一次提交签进申请，
// 所以只有草稿能改：已发出的申请先 Edit 成草稿再提交，目的端看到的是新修订。
func (b *Book) SetNote(ctx context.Context, id, note string) error {
	if n, err := identity.NormalizeNote(note); err != nil || n != note {
		return fmt.Errorf("%w：申请说明须已规范化（%v）", ErrBadRequest, err) // 调用方先用 identity.NormalizeNote
	}
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, "outbound", id)
		if err != nil {
			return err
		}
		if r.State != StDraft {
			return ErrState
		}
		_, err = tx.Exec(`UPDATE outbound SET note=?, updated=? WHERE request_id=?`, note, b.now().Unix(), id)
		return err
	})
}

// migrationNotice：入口行记拒绝或撤回通知被对端收下的时刻（M2-B，规格 L277、T06）。
var migrationNotice = store.Migration{Version: 5, SQL: `
ALTER TABLE inbound ADD COLUMN notice_at INTEGER NOT NULL DEFAULT 0;
`}

// ProbeWrite 试写一次本机库，顺带把墙上时钟的高水位（只升不降）记进去。
// 服务启动时用它确认库可写：写不进时无法保证之后的拒绝能落盘，调用方应当先封住全部业务
// （规格 L279“无法判断是否恢复了最新状态时封住相关范围”）。高水位供下次启动时发现时钟被往回拨（POL-05、T07）。
//
// reset 为真时直接写成此刻（不取较大值）：在当前时钟下重新取得可信状态之后用，免得一次错误的未来时刻让以后每次启动都判为失信。
func (b *Book) ProbeWrite(ctx context.Context, reset bool) error {
	q := `INSERT INTO meta (k, v) VALUES ('wall_high', ?) ON CONFLICT (k) DO UPDATE SET v = max(v, excluded.v)`
	if reset {
		q = `INSERT INTO meta (k, v) VALUES ('wall_high', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v`
	}
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(q, b.now().Unix())
		return err
	})
}

// StorageHealth 返回本机库的写入健康（T12；恢复的判定见 store.HealthSettle）。
func (b *Book) StorageHealth() store.Health { return b.db.Health() }

// WallHigh 返回本机库记下的墙上时钟高水位（Unix 秒；没有记录为 0）。
func (b *Book) WallHigh(ctx context.Context) (v int64, err error) {
	err = b.db.View(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT v FROM meta WHERE k = 'wall_high'`).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return
}

// ---------- 出口（本机是访问来源）----------

// Draft 新建一条草稿。草稿只在本机，不发给任何人（T27）。
func (b *Book) Draft(ctx context.Context, peer, proto string, port uint16, seconds uint64) (string, error) {
	if peer == "" || !core.ValidGrantScope(proto, port) || !validSeconds(seconds) {
		return "", ErrBadRequest
	}
	id, now := newID(), b.now().Unix()
	err := b.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO outbound (request_id, revision, peer, proto, port, seconds, state, created, updated)
			VALUES (?,0,?,?,?,?,?,?,?)`, id, peer, proto, port, seconds, StDraft, now, now)
		return err
	})
	return id, err
}

// Edit 修改一条出口记录的端口或时长。已发出的记录被改回草稿：原来的许可立即不再使用，
// 需要重新 Submit 并由目的端重新批准（扩权须重审，T28）。
func (b *Book) Edit(ctx context.Context, id, proto string, port uint16, seconds uint64) error {
	if !core.ValidGrantScope(proto, port) || !validSeconds(seconds) {
		return ErrBadRequest
	}
	b.mu.Lock()
	delete(b.synced, id)
	b.mu.Unlock()
	err := b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, "outbound", id)
		if err != nil {
			return err
		}
		if r.State == StCancelled {
			return ErrState
		}
		_, err = tx.Exec(`UPDATE outbound SET proto=?, port=?, seconds=?, state=?, not_before=0, not_after=0, notice_raw=NULL, updated=?
			WHERE request_id=?`, proto, port, seconds, StDraft, b.now().Unix(), id)
		return err
	})
	if err == nil {
		b.unhold(heldKey{out: true, id: id}) // 操作者之后改了这条记录：此前没写成的取消作废
	}
	return err
}

// Rebind 处理“申请发出之后、对方批准之前，覆盖它的中央规则换了”的情况：按当前规则把申请重新签成新修订。
//
// 一份申请写明它依据的规则与授权世代，目的端只收与自己所见规则一致的申请。规则换了（管理员加了更具体的规则，
// 或把默认规则换成具体规则，ADR 0016）之后，旧修订会被一直拒收。申请还没有人批准过，重新签发不改变任何人的决定；
// 已经批准过的不在此列——依据的规则变了，须由人重新申请、重新批准（只紧不松）。
// 当前没有规则覆盖的申请原样留着，界面会说明原因。返回重新签发的条数。
func (b *Book) Rebind(ctx context.Context, w *World) (int, error) {
	if b.signer == nil {
		return 0, nil
	}
	var rows []Row
	err := b.db.View(ctx, func(tx *sql.Tx) (err error) { rows, err = listRows(tx, "outbound", StRequested); return })
	if err != nil {
		return 0, err
	}
	n := 0
	var first error
	for i := range rows {
		r := &rows[i]
		if r.State != StRequested || b.isHeld(heldKey{out: true, id: r.RequestID}) {
			continue // 取消还没写成的不重签：那会让对端以为申请仍然有效
		}
		rule := w.rule(w.Self.DeviceID, r.Peer, r.Proto, r.Port)
		if rule == nil || (rule.RuleID == r.RuleID && rule.GrantGeneration == r.GrantGen) {
			continue
		}
		// 一条重签不成（比如新规则不再覆盖它）不拦住后面的：各条互不相干。错误留到最后报第一条。
		if err := b.Submit(ctx, w, r.RequestID); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		n++
	}
	return n, first
}

// Submit 把草稿（或被拒、过期、撤回后的记录）签成新的修订并放进待发队列。
// 中央策略里没有覆盖它的规则时拒绝（“待中央处理”）。
func (b *Book) Submit(ctx context.Context, w *World, id string) error {
	err := b.submit(ctx, w, id)
	if err == nil {
		b.unhold(heldKey{out: true, id: id}) // 操作者重新提交：此前没写成的取消作废
	}
	return err
}

func (b *Book) submit(ctx context.Context, w *World, id string) error {
	if b.signer == nil {
		return ErrState
	}
	now := b.now()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, "outbound", id)
		if err != nil {
			return err
		}
		if r.State == StCancelled {
			return ErrState
		}
		if err := b.auditRoom(tx); err != nil {
			return err
		}
		if _, ok := w.Peers[r.Peer]; !ok {
			return ErrNoPeer
		}
		rule := w.rule(w.Self.DeviceID, r.Peer, r.Proto, r.Port)
		if rule == nil {
			return ErrNoRule
		}
		if r.State != StRequested { // 已在等对方的那一条重新签发（规则换了）不算新提交
			if err := b.tooManyPending(tx, "outbound", r.Peer, StRequested, id); err != nil {
				return err
			}
		}
		req := core.AccessRequest{NetworkID: w.NetworkID, Generation: w.Generation, RequestID: id, Revision: r.Revision + 1,
			SrcDeviceID: w.Self.DeviceID, DstDeviceID: r.Peer, Proto: r.Proto, Port: r.Port, Seconds: r.Seconds,
			RuleID: rule.RuleID, GrantGeneration: rule.GrantGeneration, IssuedAt: now.Unix(), ExpiresAt: now.Add(b.requestTTL()).Unix(), Note: r.Note}
		raw, err := core.Sign(b.signer, req)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE outbound SET revision=?, rule_id=?, grant_gen=?, state=?, not_before=0, not_after=0, expires=?,
			request_raw=?, notice_raw=NULL, updated=? WHERE request_id=?`,
			req.Revision, rule.RuleID, rule.GrantGeneration, StRequested, req.ExpiresAt, raw, now.Unix(), id); err != nil {
			return err
		}
		r.Revision, r.RuleID, r.NotBefore, r.NotAfter = req.Revision, rule.RuleID, 0, 0
		if err := note(tx, core.AuditRequestSent, "out", r, now.Unix(), w.policyVersion()); err != nil {
			return err
		}
		return enqueue(tx, r.Peer, id, KindRequest, raw, now.Unix())
	})
}

// Cancel 取消一条出口记录。草稿直接删除；已发出的签一份“已取消”的修订通知目的端，
// 本机立即不再使用这条许可（不等对端确认）。
//
// 写库失败（磁盘满等）时这条记录记为 held：判定一律不放行，RetryHeld 会继续重写（规格 L279；A 撤回出站同样先在本机执行）。
func (b *Book) Cancel(ctx context.Context, w *World, id string) error {
	return b.holding(heldKey{out: true, id: id}, 0, func() error { return b.cancel(ctx, w, id) })
}

func (b *Book) cancel(ctx context.Context, w *World, id string) error {
	b.mu.Lock()
	delete(b.synced, id)
	b.mu.Unlock()
	now := b.now()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, "outbound", id)
		if err != nil {
			return err
		}
		if r.State == StDraft && r.Revision == 0 {
			_, err := tx.Exec(`DELETE FROM outbound WHERE request_id=?`, id)
			return err
		}
		if r.State == StCancelled {
			return nil
		}
		if b.signer == nil {
			return ErrState
		}
		req := core.AccessRequest{NetworkID: w.NetworkID, Generation: w.Generation, RequestID: id, Revision: r.Revision + 1,
			SrcDeviceID: w.Self.DeviceID, DstDeviceID: r.Peer, Proto: r.Proto, Port: r.Port, Seconds: r.Seconds,
			RuleID: orDash(r.RuleID), GrantGeneration: max(r.GrantGen, 1), IssuedAt: now.Unix(), ExpiresAt: now.Add(b.requestTTL()).Unix(), Cancelled: true}
		raw, err := core.Sign(b.signer, req)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE outbound SET revision=?, state=?, request_raw=?, updated=? WHERE request_id=?`,
			req.Revision, StCancelled, raw, now.Unix(), id); err != nil {
			return err
		}
		r.Revision, r.NotBefore, r.NotAfter = req.Revision, 0, 0
		if err := note(tx, core.AuditRequestCancelled, "out", r, now.Unix(), w.policyVersion()); err != nil {
			return err
		}
		return enqueue(tx, r.Peer, id, KindRequest, raw, now.Unix())
	})
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---------- 入口（本机是访问目的）----------

func (b *Book) nextSeq(tx *sql.Tx) (uint64, error) {
	if _, err := tx.Exec(`INSERT INTO meta (k, v) VALUES ('seq', 1) ON CONFLICT (k) DO UPDATE SET v = v + 1`); err != nil {
		return 0, err
	}
	var v uint64
	err := tx.QueryRow(`SELECT v FROM meta WHERE k = 'seq'`).Scan(&v)
	return v, err
}

// Approve 批准一条待处理的入口申请。seconds 是本机愿意给的时长（0 = 永久）；
// 实际截止取“申请的时长、本机选择、中央上限”三者中最短的，从现在起算，此后不再改变。
// 返回后规则尚未生效：调用方把 Effective 的结果写进数据面并读回，再调用 MarkApplied 签回执。
func (b *Book) Approve(ctx context.Context, w *World, id string, seconds uint64) error {
	err := b.approve(ctx, w, id, seconds)
	if err == nil {
		b.unhold(heldKey{id: id}) // 操作者重新批准：此前没写成的拒绝或撤回作废
	}
	return err
}

func (b *Book) approve(ctx context.Context, w *World, id string, seconds uint64) error {
	if b.signer == nil {
		return ErrState
	}
	if !validSeconds(seconds) {
		return ErrDuration
	}
	now := b.now()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, "inbound", id)
		if err != nil {
			return err
		}
		return b.approveTx(tx, w, r, seconds, ViaOperator, now)
	})
}

// approveTx 在调用方的事务里批准入口行 r。via 记下这次批准是谁做的（操作者，或凭动态码，见 otp.go）。
func (b *Book) approveTx(tx *sql.Tx, w *World, r *Row, seconds uint64, via string, now time.Time) error {
	id := r.RequestID
	if r.State == StApproved {
		return nil // 重复批准不重置起点与截止
	}
	if r.State != StPending {
		return ErrState // 拒绝、撤回、取消、过期之后，须由源端提交新的修订
	}
	if now.Unix() >= r.Expires {
		return ErrStale // 申请已过待处理截止：不批准；Sweep 会把它标为过期
	}
	if err := b.auditRoom(tx); err != nil {
		return err
	}
	if ok, why := judgeCentral(w, r.Peer, w.Self.DeviceID, r, now); !ok {
		return fmt.Errorf("%w：%s", ErrState, why)
	}
	rule := w.rule(r.Peer, w.Self.DeviceID, r.Proto, r.Port)
	life := minDuration(r.Seconds, seconds, rule.MaxSeconds)
	notAfter := int64(0)
	if life != 0 {
		notAfter = now.Unix() + int64(life)
	}
	seq, err := b.nextSeq(tx)
	if err != nil {
		return err
	}
	d := core.Decision{NetworkID: w.NetworkID, Generation: w.Generation, RequestID: id, Revision: r.Revision,
		SrcDeviceID: r.Peer, DstDeviceID: w.Self.DeviceID, Proto: r.Proto, Port: r.Port, Action: core.ActionApprove, Seq: seq,
		NotBefore: now.Unix(), NotAfter: notAfter, RuleID: r.RuleID, GrantGeneration: r.GrantGen,
		PolicyVersion: w.policyVersion(), IssuedAt: now.Unix()}
	raw, err := core.Sign(b.signer, d)
	if err != nil {
		return err
	}
	// 批准决定先落盘（applied=0，等同“待放行”）；回执在生效之后才签。
	if _, err = tx.Exec(`UPDATE inbound SET state=?, seq=?, not_before=?, not_after=?, applied=0, notice_raw=?, via=?, updated=? WHERE request_id=?`,
		StApproved, seq, d.NotBefore, d.NotAfter, raw, via, now.Unix(), id); err != nil {
		return err
	}
	r.NotBefore, r.NotAfter = d.NotBefore, d.NotAfter
	return note(tx, core.AuditGrantApproved, "in", r, now.Unix(), w.policyVersion())
}

// minDuration 取若干时长中最短的；0 表示不限。全为 0 时返回 0（永久）。
func minDuration(vals ...uint64) uint64 {
	var m uint64
	for _, v := range vals {
		if v != 0 && (m == 0 || v < m) {
			m = v
		}
	}
	return m
}

// MarkApplied 在批准确实写进数据面并读回核实之后调用：签发生效回执并放进待发队列。
// 只对仍处于“已批准、未签回执”的行生效；其间若已被拒绝或撤回，什么也不做。
func (b *Book) MarkApplied(ctx context.Context, w *World, id string) error {
	if b.signer == nil {
		return ErrState
	}
	now := b.now()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, "inbound", id)
		if err != nil {
			return err
		}
		if r.State != StApproved || r.Applied {
			return nil
		}
		peer, ok := w.Peers[r.Peer]
		if !ok {
			return ErrNoPeer
		}
		rc := core.Receipt{NetworkID: w.NetworkID, Generation: w.Generation, RequestID: id, Revision: r.Revision,
			SrcDeviceID: r.Peer, DstDeviceID: w.Self.DeviceID, SrcIP: peer.VirtualIP, DstIP: w.Self.VirtualIP,
			Proto: r.Proto, Port: r.Port, Seq: r.Seq, NotBefore: r.NotBefore, NotAfter: r.NotAfter,
			RuleID: r.RuleID, GrantGeneration: r.GrantGen, PolicyVersion: w.policyVersion(), IssuedAt: now.Unix()}
		raw, err := core.Sign(b.signer, rc)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE inbound SET applied=1, notice_raw=?, updated=? WHERE request_id=?`, raw, now.Unix(), id); err != nil {
			return err
		}
		if err := note(tx, core.AuditGrantApplied, "in", r, now.Unix(), w.policyVersion()); err != nil {
			return err
		}
		return enqueue(tx, r.Peer, id, KindReceipt, raw, now.Unix())
	})
}

// Refuse 拒绝（尚未批准）或撤回（已批准）一条入口申请。调用方必须在调用之前先在数据面封住该范围；
// 这里在同一个事务里落盘拒绝与待发通知。不依赖网关或对端的任何回应。
//
// rev 是操作者看到的修订号（0 = 不核对）。修订已变时返回 ErrStale，不替操作者否决他没看到的新修订。
// 写库失败（磁盘满等）时这条申请记为 held：判定一律不放行，RetryHeld 会继续重写，直到写成或遇到终态错误（规格 L279）。
func (b *Book) Refuse(ctx context.Context, w *World, id string, rev uint64) error {
	if b.signer == nil {
		return ErrState
	}
	return b.holding(heldKey{id: id}, rev, func() error { return b.refuse(ctx, w, id, rev) })
}

// holding 先把 k 记为 held，再执行写库；写成或遇到终态错误时撤掉，其他错误留着由 RetryHeld 重写。
func (b *Book) holding(k heldKey, rev uint64, write func() error) error {
	b.mu.Lock()
	if b.held == nil {
		b.held = map[heldKey]uint64{}
	}
	b.held[k] = rev
	b.mu.Unlock()
	err := write()
	if err == nil || writeFinal(err) {
		b.unhold(k)
	}
	return err
}

// writeFinal：这些错误表示不必再写（申请不存在、状态不允许、修订已变，或参数不合要求——时长不在选项里、
// 缩短得不比现在短，这时什么都没生效），其他错误都当作还要重试。
func writeFinal(err error) bool {
	return errors.Is(err, ErrNotFound) || errors.Is(err, ErrState) || errors.Is(err, ErrStale) ||
		errors.Is(err, ErrBadRequest) || errors.Is(err, ErrDuration) || errors.Is(err, ErrNotShorter)
}

// Unwritten 说明 Refuse、Cancel 或 Shorten 返回的错误是“已在本机生效、没写进库，会自动重写”，而不是终态错误。
func Unwritten(err error) bool { return err != nil && !writeFinal(err) }

func (b *Book) unhold(k heldKey) {
	b.mu.Lock()
	delete(b.held, k)
	b.mu.Unlock()
}

func (b *Book) isHeld(k heldKey) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.held[k]
	return ok
}

// IsHeld 说明这一行的拒绝、撤回（out 为假）或取消（out 为真）已在本机封住、但还没写进库。
func (b *Book) IsHeld(out bool, id string) bool { return b.isHeld(heldKey{out: out, id: id}) }

// Held 是已在数据面封住（或已按更早的截止判定）、但决定还没写进库的条数。
func (b *Book) Held() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.held) + len(b.cuts)
}

// RetryHeld 重写所有 held 的拒绝、撤回与取消，以及没写成的缩短。返回写成的条数与仍未写成时最后一次的错误。
func (b *Book) RetryHeld(ctx context.Context, w *World) (done int, err error) {
	b.mu.Lock()
	todo := make(map[heldKey]uint64, len(b.held))
	for k, rev := range b.held {
		todo[k] = rev
	}
	cuts := make(map[string]cut, len(b.cuts))
	for id, c := range b.cuts {
		cuts[id] = c
	}
	b.mu.Unlock()
	for id, c := range cuts {
		e := b.shorten(ctx, w, id, c.rev, c.until)
		if e == nil || writeFinal(e) {
			b.uncut(id, c.until)
			if e == nil {
				done++
			}
			continue
		}
		err = e
	}
	for k, rev := range todo {
		var e error
		if k.out {
			e = b.cancel(ctx, w, k.id)
		} else {
			e = b.refuse(ctx, w, k.id, rev)
		}
		if e == nil || writeFinal(e) {
			b.unhold(k)
			if e == nil {
				done++
			}
			continue
		}
		err = e
	}
	return done, err
}

func (b *Book) refuse(ctx context.Context, w *World, id string, rev uint64) error {
	now := b.now()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, "inbound", id)
		if err != nil {
			return err
		}
		if rev != 0 && r.Revision != rev {
			return ErrStale
		}
		action, state := core.ActionDeny, StDenied
		switch r.State {
		case StApproved:
			action, state = core.ActionWithdraw, StWithdrawn
		case StPending:
		case StDenied, StWithdrawn:
			return nil
		default:
			return ErrState
		}
		seq, err := b.nextSeq(tx)
		if err != nil {
			return err
		}
		d := core.Decision{NetworkID: w.NetworkID, Generation: w.Generation, RequestID: id, Revision: r.Revision,
			SrcDeviceID: r.Peer, DstDeviceID: w.Self.DeviceID, Proto: r.Proto, Port: r.Port, Action: action, Seq: seq,
			PolicyVersion: w.policyVersion(), IssuedAt: now.Unix()}
		raw, err := core.Sign(b.signer, d)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE inbound SET state=?, seq=?, applied=0, notice_raw=?, notice_at=0, updated=? WHERE request_id=?`,
			state, seq, raw, now.Unix(), id); err != nil {
			return err
		}
		kind := core.AuditGrantDenied
		if state == StWithdrawn {
			kind = core.AuditGrantWithdrawn
		}
		if err := note(tx, kind, "in", r, now.Unix(), w.policyVersion()); err != nil {
			return err
		}
		return enqueue(tx, r.Peer, id, KindDecision, raw, now.Unix())
	})
}

// Shorten 把一条已批准的入口申请的截止提前到“从现在起 seconds 之后”（规格 UX-07 L210、L243、L366）。
// seconds 取批准用的同一组选项（1h、8h、24h），新截止须早于现在的截止；起点不变（UX-06：时长从首次批准起算）。
// rev 是操作者看到的修订号（0 = 不核对）。
//
// 这是收紧（POL-04）：新截止先在本机判定里生效（JudgeIn、Evaluate 取库里截止与它两者中较早的），再写库；
// 调用方随后下发规则并读回。批准已生效（签过回执）时，在同一事务里签一份序号更高、起点相同、截止更早的
// 生效回执并放进待发队列：来源端只采用序号更高且截止不晚于原截止的回执，所以迟到或重放的旧回执不能把时长恢复回去。
// 写库失败时新截止留在内存里继续生效，RetryHeld 按同一个截止重写；服务在写成之前重启，库里仍是原截止，须再操作一次。
func (b *Book) Shorten(ctx context.Context, w *World, id string, rev, seconds uint64) error {
	if b.signer == nil {
		return ErrState
	}
	if seconds == 0 || !validSeconds(seconds) {
		return ErrDuration
	}
	until := b.now().Unix() + int64(seconds)
	r, err := b.InRow(ctx, id)
	if err != nil {
		return err
	}
	cur := b.cutRow(r) // 与一次还没写成的缩短比较：后一次只能更短
	if rev != 0 && cur.Revision != rev {
		return ErrStale
	}
	if cur.State != StApproved {
		return ErrState
	}
	if cur.NotAfter != 0 && until >= cur.NotAfter {
		return ErrNotShorter
	}
	b.mu.Lock()
	b.cuts[id] = cut{rev: r.Revision, until: until}
	b.mu.Unlock()
	err = b.shorten(ctx, w, id, r.Revision, until)
	if err == nil || writeFinal(err) {
		b.uncut(id, until)
	}
	return err
}

// Cut 给出一条入口申请上还没写进库的缩短：新截止。界面据此显示“未完成”。
func (b *Book) Cut(id string) (until int64, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.cuts[id]
	return c.until, ok
}

// uncut 撤掉 id 上截止为 until 的那次缩短；其间若已换成另一次（更短的），不动。
func (b *Book) uncut(id string, until int64) {
	b.mu.Lock()
	if c, ok := b.cuts[id]; ok && c.until == until {
		delete(b.cuts, id)
	}
	b.mu.Unlock()
}

// cutRow 给出按还没写成的缩短修正截止之后的行（没有时原样返回）。
func (b *Book) cutRow(r *Row) *Row {
	b.mu.Lock()
	c, ok := b.cuts[r.RequestID]
	b.mu.Unlock()
	if !ok || c.rev != r.Revision || (r.NotAfter != 0 && r.NotAfter <= c.until) {
		return r
	}
	v := *r
	v.NotAfter = c.until
	return &v
}

func (b *Book) shorten(ctx context.Context, w *World, id string, rev uint64, until int64) error {
	now := b.now()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, "inbound", id)
		if err != nil {
			return err
		}
		if r.Revision != rev {
			return ErrStale // 新修订已让这份批准作废
		}
		if r.State != StApproved {
			return ErrState // 已撤回、到期等：不再需要缩短
		}
		if r.NotAfter != 0 && r.NotAfter <= until {
			return nil // 库里已经不晚于它（重写时先前那次已写成）
		}
		r.NotAfter = until
		if !r.Applied {
			// 规则还没生效、回执还没签：只改截止，以后签的回执就用它。
			if _, err := tx.Exec(`UPDATE inbound SET not_after=?, updated=? WHERE request_id=?`, until, now.Unix(), id); err != nil {
				return err
			}
			return note(tx, core.AuditGrantShortened, "in", r, now.Unix(), w.policyVersion())
		}
		peer, ok := w.Peers[r.Peer]
		if !ok {
			return ErrNoPeer
		}
		seq, err := b.nextSeq(tx)
		if err != nil {
			return err
		}
		rc := core.Receipt{NetworkID: w.NetworkID, Generation: w.Generation, RequestID: id, Revision: r.Revision,
			SrcDeviceID: r.Peer, DstDeviceID: w.Self.DeviceID, SrcIP: peer.VirtualIP, DstIP: w.Self.VirtualIP,
			Proto: r.Proto, Port: r.Port, Seq: seq, NotBefore: r.NotBefore, NotAfter: until,
			RuleID: r.RuleID, GrantGeneration: r.GrantGen, PolicyVersion: w.policyVersion(), IssuedAt: now.Unix()}
		raw, err := core.Sign(b.signer, rc)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE inbound SET seq=?, not_after=?, notice_raw=?, updated=? WHERE request_id=?`,
			seq, until, raw, now.Unix(), id); err != nil {
			return err
		}
		if err := note(tx, core.AuditGrantShortened, "in", r, now.Unix(), w.policyVersion()); err != nil {
			return err
		}
		return enqueue(tx, r.Peer, id, KindReceipt, raw, now.Unix())
	})
}

// ---------- 来自对端的消息 ----------

// Handle 处理对端送来的一条签名对象。from 是传输层认定的对端（隧道会话的证书身份）；
// 对象的签名者还要与它一致。返回值：
//
//	reply    本机对这份申请的最新通知（回执、拒绝或撤回），没有则为 nil；用于对端重连后的同步；
//	changed  本机的有效规则可能因此变化，调用方须重新计算并下发。
//
// 任何检查失败都返回错误且不改变状态。
func (b *Book) Handle(ctx context.Context, w *World, from string, kind int, raw []byte) (reply []byte, replyKind int, changed bool, err error) {
	return b.handle(ctx, w, from, kind, raw, false)
}

// HandleReply 处理“本机刚刚向对端重送申请、对端在同一条连接上给出的应答”。
// 只有这种应答才能证明“对端此刻的最新状态仍是这份回执”：连接是本机经隧道向对端发起的，
// 所以应答是新鲜的。经 Handle 送来的、与已采用回执逐字节相同的回执可能是重放，
// 不能用来通过重连后的核对（POL-04、T06）。
func (b *Book) HandleReply(ctx context.Context, w *World, from string, kind int, raw []byte) (changed bool, err error) {
	_, _, changed, err = b.handle(ctx, w, from, kind, raw, true)
	return changed, err
}

func (b *Book) handle(ctx context.Context, w *World, from string, kind int, raw []byte, solicited bool) (reply []byte, replyKind int, changed bool, err error) {
	if _, ok := w.Peers[from]; !ok {
		return nil, 0, false, ErrNoPeer
	}
	switch kind {
	case KindRequest:
		return b.handleRequest(ctx, w, from, raw)
	case KindDecision:
		changed, err = b.handleDecision(ctx, w, from, raw)
		return nil, 0, changed, err
	case KindReceipt:
		changed, err = b.handleReceipt(ctx, w, from, raw, solicited)
		return nil, 0, changed, err
	}
	return nil, 0, false, ErrBadRequest
}

func (b *Book) handleRequest(ctx context.Context, w *World, from string, raw []byte) (reply []byte, replyKind int, changed bool, err error) {
	var req core.AccessRequest
	if err := core.Verify(raw, w.NetworkID, w.peerKeys(from), &req); err != nil {
		return nil, 0, false, err
	}
	if err := req.Validate(); err != nil {
		return nil, 0, false, err
	}
	if n, err := identity.NormalizeNote(req.Note); err != nil || n != req.Note {
		return nil, 0, false, ErrBadRequest // 说明须已规范化：卡片上显示的就是对方签的那几个字
	}
	now := b.now()
	if req.Generation != w.Generation || req.SrcDeviceID != from || req.DstDeviceID != w.Self.DeviceID {
		return nil, 0, false, ErrNotForMe
	}
	if req.IssuedAt > now.Add(clockSkew).Unix() {
		return nil, 0, false, ErrStale
	}
	// 待处理期限最长 MaxPendingTTL（发出方的 --request-ttl 也限在这个范围内）。更长的不收：
	// 一是不让申请挂上几年；二是终态行的清理（pruneHistory）靠“签名里的截止时间已过”保证旧修订不会被当成新申请。
	if req.ExpiresAt-req.IssuedAt > int64(MaxPendingTTL/time.Second) {
		return nil, 0, false, ErrStale
	}
	err = b.db.Update(ctx, func(tx *sql.Tx) error {
		cur, err := getRow(tx, "inbound", req.RequestID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if cur != nil {
			if cur.Peer != from {
				return ErrNotForMe // 申请编号属于另一台设备
			}
			if req.Revision < cur.Revision {
				return ErrStale
			}
			if req.Revision == cur.Revision {
				// 重送：不改状态，把本机的最新通知回给对方（同步）。
				// 两种情况不回：操作者已拒绝或撤回、只是还没写成（held）——回“已生效”的回执会让对端以为仍然放行；
				// 行已过期——留着的通知是过期前的那一份，种类也对不上。不回只是让对端稍后再问。
				if cur.noticeRaw != nil && (cur.State != StApproved || cur.Applied) && cur.State != StExpired && !b.isHeld(heldKey{id: cur.RequestID}) {
					reply = cur.noticeRaw
					replyKind = KindDecision
					if cur.State == StApproved {
						replyKind = KindReceipt
					}
				}
				return nil
			}
		}
		// 同一对端一小时内新开的申请编号有上限（UX-03）：每个新编号都要占一行入口记录和一条审计事件，
		// 不设上限时对端可以用“新编号、随即取消”一直写本机库与审计队列，队列满了本机就没法再申请与批准。
		// 超出时新申请先不收（对方稍后重送）；对没见过的编号的取消直接丢弃——它只是修订号水位，丢了至多让一份
		// 更早的修订日后被当作新的待处理申请，仍须操作者批准。
		if cur == nil {
			var n int
			if err := tx.QueryRow(`SELECT count(*) FROM inbound WHERE peer = ? AND created > ?`, from, now.Unix()-3600).Scan(&n); err != nil {
				return err
			}
			if n >= b.newPerHour() {
				if req.Cancelled {
					return nil
				}
				return fmt.Errorf("%w（一小时内新开的申请已有 %d 条）", ErrTooManyPending, n)
			}
		}
		// 新申请或新修订。旧修订上的批准随之作废：先把行改回未批准，调用方据此收紧。
		state := StPending
		switch {
		case req.Cancelled:
			state = StCancelled
		case now.Unix() >= req.ExpiresAt:
			return ErrStale
		default:
			rule := w.rule(from, w.Self.DeviceID, req.Proto, req.Port)
			if rule == nil || rule.RuleID != req.RuleID || rule.GrantGeneration != req.GrantGeneration {
				return ErrNoRule
			}
			// 申请的时长超过中央上限时仍然收下：批准时按三者中最短的截止。
			if cur == nil || cur.State != StPending {
				// 同一对端的待处理已到上限：这一份先不收，对方留在待发队列里稍后重送（UX-03）。
				if err := b.tooManyPending(tx, "inbound", from, StPending, req.RequestID); err != nil {
					return err
				}
			}
		}
		changed = cur != nil && cur.State == StApproved
		// 待处理截止是对端自己填的：本机最多认到 MaxPendingTTL，不让一条申请挂上几年等人误点批准。
		expires := req.ExpiresAt
		if limit := now.Add(MaxPendingTTL).Unix(); expires > limit {
			expires = limit
		}
		kind := core.AuditRequestReceived
		if req.Cancelled {
			kind = core.AuditRequestCancelled
		}
		if err := note(tx, kind, "in", &Row{RequestID: req.RequestID, Revision: req.Revision, Peer: from, Proto: req.Proto, Port: req.Port,
			Seconds: req.Seconds, RuleID: req.RuleID}, now.Unix(), w.policyVersion()); err != nil {
			return err
		}
		if cur == nil {
			// 取消一条本机没见过的申请也要留下记录：它的修订号是水位，迟到或重放的旧修订不能再被当成新申请。
			_, err = tx.Exec(`INSERT INTO inbound (request_id, revision, peer, proto, port, seconds, rule_id, grant_gen, state, expires, request_raw, note, created, updated)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, req.RequestID, req.Revision, from, req.Proto, req.Port, req.Seconds, req.RuleID,
				req.GrantGeneration, state, expires, raw, req.Note, now.Unix(), now.Unix())
			return err
		}
		_, err = tx.Exec(`UPDATE inbound SET revision=?, proto=?, port=?, seconds=?, rule_id=?, grant_gen=?, state=?, not_before=0, not_after=0,
			expires=?, applied=0, request_raw=?, notice_raw=NULL, note=?, via='', updated=? WHERE request_id=?`,
			req.Revision, req.Proto, req.Port, req.Seconds, req.RuleID, req.GrantGeneration, state, expires, raw, req.Note, now.Unix(), req.RequestID)
		return err
	})
	return reply, replyKind, changed, err
}

// outRowFor 取出与一份来自目的端的通知对应的出口行，并做与内容无关的通用检查。
func outRowFor(tx *sql.Tx, w *World, from, id string, rev uint64, src, dst, proto string, port uint16, gen uint64) (*Row, error) {
	if gen != w.Generation || dst != from || src != w.Self.DeviceID {
		return nil, ErrNotForMe
	}
	r, err := getRow(tx, "outbound", id)
	if err != nil {
		return nil, err
	}
	if r.Peer != from || r.Proto != proto || r.Port != port {
		return nil, ErrMismatch
	}
	if rev != r.Revision {
		return nil, ErrStale // 针对旧修订的通知不适用于当前申请
	}
	return r, nil
}

func (b *Book) handleDecision(ctx context.Context, w *World, from string, raw []byte) (changed bool, err error) {
	var d core.Decision
	if err := core.Verify(raw, w.NetworkID, w.peerKeys(from), &d); err != nil {
		return false, err
	}
	if err := d.Validate(); err != nil {
		return false, err
	}
	if d.Action == core.ActionApprove {
		return false, ErrBadRequest // 批准只以生效回执的形式被采用
	}
	now := b.now()
	err = b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := outRowFor(tx, w, from, d.RequestID, d.Revision, d.SrcDeviceID, d.DstDeviceID, d.Proto, d.Port, d.Generation)
		if err != nil {
			return err
		}
		if d.Seq <= r.Seq {
			return ErrStale
		}
		if r.State == StCancelled || r.State == StDraft {
			// 本机已不再使用这条申请；只推进水位。
			_, err := tx.Exec(`UPDATE outbound SET seq=?, updated=? WHERE request_id=?`, d.Seq, now.Unix(), d.RequestID)
			return err
		}
		state := StDenied
		if d.Action == core.ActionWithdraw {
			state = StWithdrawn
		}
		changed = r.State == StAllowed
		if _, err = tx.Exec(`UPDATE outbound SET state=?, seq=?, not_before=0, not_after=0, notice_raw=?, updated=? WHERE request_id=?`,
			state, d.Seq, raw, now.Unix(), d.RequestID); err != nil {
			return err
		}
		kind := core.AuditGrantDenied
		if state == StWithdrawn {
			kind = core.AuditGrantWithdrawn
		}
		return note(tx, kind, "out", r, now.Unix(), w.policyVersion())
	})
	if err == nil {
		b.mu.Lock()
		b.synced[d.RequestID] = true
		b.mu.Unlock()
	}
	return changed, err
}

func (b *Book) handleReceipt(ctx context.Context, w *World, from string, raw []byte, solicited bool) (changed bool, err error) {
	var rc core.Receipt
	if err := core.Verify(raw, w.NetworkID, w.peerKeys(from), &rc); err != nil {
		return false, err
	}
	if err := rc.Validate(); err != nil {
		return false, err
	}
	now := b.now()
	same := false
	err = b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := outRowFor(tx, w, from, rc.RequestID, rc.Revision, rc.SrcDeviceID, rc.DstDeviceID, rc.Proto, rc.Port, rc.Generation)
		if err != nil {
			return err
		}
		if rc.Seq == r.Seq && r.State == StAllowed && string(r.noticeRaw) == string(raw) {
			same = true // 与本机已采用的回执逐字节相同：只有作为本机重送申请的应答时，才算核对过对端的最新状态
			return nil
		}
		if rc.Seq <= r.Seq {
			return ErrStale // 迟到或重放的旧回执不能恢复权限
		}
		if r.State == StAllowed {
			// 目的端缩短了已生效的批准：起点不变、截止不晚于原截止的才采用，所以不能借它延长。
			// 新截止已过也照样采用——这是收紧。
			if rc.SrcIP != w.Self.VirtualIP || rc.DstIP != w.Peers[from].VirtualIP || rc.RuleID != r.RuleID || rc.GrantGeneration != r.GrantGen ||
				rc.NotBefore != r.NotBefore || rc.NotAfter == 0 || (r.NotAfter != 0 && rc.NotAfter > r.NotAfter) {
				return ErrMismatch
			}
			changed = true
			if _, err = tx.Exec(`UPDATE outbound SET seq=?, not_after=?, notice_raw=?, updated=? WHERE request_id=?`,
				rc.Seq, rc.NotAfter, raw, now.Unix(), rc.RequestID); err != nil {
				return err
			}
			r.NotAfter = rc.NotAfter
			return note(tx, core.AuditGrantShortened, "out", r, now.Unix(), w.policyVersion())
		}
		if r.State != StRequested {
			// 草稿、已取消：本机没有在等回执。被拒、撤回之后的同一修订也不会再被批准。
			return ErrStale
		}
		if rc.SrcIP != w.Self.VirtualIP || rc.DstIP != w.Peers[from].VirtualIP || rc.RuleID != r.RuleID || rc.GrantGeneration != r.GrantGen {
			return ErrMismatch
		}
		if rc.NotBefore > now.Add(clockSkew).Unix() {
			return ErrStale
		}
		if r.Seconds != 0 && (rc.NotAfter == 0 || uint64(rc.NotAfter-rc.NotBefore) > r.Seconds) {
			return ErrMismatch // 目的端不能给出比申请更长的时长
		}
		if rc.NotAfter != 0 && now.Unix() >= rc.NotAfter {
			return ErrStale
		}
		if rule := w.rule(w.Self.DeviceID, from, r.Proto, r.Port); rule != nil && rule.MaxSeconds != 0 &&
			(rc.NotAfter == 0 || uint64(rc.NotAfter-rc.NotBefore) > rule.MaxSeconds) {
			return ErrMismatch // 也不能超过中央上限（目的端本应已经截短；这里再核一次）
		}
		changed = true
		if _, err = tx.Exec(`UPDATE outbound SET state=?, seq=?, not_before=?, not_after=?, notice_raw=?, updated=? WHERE request_id=?`,
			StAllowed, rc.Seq, rc.NotBefore, rc.NotAfter, raw, now.Unix(), rc.RequestID); err != nil {
			return err
		}
		r.NotBefore, r.NotAfter = rc.NotBefore, rc.NotAfter
		return note(tx, core.AuditGrantActive, "out", r, now.Unix(), w.policyVersion())
	})
	if err == nil && ((same && solicited) || changed) {
		b.mu.Lock()
		was := b.synced[rc.RequestID]
		b.synced[rc.RequestID] = true
		b.mu.Unlock()
		changed = changed || !was
	}
	return changed, err
}

// ---------- 待发队列 ----------

// Outgoing 是一条待发给对端的签名对象。
type Outgoing struct {
	ID        int64
	Peer      string
	RequestID string
	Kind      int
	Raw       []byte
}

// PendingFor 列出待发给某对端的对象（peer 为空则全部）。
func (b *Book) PendingFor(ctx context.Context, peer string) (out []Outgoing, err error) {
	err = b.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, peer, request_id, kind, raw FROM outbox WHERE (? = '' OR peer = ?) ORDER BY id`, peer, peer)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o Outgoing
			if err := rows.Scan(&o.ID, &o.Peer, &o.RequestID, &o.Kind, &o.Raw); err != nil {
				return err
			}
			out = append(out, o)
		}
		return rows.Err()
	})
	return
}

// Delivered 在对端的传输层确认收到之后把一条待发对象出队。若其间已被更新的对象替换，则不动。
func (b *Book) Delivered(ctx context.Context, o Outgoing) error {
	now := b.now().Unix()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM outbox WHERE id = ? AND raw = ?`, o.ID, o.Raw)
		if err != nil {
			return err
		}
		if o.Kind == KindDecision {
			// 拒绝或撤回通知被对端收下：记下时刻，界面据此显示“通知已送达”（规格 L277）。
			if n, _ := res.RowsAffected(); n > 0 {
				_, err = tx.Exec(`UPDATE inbound SET notice_at=? WHERE request_id=? AND notice_raw=?`, now, o.RequestID, o.Raw)
			}
			return err
		}
		if o.Kind != KindRequest {
			return nil
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		// 对方收下了这份申请：只在它仍是当前待决定的那一份时记录（重连后的重送不重复记）。
		r, err := getRow(tx, "outbound", o.RequestID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil || r.State != StRequested || string(r.requestRaw) != string(o.Raw) {
			return err
		}
		key, rev := "delivered:"+r.RequestID, strconv.FormatUint(r.Revision, 10)
		if seen, err := metaGet(tx, key); err != nil || seen == rev {
			return err
		}
		if err := metaSet(tx, key, rev); err != nil {
			return err
		}
		return note(tx, core.AuditRequestDelivered, "out", r, now, 0)
	})
}

// Resync 在与某对端重新连上时调用：该对端的出口行回到“未同步”，并把申请原文重新放进待发队列。
// 目的端收到重送的申请会回以它的最新通知，本机据此恢复或撤销绿勾。
func (b *Book) Resync(ctx context.Context, peer string) error {
	now := b.now().Unix()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		rows, err := listRows(tx, "outbound")
		if err != nil {
			return err
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		for _, r := range rows {
			if r.Peer != peer || r.requestRaw == nil {
				continue
			}
			delete(b.synced, r.RequestID)
			if r.State == StRequested || r.State == StAllowed {
				if err := enqueue(tx, peer, r.RequestID, KindRequest, r.requestRaw, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// ---------- 判定 ----------

// Effective 是一条当前应当写进数据面的规则。
type Effective struct {
	RequestID string
	Peer      string
	PeerIP    netip.Addr
	Proto     string
	Port      uint16
	Until     int64 // 0 = 无自身截止（仍受 World.ValidUntil 约束）
}

// judgeCentral 是六项判定中与“谁同意了”无关的部分（POL-01 前四项）：
// 本机身份有效、对端身份有效且受信、中央状态足够新、中央规则覆盖且授权世代一致。
func judgeCentral(w *World, src, dst string, r *Row, now time.Time) (bool, string) {
	t := now.Unix()
	if t >= w.Self.NotAfter || t < w.Self.NotBefore-int64(clockSkew.Seconds()) {
		return false, "本机身份不在有效期内"
	}
	if w.SelfRevoked {
		return false, "本机已被撤销或不在成员名单里"
	}
	peer, ok := w.Peers[r.Peer]
	if !ok {
		return false, "对端身份未知、已撤销或不在有效期内"
	}
	if t >= peer.NotAfter || t < peer.NotBefore-int64(clockSkew.Seconds()) {
		return false, "对端身份不在有效期内"
	}
	if w.ValidUntil.IsZero() || !now.Before(w.ValidUntil) {
		return false, "没有有效的中央状态证明"
	}
	rule := w.rule(src, dst, r.Proto, r.Port)
	if rule == nil {
		return false, "中央策略没有覆盖这次访问的规则：待管理员在中央策略里加上"
	}
	if rule.RuleID != r.RuleID || rule.GrantGeneration != r.GrantGen {
		return false, "中央规则已删除后重建（授权世代不同）：待来源端重新申请"
	}
	// 中央收紧立即收紧（POL-03）：规则的单次上限在批准之后被调短，超出现在上限的批准不再放行。
	if rule.MaxSeconds != 0 && r.NotBefore != 0 && (r.NotAfter == 0 || uint64(r.NotAfter-r.NotBefore) > rule.MaxSeconds) {
		return false, "批准的时长超过中央规则现在的上限：待来源端重新申请"
	}
	return true, ""
}

func window(r *Row, now time.Time) (bool, string) {
	t := now.Unix()
	if r.NotBefore == 0 || t < r.NotBefore-int64(clockSkew.Seconds()) {
		return false, "批准尚未起效"
	}
	if r.NotAfter != 0 && t >= r.NotAfter {
		return false, "批准已到期"
	}
	return true, ""
}

// 已结束的行不放行的理由，写明还要不要、由谁再做什么（T22）。
var (
	endedOut = map[string]string{StDenied: "对端已拒绝：如仍需要，由本机重新申请", StWithdrawn: "对端已撤回：如仍需要，由本机重新申请",
		StCancelled: "本机已取消这条申请", StExpired: "对端没有在期限内处理，申请已过期：如仍需要，由本机重新申请"}
	endedIn = map[string]string{StDenied: "本机已拒绝", StWithdrawn: "本机已撤回",
		StCancelled: "对端已取消这条申请", StExpired: "本机没有在期限内处理，申请已过期：如仍需要，由对端重新申请"}
)

func endedWhy(m map[string]string, state string) string {
	if why, ok := m[state]; ok {
		return why
	}
	return "这条申请已结束（" + state + "）"
}

// JudgeOut 判定一条出口行现在是否放行，并给出不放行的理由。
func (b *Book) JudgeOut(w *World, r *Row, now time.Time) (bool, string) {
	return b.judgeOut(w, r, now, true)
}

// judgeOut 同 JudgeOut。checkSync 为假时不看是否已与对端核对最新决定，只用来算 Evaluate 的 keepOut。
func (b *Book) judgeOut(w *World, r *Row, now time.Time, checkSync bool) (bool, string) {
	if b.isHeld(heldKey{out: true, id: r.RequestID}) {
		return false, "本机已停用，但取消还没写进本机库（未完成）"
	}
	if ok, why := judgeCentral(w, w.Self.DeviceID, r.Peer, r, now); !ok {
		return false, why
	}
	switch r.State {
	case StAllowed:
	case StDraft:
		return false, "草稿，尚未提交"
	case StRequested:
		return false, "等待对端批准"
	default:
		return false, endedWhy(endedOut, r.State)
	}
	if ok, why := window(r, now); !ok {
		return false, why
	}
	b.mu.Lock()
	synced := b.synced[r.RequestID]
	b.mu.Unlock()
	if checkSync && !synced {
		return false, "尚未与对端核对最新决定"
	}
	return true, ""
}

// JudgeIn 判定一条入口行现在是否放行。
func (b *Book) JudgeIn(w *World, r *Row, now time.Time) (bool, string) {
	if b.isHeld(heldKey{id: r.RequestID}) {
		return false, "本机已阻断，但拒绝或撤回还没写进本机库（未完成）"
	}
	if ok, why := judgeCentral(w, r.Peer, w.Self.DeviceID, r, now); !ok {
		return false, why
	}
	switch r.State {
	case StApproved:
	case StPending:
		return false, "等待本机批准"
	default:
		return false, endedWhy(endedIn, r.State)
	}
	return window(b.cutRow(r), now)
}

// proofAssumed 返回把状态证明当作仍然有效的视图（其余一字不变）。只用来判断一行是否“只差可用的状态证明”，
// 不用于放行。
func proofAssumed(w *World, now time.Time) *World {
	if !w.ValidUntil.IsZero() && now.Before(w.ValidUntil) {
		return w
	}
	v := *w
	v.ValidUntil = now.Add(time.Second)
	return &v
}

// Evaluate 算出当前应当放行的入站与出站规则。它不改数据库。
//
// keepIn、keepOut 是现在不放行、但只差一件会自己恢复的事的行：出口只差与对端核对最新决定（重新连上之后，
// POL-04），或两个方向只差可用的状态证明（证明过期、缺失或暂时不可用，如休眠唤醒、控制面长时间离线，POL-05）。
// 调用方让数据面保留它们的上游规则、只在闸门上封住（tunnel.Rule 的 Until 为 0）：闸门两个方向都按自己的表判定，
// 一个包也不交付，与整条去掉一样严格。上游规则一旦去掉，这段时间里经过的包会让上游删掉已建连接的状态跟踪，
// 之后只有对端在发的连接（如本机只收输出的 SSH）就再也接不上。核对完成或取得新证明后同一条连接续上；
// 对端已撤回、本机已阻断、中央规则已删除或换了授权世代、批准到期、任一端身份失效（含本机已被撤销，World.SelfRevoked）的，
// 不在其中，照常整条去掉。
func (b *Book) Evaluate(ctx context.Context, w *World, now time.Time) (in, out, keepIn, keepOut []Effective, err error) {
	var ins, outs []Row
	err = b.db.View(ctx, func(tx *sql.Tx) error {
		// 只有已批准的入口行、已生效的出口行可能放行（JudgeIn、judgeOut 对其他状态一律不放行）。
		if ins, err = listRows(tx, "inbound", StApproved); err != nil {
			return err
		}
		outs, err = listRows(tx, "outbound", StAllowed)
		return err
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	mk := func(r *Row) (Effective, bool) {
		ip, err := netip.ParseAddr(w.Peers[r.Peer].VirtualIP)
		if err != nil {
			return Effective{}, false
		}
		return Effective{RequestID: r.RequestID, Peer: r.Peer, PeerIP: ip, Proto: r.Proto, Port: r.Port, Until: r.NotAfter}, true
	}
	pw := proofAssumed(w, now)
	for i := range ins {
		e, made := mk(b.cutRow(&ins[i]))
		if !made {
			continue
		}
		if ok, _ := b.JudgeIn(w, &ins[i], now); ok {
			in = append(in, e)
		} else if ok, _ := b.JudgeIn(pw, &ins[i], now); ok {
			keepIn = append(keepIn, e)
		}
	}
	for i := range outs {
		e, made := mk(&outs[i])
		if !made {
			continue
		}
		if ok, _ := b.judgeOut(w, &outs[i], now, true); ok {
			out = append(out, e)
		} else if ok, _ := b.judgeOut(pw, &outs[i], now, false); ok {
			keepOut = append(keepOut, e)
		}
	}
	less := func(s []Effective) func(i, j int) bool {
		return func(i, j int) bool {
			if c := s[i].PeerIP.Compare(s[j].PeerIP); c != 0 {
				return c < 0
			}
			if s[i].Proto != s[j].Proto {
				return s[i].Proto < s[j].Proto
			}
			if s[i].Port != s[j].Port {
				return s[i].Port < s[j].Port
			}
			return s[i].RequestID < s[j].RequestID
		}
	}
	for _, s := range [][]Effective{in, out, keepIn, keepOut} {
		sort.Slice(s, less(s))
	}
	return in, out, keepIn, keepOut, nil
}

// Unapplied 列出“已批准、应当放行、但还没签回执”的入口行。调用方把规则写进数据面并读回后，
// 对它们逐个调用 MarkApplied。
func (b *Book) Unapplied(ctx context.Context, w *World, now time.Time) (ids []string, err error) {
	rows, err := b.Inbound(ctx)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		if rows[i].State == StApproved && !rows[i].Applied {
			if ok, _ := b.JudgeIn(w, &rows[i], now); ok {
				ids = append(ids, rows[i].RequestID)
			}
		}
	}
	return ids, nil
}

// Sweep 把已到截止时间的行标为过期（只是整理显示；判定本来就按时间拒绝）。
func (b *Book) Sweep(ctx context.Context) error {
	now := b.now().Unix()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		// 先记下哪些行到期（与状态变化同一事务），再改状态。
		for _, t := range []struct{ table, dir, waiting, granted string }{{"inbound", "in", StPending, StApproved}, {"outbound", "out", StRequested, StAllowed}} {
			rows, err := listRows(tx, t.table, t.waiting, t.granted)
			if err != nil {
				return err
			}
			for i := range rows {
				r := &rows[i]
				switch {
				case r.State == t.waiting && r.Expires <= now:
					err = note(tx, core.AuditRequestExpired, t.dir, r, now, 0)
				case r.State == t.granted && r.NotAfter != 0 && r.NotAfter <= now:
					err = note(tx, core.AuditGrantExpired, t.dir, r, now, 0)
				}
				if err != nil {
					return err
				}
			}
		}
		if _, err := tx.Exec(`UPDATE inbound SET state=?, applied=0, updated=? WHERE (state=? AND expires<=?) OR (state=? AND not_after<>0 AND not_after<=?)`,
			StExpired, now, StPending, now, StApproved, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE outbound SET state=?, updated=? WHERE (state=? AND expires<=?) OR (state=? AND not_after<>0 AND not_after<=?)`,
			StExpired, now, StRequested, now, StAllowed, now); err != nil {
			return err
		}
		return b.pruneHistory(tx, now)
	})
}

// DefaultHistoryKeep 是终态的申请行（已拒绝、已撤回、已取消、已过期）在本机保留多久；MinHistoryKeep 是可设的下限。
// 规格没有给数；可用 qiaod --history-keep 改，0 表示不清理（docs/dev/10）。
const (
	DefaultHistoryKeep = 30 * 24 * time.Hour
	MinHistoryKeep     = 24 * time.Hour
)

// SetHistoryKeep 设置终态行的保留时长；0 表示不清理。范围由调用方核对。
func (b *Book) SetHistoryKeep(d time.Duration) {
	b.mu.Lock()
	b.historyKeep, b.historySet = d, true
	b.mu.Unlock()
}

// pruneHistory 删掉终结已久的申请行，一小时至多做一次。条件是三样都早于保留期：行已终结、最后一次改动、
// 申请的待处理截止。最后一条保证删行不削弱防重放：行里的修订号是水位，删掉之后同一份旧申请若再送来，
// 它签名里的截止时间早已过去，照样按过期拒收（待处理期限最长 MaxPendingTTL，见 Handle）。
// 这些行的经过都在审计日志里，删的只是界面上的历史。
func (b *Book) pruneHistory(tx *sql.Tx, now int64) error {
	b.mu.Lock()
	keep, set, last := b.historyKeep, b.historySet, b.pruned
	if !set {
		keep = DefaultHistoryKeep
	}
	due := keep > 0 && now-last >= 3600
	if due {
		b.pruned = now
	}
	b.mu.Unlock()
	if !due {
		return nil
	}
	cut := now - int64(keep/time.Second)
	if _, err := tx.Exec(`DELETE FROM audit_meta WHERE k IN (SELECT 'delivered:' || request_id FROM outbound
		WHERE state IN (?,?,?,?) AND updated <= ? AND expires <= ?)`, StDenied, StWithdrawn, StCancelled, StExpired, cut, cut); err != nil {
		return err
	}
	for _, table := range []string{"inbound", "outbound"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE state IN (?,?,?,?) AND updated <= ? AND expires <= ?`,
			StDenied, StWithdrawn, StCancelled, StExpired, cut, cut); err != nil {
			return err
		}
	}
	return nil
}

// InRow / OutRow 取单行（给调用方在收紧前定位范围用）。
func (b *Book) InRow(ctx context.Context, id string) (r *Row, err error) {
	err = b.db.View(ctx, func(tx *sql.Tx) error { r, err = getRow(tx, "inbound", id); return err })
	return
}

func (b *Book) OutRow(ctx context.Context, id string) (r *Row, err error) {
	err = b.db.View(ctx, func(tx *sql.Tx) error { r, err = getRow(tx, "outbound", id); return err })
	return
}

// Cap 给出中央策略对这次访问的上限时长。ok 为假：没有覆盖它的规则。seconds 为 0：允许永久。
func (w *World) Cap(src, dst, proto string, port uint16) (seconds uint64, ok bool) {
	r := w.rule(src, dst, proto, port)
	if r == nil {
		return 0, false
	}
	return r.MaxSeconds, true
}

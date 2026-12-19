package sync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"sort"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/ratelimit"
	"github.com/mumusds/qiao/internal/store"
)

// 本文件是网关一侧的审计接收（AUD-01～AUD-03；ADR 0017）。
//
// 网关只保存端点用日志签名密钥签署的批次原文，并把其中的事件拆出来供网站查询。
// 它没有任何设备的日志私钥：能丢、能拒收，但造不出、改不了。每个设备的批次按
// （队列标识、批次序号、上一批摘要）连成链；缺了哪一批，页面上照实显示。

var migrationAudit = store.Migration{Version: 6, SQL: `
create table audit_batches(
  device_id   text not null,
  queue_id    text not null,
  batch_seq   integer not null,
  boot_id     text not null,
  first_seq   integer not null,
  last_seq    integer not null,
  issued_at   integer not null,
  received_at integer not null,
  digest      blob not null,
  prev_digest blob not null,
  raw         blob not null,
  primary key (device_id, queue_id, batch_seq)
) strict;
create table audit_events(
  id          integer primary key autoincrement,
  device_id   text not null,
  queue_id    text not null,
  batch_seq   integer not null,
  seq         integer not null,
  at          integer not null,
  kind        text not null,
  dir         text not null,
  request_id  text not null,
  revision    integer not null,
  peer        text not null,
  proto       text not null,
  port        integer not null,
  seconds     integer not null,
  not_before  integer not null,
  not_after   integer not null,
  rule_id     text not null,
  policy_version integer not null
) strict;
create index audit_events_at on audit_events(at);
create index audit_events_req on audit_events(request_id);
-- 每条队列的起点：first_seen 是第一次收到它的时刻；pruned_through 是因超过保留期已删除到哪一批（缺口从它之后算起）。
create table audit_queues(
  device_id      text not null,
  queue_id       text not null,
  first_seen     integer not null,
  pruned_through integer not null default 0,
  primary key (device_id, queue_id)
) strict;
-- 被拒收的批次只留诊断，不留原文（AUD-03）。
create table audit_rejects(
  id        integer primary key autoincrement,
  device_id text not null,
  reason    text not null,
  digest    text not null,
  at        integer not null
) strict;
`}

// migrationAuditIndex：按保留期清理时要按（设备、队列、批次）找事件；没有这个索引就是写事务里的全表扫描。
var migrationAuditIndex = store.Migration{Version: 14, SQL: `create index audit_events_batch on audit_events(device_id, queue_id, batch_seq);`}

// DefaultAuditKeep 是中央保留审计事件的时长（规格 AUD-04 的建议值）。
const DefaultAuditKeep = 30 * 24 * time.Hour

// 一台设备上传审计批次的默认限额（audit.upload_rate、audit.max_batches_per_device；AUD-04、GW-06）。
// 端点只在有授权事件时封批，每次请求最多带 8 批、每批最多 64 条事件：正常设备一天几批。
// 每分钟 120 次请求足够一台积压了很久的设备几分钟内传完；保留期内留存 50000 批（最多 320 万条事件）远高于正常用量，
// 又让一台失陷的设备写不满网关的磁盘（网关的库写不进时全网取不到新证明）。
const (
	DefaultAuditUploadN      = 120
	DefaultAuditUploadWindow = time.Minute
	DefaultAuditMaxPerDevice = 50_000
)

// ErrAuditBusy：这台设备上传得太频繁，或它在网关留存的批次已到上限。网关不收也不记，设备把批次留在本机队列里稍后再传。
var ErrAuditBusy = errors.New("sync: 这台设备的审计上传过于频繁或留存已到上限，请稍后再传")

// SetAuditLimits 设定每台设备的上传频率（窗口内最多 n 次请求）与保留期内留存的批次上限；不大于 0 的取默认值。
func (s *Service) SetAuditLimits(n int, window time.Duration, maxBatches int) {
	if n <= 0 {
		n = DefaultAuditUploadN
	}
	if window <= 0 {
		window = DefaultAuditUploadWindow
	}
	if maxBatches <= 0 {
		maxBatches = DefaultAuditMaxPerDevice
	}
	s.auditRate.Store(&ratelimit.Limit{N: n, Window: window})
	s.auditMaxBatches.Store(int64(maxBatches))
}

const auditRejectsKept = 500

var ErrBadAudit = errors.New("sync: 审计上传请求不合法")

// SetAuditKeep 设定中央保留期；不大于 0 时取默认值。
func (s *Service) SetAuditKeep(d time.Duration) {
	if d <= 0 {
		d = DefaultAuditKeep
	}
	s.auditKeep.Store(int64(d))
}

// AuditUpload 接收一台设备上传的若干批次，逐份给出结果。凭据无效时整个请求被拒绝。
func (s *Service) AuditUpload(ctx context.Context, rawAuth []byte, batches [][]byte) ([]control.AuditResult, error) {
	if len(batches) == 0 || len(batches) > control.MaxAuditUploadBatches {
		return nil, ErrBadAudit
	}
	_, who, err := s.deviceAuth(ctx, rawAuth, control.ActionAuditUpload)
	if err != nil {
		return nil, err
	}
	if !s.auditLim.Allow("audit/"+who.deviceID, *s.auditRate.Load(), s.now()) {
		return nil, ErrAuditBusy
	}
	var stored int64
	if err := s.db.View(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `select count(*) from audit_batches where device_id = ?`, who.deviceID).Scan(&stored)
	}); err != nil {
		return nil, err
	}
	if stored+int64(len(batches)) > s.auditMaxBatches.Load() {
		return nil, ErrAuditBusy
	}
	out := make([]control.AuditResult, len(batches))
	for i, raw := range batches {
		status, reason, err := s.auditAccept(ctx, who, raw)
		if err != nil {
			return nil, err
		}
		out[i] = control.AuditResult{Status: status, Reason: reason}
	}
	// 按保留期的清理不在这里做：它要扫全部队列，放在每次上传里会拖慢所有同步写入。网关每小时调一次 PruneAudit。
	return out, nil
}

func (s *Service) auditAccept(ctx context.Context, who *member, raw []byte) (status, reason string, err error) {
	now := s.now()
	sum := sha256.Sum256(raw)
	reject := func(why string) (string, string, error) {
		err := s.db.Update(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `insert into audit_rejects(device_id, reason, digest, at) values(?,?,?,?)`,
				who.deviceID, why, hex.EncodeToString(sum[:]), now.Unix()); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `delete from audit_rejects where id <= (select max(id) from audit_rejects) - ?`, auditRejectsKept)
			return err
		})
		return control.AuditRejected, why, err
	}
	// 只信这台设备入网绑定里的日志公钥；授权密钥或隧道密钥签的批次不算数。
	resolver := func(id []byte) (core.TrustedKey, bool) {
		if len(who.auditKey) == 0 || !bytes.Equal(core.KeyID(core.PurposeDeviceAudit, who.auditKey), id) {
			return core.TrustedKey{}, false
		}
		return core.TrustedKey{Public: who.auditKey, Purpose: core.PurposeDeviceAudit}, true
	}
	var b core.AuditBatch
	if err := core.Verify(raw, s.trust.NetworkID, resolver, &b); err != nil {
		return reject("签名不符")
	}
	if b.DeviceID != who.deviceID || b.Generation != s.trust.Generation {
		return reject("批次不属于这台设备或这一代组网")
	}
	if err := b.Validate(); err != nil {
		return reject("内容不合法")
	}
	if time.Unix(b.IssuedAt, 0).Sub(now) > RequestSkew {
		return reject("签发时间在将来（请检查设备时钟）")
	}
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		var have []byte
		e := tx.QueryRowContext(ctx, `select digest from audit_batches where device_id=? and queue_id=? and batch_seq=?`, b.DeviceID, b.QueueID, b.BatchSeq).Scan(&have)
		switch {
		case e == nil && bytes.Equal(have, sum[:]):
			status = control.AuditDuplicate
			return nil
		case e == nil:
			reason = "同一序号已有内容不同的批次"
			return nil
		case !errors.Is(e, sql.ErrNoRows):
			return e
		}
		var pruned uint64
		e = tx.QueryRowContext(ctx, `select pruned_through from audit_queues where device_id=? and queue_id=?`, b.DeviceID, b.QueueID).Scan(&pruned)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if errors.Is(e, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, `insert into audit_queues(device_id, queue_id, first_seen) values(?,?,?)`, b.DeviceID, b.QueueID, now.Unix()); err != nil {
				return err
			}
		} else if b.BatchSeq <= pruned {
			status = control.AuditDuplicate // 已过保留期删除的旧批次：不再收，也不让设备一直重传
			return nil
		}
		// 与相邻批次核对链：上一批的摘要、事件序号的衔接。相邻批次不在时照收，缺口留给页面显示。
		var digest []byte
		var edge uint64
		e = tx.QueryRowContext(ctx, `select digest, last_seq from audit_batches where device_id=? and queue_id=? and batch_seq=?`, b.DeviceID, b.QueueID, b.BatchSeq-1).Scan(&digest, &edge)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if e == nil && (!bytes.Equal(digest, b.PrevDigest) || edge+1 != b.FirstSeq) {
			reason = "与上一批接不上"
			return nil
		}
		e = tx.QueryRowContext(ctx, `select prev_digest, first_seq from audit_batches where device_id=? and queue_id=? and batch_seq=?`, b.DeviceID, b.QueueID, b.BatchSeq+1).Scan(&digest, &edge)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if e == nil && (!bytes.Equal(digest, sum[:]) || b.LastSeq+1 != edge) {
			reason = "与下一批接不上"
			return nil
		}
		prev := b.PrevDigest
		if prev == nil {
			prev = []byte{}
		}
		if _, err := tx.ExecContext(ctx, `insert into audit_batches(device_id, queue_id, batch_seq, boot_id, first_seq, last_seq, issued_at, received_at, digest, prev_digest, raw)
			values(?,?,?,?,?,?,?,?,?,?,?)`, b.DeviceID, b.QueueID, b.BatchSeq, b.BootID, b.FirstSeq, b.LastSeq, b.IssuedAt, now.Unix(), sum[:], prev, raw); err != nil {
			return err
		}
		// 事件时间是设备自报的。晚于收到时刻（加容差）的按收到时刻入索引：不然一台时钟拨快过的设备，
		// 或一台故意填远期时间的设备，会长期占住按时间倒序的页面顶部。签名原文照存不改；
		// 不拒收，是因为设备时钟回拨后补传的正常批次也会带“将来”的事件，拒收会让它的队列永远传不上来。
		latest := now.Add(RequestSkew).Unix()
		for _, ev := range b.Events {
			if ev.At > latest {
				ev.At = now.Unix()
			}
			if _, err := tx.ExecContext(ctx, `insert into audit_events(device_id, queue_id, batch_seq, seq, at, kind, dir, request_id, revision, peer, proto, port, seconds, not_before, not_after, rule_id, policy_version)
				values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, b.DeviceID, b.QueueID, b.BatchSeq, ev.Seq, ev.At, ev.Kind, ev.Direction, ev.RequestID, ev.Revision,
				ev.PeerDeviceID, ev.Proto, ev.Port, ev.Seconds, ev.NotBefore, ev.NotAfter, ev.RuleID, ev.PolicyVersion); err != nil {
				return err
			}
		}
		status = control.AuditAccepted
		return nil
	})
	if err != nil {
		return "", "", err
	}
	if status == "" {
		return reject(reason)
	}
	return status, "", nil
}

// auditHeads 返回每条审计链最新一批的原文（独立检查点用，AUD-03）。只给仍留有批次的链。
func auditHeads(ctx context.Context, tx *sql.Tx) ([][]byte, error) {
	rows, err := tx.QueryContext(ctx, `select raw from audit_batches b where batch_seq = (select max(batch_seq) from audit_batches c
		where c.device_id = b.device_id and c.queue_id = b.queue_id) order by device_id, queue_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := [][]byte{} // 空表也要给出：签名器据此知道这一轮给了链头（只是一条也没有）
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}

// auditReceived 返回一台设备每条审计链在网关上的最高批次序号（含已过保留期删除的）。
func auditReceived(ctx context.Context, tx *sql.Tx, deviceID string) ([]control.AuditHead, error) {
	rows, err := tx.QueryContext(ctx, `select q.queue_id, max(q.pruned_through, coalesce((select max(batch_seq) from audit_batches b
		where b.device_id = q.device_id and b.queue_id = q.queue_id), 0)) from audit_queues q where q.device_id = ? order by q.queue_id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []control.AuditHead{} // 空表也要给出：端点据此知道网关一批也没有，而不是网关不支持
	for rows.Next() {
		var h control.AuditHead
		if err := rows.Scan(&h.QueueID, &h.BatchSeq); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// PruneAudit 按保留期清理中央审计。网关定时调用（每小时一次），
// 全网一段时间没有新的授权事件、没有设备上传时，旧事件也不会留过保留期（AUD-04、audit.keep）。
func (s *Service) PruneAudit(ctx context.Context) error { return s.auditPrune(ctx) }

// auditPrune 删除超过保留期的批次与事件，并记下每条队列删到了哪一批。
func (s *Service) auditPrune(ctx context.Context) error {
	keep := time.Duration(s.auditKeep.Load())
	if keep <= 0 {
		keep = DefaultAuditKeep
	}
	cut := s.now().Add(-keep).Unix()
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `update audit_queues set pruned_through = max(pruned_through, coalesce((select max(batch_seq) from audit_batches b
			where b.device_id = audit_queues.device_id and b.queue_id = audit_queues.queue_id and b.received_at < ?), 0))`, cut); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `delete from audit_events where exists (select 1 from audit_queues q where q.device_id = audit_events.device_id
			and q.queue_id = audit_events.queue_id and audit_events.batch_seq <= q.pruned_through)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `delete from audit_batches where exists (select 1 from audit_queues q where q.device_id = audit_batches.device_id
			and q.queue_id = audit_batches.queue_id and audit_batches.batch_seq <= q.pruned_through)`)
		return err
	})
}

// AuditEvent 是网站要看的一条设备上报事件。
type AuditEvent struct {
	DeviceID, DeviceName string // 上报的设备
	PeerID, PeerName     string
	core.AuditEvent
}

// Src / Dst 给出这条事件所说的访问来源与目的。
func (e *AuditEvent) Src() (id, name string) {
	if e.Direction == "out" {
		return e.DeviceID, e.DeviceName
	}
	return e.PeerID, e.PeerName
}

func (e *AuditEvent) Dst() (id, name string) {
	if e.Direction == "out" {
		return e.PeerID, e.PeerName
	}
	return e.DeviceID, e.DeviceName
}

func (s *Service) auditEvents(ctx context.Context, where string, limit int, args ...any) ([]AuditEvent, error) {
	v := s.cur.Load()
	name := func(id string) string {
		if m := v.byID[id]; m != nil {
			return m.name
		}
		return ""
	}
	var out []AuditEvent
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `select device_id, seq, at, kind, dir, request_id, revision, peer, proto, port, seconds, not_before, not_after, rule_id, policy_version
			from audit_events `+where+` order by at desc, id desc limit ?`, append(args, limit)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e AuditEvent
			if err := rows.Scan(&e.DeviceID, &e.Seq, &e.At, &e.Kind, &e.Direction, &e.RequestID, &e.Revision, &e.PeerDeviceID, &e.Proto, &e.Port,
				&e.Seconds, &e.NotBefore, &e.NotAfter, &e.RuleID, &e.PolicyVersion); err != nil {
				return err
			}
			e.PeerID = e.PeerDeviceID
			e.DeviceName, e.PeerName = name(e.DeviceID), name(e.PeerID)
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// AuditEvents 列出最近的设备上报事件，新的在前。device 非空时只列这台设备上报的。
func (s *Service) AuditEvents(ctx context.Context, device string, limit int) ([]AuditEvent, error) {
	if device != "" {
		return s.auditEvents(ctx, `where device_id = ?`, limit, device)
	}
	return s.auditEvents(ctx, ``, limit)
}

// AuditGap 是一台设备的日志链上的一处异常。
type AuditGap struct {
	DeviceID, DeviceName string
	Kind                 string // "missing"：缺批次；"requeue"：设备换了新队列（本地日志库被重建）
	From, To             uint64 // missing：缺的批次序号范围（含两端）
	At                   int64  // 发现的大致时刻：缺口之后那一批的接收时间，或新队列第一次出现的时间
}

// AuditReject 是一次被拒收的上传。
type AuditReject struct {
	DeviceID, DeviceName string
	Reason, Digest       string
	At                   int64
}

// AuditGaps 按当前库里的批次算出各设备日志链的缺口。
func (s *Service) AuditGaps(ctx context.Context) ([]AuditGap, error) {
	v := s.cur.Load()
	var out []AuditGap
	add := func(g AuditGap) {
		if m := v.byID[g.DeviceID]; m != nil {
			g.DeviceName = m.name
		}
		out = append(out, g)
	}
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		type queue struct {
			dev, id string
			seen    int64
			next    uint64
		}
		var qs []*queue
		rows, err := tx.QueryContext(ctx, `select device_id, queue_id, first_seen, pruned_through from audit_queues order by device_id, first_seen, queue_id`)
		if err != nil {
			return err
		}
		for rows.Next() {
			q := &queue{}
			if err := rows.Scan(&q.dev, &q.id, &q.seen, &q.next); err != nil {
				rows.Close()
				return err
			}
			q.next++
			qs = append(qs, q)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i, q := range qs {
			if i > 0 && qs[i-1].dev == q.dev {
				add(AuditGap{DeviceID: q.dev, Kind: "requeue", At: q.seen})
			}
			rows, err := tx.QueryContext(ctx, `select batch_seq, received_at from audit_batches where device_id=? and queue_id=? order by batch_seq`, q.dev, q.id)
			if err != nil {
				return err
			}
			for rows.Next() {
				var seq uint64
				var at int64
				if err := rows.Scan(&seq, &at); err != nil {
					rows.Close()
					return err
				}
				if seq > q.next {
					add(AuditGap{DeviceID: q.dev, Kind: "missing", From: q.next, To: seq - 1, At: at})
				}
				q.next = seq + 1
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].At > out[j].At })
	return out, err
}

// AuditRejects 列出最近被拒收的上传。
func (s *Service) AuditRejects(ctx context.Context, limit int) ([]AuditReject, error) {
	v := s.cur.Load()
	var out []AuditReject
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `select device_id, reason, digest, at from audit_rejects order by id desc limit ?`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r AuditReject
			if err := rows.Scan(&r.DeviceID, &r.Reason, &r.Digest, &r.At); err != nil {
				return err
			}
			if m := v.byID[r.DeviceID]; m != nil {
				r.DeviceName = m.name
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// 设备上报的一条授权此刻处在哪一类。
const (
	GrantWaiting = "waiting" // 已申请，等目的端决定
	GrantActive  = "active"  // 生效中
	GrantEnded   = "ended"   // 已拒绝、撤回、取消或到期
)

// GrantSide 是一端对一条授权的最近说法。
type GrantSide struct {
	Kind      string // 最近一条事件的种类；这一端没有上报时为空
	At        int64
	NotBefore int64
	NotAfter  int64
}

// Class 把一端的说法归成三类之一；没有上报时为空。now 用来判断是否已过截止。
func (g GrantSide) Class(now int64) string {
	switch g.Kind {
	case "":
		return ""
	case core.AuditRequestSent, core.AuditRequestDelivered, core.AuditRequestReceived, core.AuditGrantApproved:
		return GrantWaiting
	case core.AuditGrantApplied, core.AuditGrantActive:
		if g.NotAfter != 0 && g.NotAfter <= now {
			return GrantEnded
		}
		return GrantActive
	}
	return GrantEnded
}

// GrantView 是由两端上报的事件合并出的一条授权。它是设备的说法，不是网关的判定：
// 放不放行只由目的设备决定（POL-01），网关没有也不需要这份状态。
type GrantView struct {
	RequestID        string
	Revision         uint64
	SrcID, DstID     string
	SrcName, DstName string
	Proto            string
	Port             uint16
	Seconds          uint64
	Src, Dst         GrantSide // 来源端、目的端各自的最近说法
	At               int64     // 两端中较新的上报时刻
}

// Grants 把保留期内的事件按申请合并：每条申请取最新修订上、两端各自最近的一条事件。
func (s *Service) Grants(ctx context.Context) ([]GrantView, error) {
	evs, err := s.auditEvents(ctx, ``, 20000)
	if err != nil {
		return nil, err
	}
	byID := map[string]*GrantView{}
	var order []*GrantView
	// evs 新的在前：每条申请、每一端第一次遇到的就是它最近的说法。
	for i := range evs {
		e := &evs[i]
		srcID, srcName := e.Src()
		dstID, dstName := e.Dst()
		key := srcID + "\x00" + dstID + "\x00" + e.RequestID
		g := byID[key]
		if g == nil {
			g = &GrantView{RequestID: e.RequestID, Revision: e.Revision, SrcID: srcID, DstID: dstID, SrcName: srcName, DstName: dstName,
				Proto: e.Proto, Port: e.Port, Seconds: e.Seconds, At: e.At}
			byID[key] = g
			order = append(order, g)
		}
		if e.Revision > g.Revision {
			// 另一端已经报到更新的修订：旧修订上的说法作废。
			*g = GrantView{RequestID: e.RequestID, Revision: e.Revision, SrcID: srcID, DstID: dstID, SrcName: srcName, DstName: dstName,
				Proto: e.Proto, Port: e.Port, Seconds: e.Seconds, At: g.At}
		}
		if e.Revision < g.Revision {
			continue
		}
		side := &g.Dst
		if e.Direction == "out" {
			side = &g.Src
		}
		if side.Kind == "" {
			*side = GrantSide{Kind: e.Kind, At: e.At, NotBefore: e.NotBefore, NotAfter: e.NotAfter}
		}
	}
	out := make([]GrantView, 0, len(order))
	for _, g := range order {
		out = append(out, *g)
	}
	return out, nil
}

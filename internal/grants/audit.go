package grants

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/store"
)

// 本文件是端点一侧的审计队列（AUD-01～AUD-04；ADR 0017）。
//
// 审计事件与它所记录的状态变化在同一个事务里落盘：要么都发生，要么都不发生，
// 所以不会出现“授权变了却没有记录”。事件随后被封成批次，用日志签名密钥签名，
// 每批写明上一批原文的摘要；网关只能原样保存或丢弃，丢了会在链上留下缺口。

// 建议值（规格 AUD-04）。
const (
	DefaultAuditMaxBytes = 256 << 20          // 本地队列上限
	DefaultAuditKeep     = 7 * 24 * time.Hour // 已确认批次的本地保留期
	AuditWarnPercent     = 80                 // 用量达到上限的这个百分比时提醒
	auditEventCost       = 256                // 估算用量时每条未封批事件按这么多字节计
)

// ErrAuditFull：审计队列已满。新的申请与批准要先能被记录，所以拒绝；拒绝、撤回、取消不受影响。
var ErrAuditFull = errors.New("grants: 审计队列已满，日志传到网关之前不能新建申请或批准")

var migrationAudit = store.Migration{Version: 3, SQL: `
-- M1-E：审计队列。事件封批之后从 audit_events 删除，原文留在 audit_batches.raw 里。
CREATE TABLE audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  kind TEXT NOT NULL,
  dir TEXT NOT NULL,
  request_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  peer TEXT NOT NULL,
  proto TEXT NOT NULL,
  port INTEGER NOT NULL,
  seconds INTEGER NOT NULL,
  not_before INTEGER NOT NULL,
  not_after INTEGER NOT NULL,
  rule_id TEXT NOT NULL,
  policy_version INTEGER NOT NULL
);
CREATE TABLE audit_batches (
  batch_seq INTEGER PRIMARY KEY,
  raw BLOB NOT NULL,
  events INTEGER NOT NULL,
  created INTEGER NOT NULL,
  acked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE audit_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
`}

func init() {
	Migrations = append(Migrations, migrationAudit, migrationLinks, migrationNotice, migrationNote, migrationOTP)
}

// SetAuditLimit 设定审计队列的字节上限；0 表示不限。
func (b *Book) SetAuditLimit(max int64) {
	b.mu.Lock()
	b.auditMax = max
	b.mu.Unlock()
}

func auditUsage(tx *sql.Tx) (int64, error) {
	var raw, ev int64
	if err := tx.QueryRow(`SELECT COALESCE(SUM(LENGTH(raw)), 0) FROM audit_batches`).Scan(&raw); err != nil {
		return 0, err
	}
	if err := tx.QueryRow(`SELECT COUNT(*) FROM audit_events`).Scan(&ev); err != nil {
		return 0, err
	}
	return raw + ev*auditEventCost, nil
}

// auditRoom 在新建申请与批准之前调用：队列已满时拒绝（AUD-04）。
func (b *Book) auditRoom(tx *sql.Tx) error {
	b.mu.Lock()
	max := b.auditMax
	b.mu.Unlock()
	if max <= 0 {
		return nil
	}
	used, err := auditUsage(tx)
	if err != nil {
		return err
	}
	if used >= max {
		return ErrAuditFull
	}
	return nil
}

// note 在当前事务里记一条审计事件。r 取状态变化之后的值。
func clipID(s string) string {
	if len(s) > core.MaxGrantIDLen {
		return s[:core.MaxGrantIDLen]
	}
	return s
}

func note(tx *sql.Tx, kind, dir string, r *Row, at int64, policyVersion uint64) error {
	_, err := tx.Exec(`INSERT INTO audit_events (at, kind, dir, request_id, revision, peer, proto, port, seconds, not_before, not_after, rule_id, policy_version)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, at, kind, dir, r.RequestID, r.Revision, r.Peer, r.Proto, r.Port, r.Seconds,
		r.NotBefore, r.NotAfter, r.RuleID, policyVersion)
	return err
}

func metaGet(tx *sql.Tx, k string) (string, error) {
	var v string
	err := tx.QueryRow(`SELECT v FROM audit_meta WHERE k = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func metaSet(tx *sql.Tx, k, v string) error {
	_, err := tx.Exec(`INSERT INTO audit_meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}

// AuditIdent 是批次头部里本机的身份。
type AuditIdent struct {
	NetworkID  string
	Generation uint64
	DeviceID   string
	BootID     string
}

// AuditSeal 把尚未封批的事件按序封成批次并签名，返回新封的批数。signer 必须是日志签名密钥。
func (b *Book) AuditSeal(ctx context.Context, signer core.Signer, id AuditIdent) (n int, err error) {
	if signer == nil || signer.Purpose() != core.PurposeDeviceAudit {
		return 0, errors.New("grants: 需要日志签名密钥")
	}
	now := b.now().Unix()
	for {
		sealed := false
		err = b.db.Update(ctx, func(tx *sql.Tx) error {
			rows, err := tx.Query(`SELECT seq, at, kind, dir, request_id, revision, peer, proto, port, seconds, not_before, not_after, rule_id, policy_version
				FROM audit_events ORDER BY seq LIMIT ?`, core.MaxAuditBatchEvents)
			if err != nil {
				return err
			}
			var evs []core.AuditEvent
			for rows.Next() {
				var e core.AuditEvent
				if err := rows.Scan(&e.Seq, &e.At, &e.Kind, &e.Direction, &e.RequestID, &e.Revision, &e.PeerDeviceID, &e.Proto, &e.Port,
					&e.Seconds, &e.NotBefore, &e.NotAfter, &e.RuleID, &e.PolicyVersion); err != nil {
					rows.Close()
					return err
				}
				// 早先版本收下过编号超长的对象：截到批次允许的长度，不让一条事件把后面的全部卡在队列里。
				e.RuleID = clipID(e.RuleID)
				evs = append(evs, e)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if len(evs) == 0 {
				return nil
			}
			queue, err := metaGet(tx, "queue")
			if err != nil {
				return err
			}
			if queue == "" {
				buf := make([]byte, 12)
				if _, err := rand.Read(buf); err != nil {
					return err
				}
				queue = hex.EncodeToString(buf)
				if err := metaSet(tx, "queue", queue); err != nil {
					return err
				}
			}
			var seq uint64
			// 上一批的序号与摘要记在 audit_meta 里：旧批次被清理后链仍然接得上。
			prevSeq, err := metaGet(tx, "prev_seq")
			if err != nil {
				return err
			}
			prevHex, err := metaGet(tx, "prev_digest")
			if err != nil {
				return err
			}
			var prev []byte
			if prevSeq != "" {
				if seq, err = strconv.ParseUint(prevSeq, 10, 64); err != nil {
					return err
				}
				if prev, err = hex.DecodeString(prevHex); err != nil {
					return err
				}
			}
			batch := core.AuditBatch{NetworkID: id.NetworkID, Generation: id.Generation, DeviceID: id.DeviceID, QueueID: queue, BootID: id.BootID,
				BatchSeq: seq + 1, PrevDigest: prev, FirstSeq: evs[0].Seq, LastSeq: evs[len(evs)-1].Seq, Events: evs, IssuedAt: now}
			if err := batch.Validate(); err != nil {
				return err
			}
			raw, err := core.Sign(signer, batch)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO audit_batches (batch_seq, raw, events, created) VALUES (?,?,?,?)`, batch.BatchSeq, raw, len(evs), now); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM audit_events WHERE seq <= ?`, batch.LastSeq); err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			sealed = true
			if err := metaSet(tx, "prev_seq", strconv.FormatUint(batch.BatchSeq, 10)); err != nil {
				return err
			}
			return metaSet(tx, "prev_digest", hex.EncodeToString(sum[:]))
		})
		if err != nil || !sealed {
			return n, err
		}
		n++
	}
}

// AuditBatchRow 是一份待上传的批次。
type AuditBatchRow struct {
	Seq uint64
	Raw []byte
}

// AuditPending 按序列出尚未被网关确认的批次，最多 limit 份、总长不超过 maxBytes。
func (b *Book) AuditPending(ctx context.Context, limit int, maxBytes int) (out []AuditBatchRow, err error) {
	err = b.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT batch_seq, raw FROM audit_batches WHERE acked = 0 ORDER BY batch_seq LIMIT ?`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		total := 0
		for rows.Next() {
			var r AuditBatchRow
			if err := rows.Scan(&r.Seq, &r.Raw); err != nil {
				return err
			}
			if total += len(r.Raw); total > maxBytes && len(out) > 0 {
				break
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return
}

// AuditAck 记下网关已收下（或已有）某一批。
func (b *Book) AuditAck(ctx context.Context, seq uint64) error {
	now := b.now().Unix()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE audit_batches SET acked = ? WHERE batch_seq = ? AND acked = 0`, now, seq)
		return err
	})
}

// AuditReconcile 对照网关报来的各链最高批次（AUD-03、ADR 0020）：网关落后于本机已确认的批次时
// （它从备份恢复，丢了备份之后收下的批次），把本机仍留存的那些批次重新置为待传。
// 只看在 before 之前已确认的批次：之后才确认的，网关报链头时可能还没收下。返回重新置为待传的批数。
func (b *Book) AuditReconcile(ctx context.Context, heads []control.AuditHead, before time.Time) (n int64, err error) {
	err = b.db.Update(ctx, func(tx *sql.Tx) error {
		queue, err := metaGet(tx, "queue")
		if err != nil || queue == "" {
			return err
		}
		var have uint64
		for _, h := range heads {
			if h.QueueID == queue {
				have = h.BatchSeq
			}
		}
		r, err := tx.Exec(`UPDATE audit_batches SET acked = 0 WHERE acked <> 0 AND acked < ? AND batch_seq > ?`, before.Unix(), have)
		if err != nil {
			return err
		}
		n, err = r.RowsAffected()
		return err
	})
	return
}

// AuditPrune 删除确认已超过 keep 的批次；用量到了提醒线时再从最旧的已确认批次删起。未确认的批次不删。
func (b *Book) AuditPrune(ctx context.Context, keep time.Duration) error {
	cut := b.now().Add(-keep).Unix()
	b.mu.Lock()
	max := b.auditMax
	b.mu.Unlock()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM audit_batches WHERE acked <> 0 AND acked <= ?`, cut); err != nil {
			return err
		}
		// 用量到了提醒线：网关已确认的批次中央已有，从最旧的起先删，让出的位置留给还没传上去的日志（AUD-04）。
		// 未确认的批次与事件一条不删。
		for max > 0 {
			used, err := auditUsage(tx)
			if err != nil || used*100 < max*AuditWarnPercent {
				return err
			}
			r, err := tx.Exec(`DELETE FROM audit_batches WHERE batch_seq = (SELECT MIN(batch_seq) FROM audit_batches WHERE acked <> 0)`)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n == 0 {
				return nil
			}
		}
		return nil
	})
}

// AuditStatus 是审计队列的概况。
type AuditStatus struct {
	Bytes    int64 `json:"bytes"`     // 估算的本地用量
	MaxBytes int64 `json:"max_bytes"` // 0 = 不限
	Unsent   int   `json:"unsent"`    // 尚未被网关确认的批数（含未封批的事件折算为 1 批）
	Oldest   int64 `json:"oldest"`    // 最早一份未确认批次的封批时刻；没有则为 0
	Warn     bool  `json:"warn"`      // 用量达到提醒线
	Full     bool  `json:"full"`      // 已满：新建申请与批准被拒绝
	// Backlog：中央积压——控制面在线，但连续几轮上传都没被网关收下（规格 L322）。由 qiaod 填写。
	Backlog bool `json:"backlog,omitempty"`
	// Rejected：网关最近一次拒收本机批次的原因（“第 n 批：原因”）；之后有批次被收下即清空。由 qiaod 填写。
	Rejected string `json:"rejected,omitempty"`
}

func (b *Book) AuditStatus(ctx context.Context) (st AuditStatus, err error) {
	b.mu.Lock()
	st.MaxBytes = b.auditMax
	b.mu.Unlock()
	err = b.db.View(ctx, func(tx *sql.Tx) error {
		var err error
		if st.Bytes, err = auditUsage(tx); err != nil {
			return err
		}
		var ev int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM audit_events`).Scan(&ev); err != nil {
			return err
		}
		if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(MIN(created), 0) FROM audit_batches WHERE acked = 0`).Scan(&st.Unsent, &st.Oldest); err != nil {
			return err
		}
		if ev > 0 {
			st.Unsent++
		}
		return nil
	})
	if st.MaxBytes > 0 {
		st.Warn = st.Bytes*100 >= st.MaxBytes*AuditWarnPercent
		st.Full = st.Bytes >= st.MaxBytes
	}
	return
}

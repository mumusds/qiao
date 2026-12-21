package grants

import (
	"context"
	"database/sql"
)

// 本机事件（OPS-04）。事件只是给操作者的提示与留痕，不参与任何授权判定。
//
// 两类：一次性事件（例如“收到一条新的访问申请”），同一个 key 只记一次；
// 状态类事件（例如“策略同步持续失败”），同一个 key 未恢复期间只合并计数，恢复时标记已恢复。
// 事件里不放秘密，也不放对端的真实地址。

// 事件种类。
const (
	EvRequestNew  = "request_new"  // 收到新的入站访问申请
	EvApplyFailed = "apply_failed" // 规则下发或回执签发未完成，相关范围保持阻断
	EvProof       = "proof"        // 没有有效的中央状态证明
	EvSyncFailed  = "sync_failed"  // 与网关同步持续失败
	EvPathDown    = "path_down"    // 到某对端持续没有可用数据路径
	EvIPCDenied   = "ipc_denied"   // 本机接口上的越权尝试
	EvHalt        = "halt"         // 本机暂停全部业务：时钟失信或启动时本机库写不进
	EvStorage     = "storage"      // 网关存储故障，或本机库写不进（T12）
	EvAudit       = "audit"        // 审计队列：即将满、中央积压、本地已无法记账（AUD-04、规格 L322）
	EvConflict    = "conflict"     // 运行中出现组网网段冲突，冲突范围内的对端暂停组网通信（规格 L220）
	// 已知设备的会话出示的证书与登记的不符，会话已拆除（OPS-04“身份/指纹异常”）。按设备与原因合并，
	// 该设备以登记的证书重新连上时标记已恢复。
	EvIdentityMismatch = "identity_mismatch"
	// 凭动态码批准（勘误 D4）：目的端记“已凭动态码允许”与“动态码途径已锁定”，来源端记“没有凭动态码通过”。
	EvOTPApproved = "otp_approved"
	EvOTPLocked   = "otp_locked"
	EvOTPRefused  = "otp_refused"
)

// Event 是一条本机事件。
type Event struct {
	ID       int64  `json:"id"`
	Seq      int64  `json:"seq"`
	Kind     string `json:"kind"`
	Key      string `json:"key"`
	Subject  string `json:"subject,omitempty"` // 申请编号或对端设备编号
	Detail   string `json:"detail,omitempty"`
	Count    int    `json:"count"`
	Created  int64  `json:"created"`
	Updated  int64  `json:"updated"`
	Resolved int64  `json:"resolved,omitempty"` // 非 0：已恢复的时间
}

const maxEvents = 500

func nextEventSeq(tx *sql.Tx) (int64, error) {
	var seq int64
	err := tx.QueryRow(`SELECT COALESCE(MAX(seq), 0) + 1 FROM events`).Scan(&seq)
	return seq, err
}

// AddEvent 记一条事件。once 为真时同一个 key 只记一次；否则未恢复期间合并计数。
// 返回是否新增了一条（合并与重复返回假）。
func (b *Book) AddEvent(ctx context.Context, kind, key, subject, detail string, once bool) (added bool, err error) {
	now := b.now().Unix()
	err = b.db.Update(ctx, func(tx *sql.Tx) error {
		q := `SELECT id FROM events WHERE key = ? AND resolved = 0 ORDER BY id DESC LIMIT 1`
		if once {
			q = `SELECT id FROM events WHERE key = ? ORDER BY id DESC LIMIT 1`
		}
		var id int64
		switch err := tx.QueryRow(q, key).Scan(&id); err {
		case nil:
			if once {
				return nil
			}
			_, err = tx.Exec(`UPDATE events SET count = count + 1, updated = ?, detail = ? WHERE id = ?`, now, detail, id)
			return err
		case sql.ErrNoRows:
		default:
			return err
		}
		seq, err := nextEventSeq(tx)
		if err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO events (seq, kind, key, subject, detail, created, updated) VALUES (?,?,?,?,?,?,?)`, seq, kind, key, subject, detail, now, now)
		if err != nil {
			return err
		}
		added = true
		last, _ := res.LastInsertId()
		_, err = tx.Exec(`DELETE FROM events WHERE id <= ?`, last-maxEvents)
		return err
	})
	return
}

// ResolveEvent 把某个 key 下未恢复的事件标为已恢复。返回是否有变化。
func (b *Book) ResolveEvent(ctx context.Context, key string) (changed bool, err error) {
	now := b.now().Unix()
	err = b.db.Update(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM events WHERE key = ? AND resolved = 0`, key).Scan(&n); err != nil || n == 0 {
			return err
		}
		seq, err := nextEventSeq(tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE events SET resolved = ?, updated = ?, seq = ? WHERE key = ? AND resolved = 0`, now, now, seq, key)
		changed = err == nil
		return err
	})
	return
}

// Events 列出序号大于 after 的事件（新增或刚恢复的），按序号升序，最多 limit 条。
func (b *Book) Events(ctx context.Context, after int64, limit int) (out []Event, err error) {
	if limit <= 0 || limit > maxEvents {
		limit = maxEvents
	}
	out = []Event{}
	err = b.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, seq, kind, key, subject, detail, count, created, updated, resolved FROM events WHERE seq > ? ORDER BY seq, id LIMIT ?`, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Event
			if err := rows.Scan(&e.ID, &e.Seq, &e.Kind, &e.Key, &e.Subject, &e.Detail, &e.Count, &e.Created, &e.Updated, &e.Resolved); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return
}

// EventSeq 给出最新的事件序号（没有事件时为 0）。
func (b *Book) EventSeq(ctx context.Context) (seq int64, err error) {
	err = b.db.View(ctx, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT COALESCE(MAX(seq), 0) FROM events`).Scan(&seq)
	})
	return
}

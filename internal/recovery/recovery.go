// Package recovery 记录网关或签发端是否处于从备份恢复后的恢复模式（T10、GW-05、ADR 0020）。两边各自的库里各有一张表。
//
// 网关：恢复出来的库落后于真实状态，之后签发的设备、撤销、授权它都可能没有。恢复模式期间网关
// 不让任何设备发现别的设备、不把对端列给谁，拒绝入网、签发、续证、改名与发布；同步只说“恢复中”，设备据此不改动本机。
// 收到签名器在恢复之后签发的状态包时解除：那一份是权威的最新状态，撤销名单完整。
// 恢复时刻之前签发的设备与管理调用凭据一律拒收：库里的一次性记录（nonce）是备份时的，挡不住备份之后用过的凭据。
//
// 签发端：恢复出来的登记簿不知道备份之后的设备、撤销与策略，接着签会造出回退或分叉。恢复模式期间签署、批准、撤销、
// 发布与状态签名一律拒绝，直到 qiao-admin reconcile 按证据核对后解除。签名器在网关报告回退或分叉时也会置这个模式。
package recovery

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Migration 建恢复模式的记录。由 internal/gateway/sync 与 internal/admin 的迁移列表带上。
const Migration = `
create table recovery(
  id          integer primary key check(id = 1),
  active      integer not null,
  restored_at integer not null,
  backup_at   integer not null,
  state_seq   integer not null,
  ended_at    integer not null default 0
) strict;
`

// ErrActive 表示网关处于恢复模式，拒绝这项操作。签发端用 admin.ErrRecovering。
var ErrActive = errors.New("网关处于恢复模式：等状态签名器推送恢复之后签发的状态再试")

// State 是恢复模式的记录。从未恢复过时全为零值。
type State struct {
	Active     bool
	RestoredAt int64  // 恢复时刻（Unix 秒）
	BackupAt   int64  // 所用备份的制作时刻
	StateSeq   uint64 // 备份里签名器状态包的序号
	EndedAt    int64  // 解除时刻；0 表示尚未解除
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Load 读出恢复模式的记录。
func Load(ctx context.Context, q querier) (State, error) {
	var s State
	var active int
	err := q.QueryRowContext(ctx, `select active, restored_at, backup_at, state_seq, ended_at from recovery where id = 1`).
		Scan(&active, &s.RestoredAt, &s.BackupAt, &s.StateSeq, &s.EndedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, nil
	}
	s.Active = active != 0
	return s, err
}

// Enter 在恢复备份的同一事务里置位。
func Enter(ctx context.Context, tx *sql.Tx, restoredAt, backupAt time.Time, stateSeq uint64) error {
	_, err := tx.ExecContext(ctx, `insert into recovery(id, active, restored_at, backup_at, state_seq, ended_at) values(1, 1, ?, ?, ?, 0)
		on conflict(id) do update set active = 1, restored_at = excluded.restored_at, backup_at = excluded.backup_at, state_seq = excluded.state_seq, ended_at = 0`,
		restoredAt.Unix(), backupAt.Unix(), stateSeq)
	return err
}

// Voided 是恢复时作废的东西的数目，显示给操作者。
type Voided struct {
	Sessions, Challenges, Invites, RecoveryCodes, Mail int64
	Credential                                         bool
}

// totpStep 与 internal/gateway/auth 的动态码时间步一致（30 秒）。
const totpStep = 30

// Void 在恢复备份的同一事务里作废备份之后可能已经用过或泄露、而库里无从得知的东西（规格第 8 节“备份/灾难恢复”）：
// 网页会话与登录挑战、未用的邀请、一次性恢复码与独立恢复凭据（消费水位未知，一律作废，须重新生成）、
// 待投递的邮件（里面的验证码已无对应挑战）。动态码的已用时间步推到恢复时刻之后一步：备份之后用过的码不能再用。
func Void(ctx context.Context, tx *sql.Tx, now time.Time) (Voided, error) {
	var v Voided
	n := func(q string, args ...any) (int64, error) {
		r, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return 0, err
		}
		return r.RowsAffected()
	}
	var err error
	if v.Sessions, err = n(`delete from web_sessions`); err != nil {
		return v, err
	}
	if v.Challenges, err = n(`delete from login_challenges`); err != nil {
		return v, err
	}
	if v.Invites, err = n(`update invites set expires_at = ? where used_by is null and expires_at > ?`, now.Unix(), now.Unix()); err != nil {
		return v, err
	}
	if v.RecoveryCodes, err = n(`delete from recovery_codes where used_at = 0`); err != nil {
		return v, err
	}
	c, err := n(`delete from recovery_credential`)
	if err != nil {
		return v, err
	}
	v.Credential = c > 0
	if v.Mail, err = n(`delete from mail_queue`); err != nil {
		return v, err
	}
	step := now.Unix()/totpStep + 1
	_, err = tx.ExecContext(ctx, `update accounts set totp_pending = null, totp_last_step = max(totp_last_step, ?)`, step)
	return v, err
}

// Exit 解除恢复模式。网关只在收到恢复之后签发的状态包时调用；签发端只在核对成功的同一事务里调用。
func Exit(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `update recovery set active = 0, ended_at = ? where id = 1 and active = 1`, now.Unix())
	return err
}

// Stale 报告一份调用凭据是否签发于恢复时刻之前（含恢复时刻所在的那一秒），这样的凭据一律拒收。
func (s State) Stale(issuedAt int64) bool { return s.RestoredAt != 0 && issuedAt <= s.RestoredAt }

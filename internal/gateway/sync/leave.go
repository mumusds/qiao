package sync

import (
	"context"
	"database/sql"
	"errors"
	"sort"

	"github.com/mumusds/qiao/internal/control"
)

// 设备上报的程序版本与退网申请（L152、CL-06、L343；ADR 0028）。两者都只是网关的记录：
// 版本不签名，只供网站显示；退网申请由设备签名，但只是通知，撤销仍由签发端执行。

// migrationLeave 是第 12 版迁移。
const migrationLeave = `
-- 设备同步时上报的程序版本（不签名，只供显示）。
alter table policy_status add column version text not null default '';
-- 设备签名的退网申请：设备已申请退网、等待签发端撤销。撤销之后不再列出。
create table leave_requests(
  device_id    text primary key,
  requested_at integer not null
) strict;
`

// RecordVersion 记下设备同步时上报的程序版本。没报或写法不合规的记为未上报：设备回退到早于版本上报的程序后，
// 页面不能还显示它之前报过的版本。设备不在册或已撤销的不记。
func (s *Service) RecordVersion(ctx context.Context, deviceID, version string) error {
	if s.cur.Load().byID[deviceID] == nil {
		return nil
	}
	if !control.ValidVersion(version) {
		version = ""
	}
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `insert into policy_status(device_id, version) values(?,?)
			on conflict(device_id) do update set version=excluded.version where policy_status.version != excluded.version`, deviceID, version)
		return err
	})
}

// Leave 记下一台设备的退网申请。凭据须由该设备的授权密钥签署、动作是 device.leave；已撤销的设备拒绝。
// 重复申请只更新时刻。
func (s *Service) Leave(ctx context.Context, rawAuth []byte) (string, error) {
	_, who, err := s.deviceAuth(ctx, rawAuth, control.ActionLeave)
	if err != nil {
		return "", err
	}
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `insert into leave_requests(device_id, requested_at) values(?,?)
			on conflict(device_id) do update set requested_at=excluded.requested_at`, who.deviceID, s.now().Unix())
		return err
	})
	return who.deviceID, err
}

// Leaves 列出已申请退网、还没有被撤销的设备，按申请时刻排序。已撤销的设备不再列出（记录保留）。
func (s *Service) Leaves(ctx context.Context) ([]control.LeaveItem, error) {
	v := s.cur.Load()
	out := []control.LeaveItem{}
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `select device_id, requested_at from leave_requests`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var it control.LeaveItem
			if err := rows.Scan(&it.DeviceID, &it.RequestedAt); err != nil {
				return err
			}
			if v.byID[it.DeviceID] != nil {
				out = append(out, it)
			}
		}
		return rows.Err()
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].RequestedAt != out[j].RequestedAt {
			return out[i].RequestedAt < out[j].RequestedAt
		}
		return out[i].DeviceID < out[j].DeviceID
	})
	return out, err
}

// leaveAt 返回设备的退网申请时刻，没有时为 0。
func leaveAt(ctx context.Context, tx *sql.Tx, deviceID string) (int64, error) {
	var at int64
	err := tx.QueryRowContext(ctx, `select requested_at from leave_requests where device_id = ?`, deviceID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return at, err
}

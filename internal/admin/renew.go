package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
)

// 续证与改名（T19、UX-01；ADR 0019）。两者都只换签名对象，不换设备：
// device_id、三把公钥、地址不变，已有的授权照旧有效。换钥即换机，走撤销加重新入网（ADR 0019 第 3 节）。

var (
	ErrDeviceRevoked = errors.New("admin: 设备已撤销，不能续证或改名")
	ErrCertExpired   = errors.New("admin: 设备证书已过期，不能续证；过期的身份须重新入网（T24）")
	ErrNameTaken     = errors.New("admin: 这个名称已被另一台活跃设备使用")
)

const migrationsV5 = `
-- 设备每一次续证、改名之前的那一份签名对象，只增不改。事件历史里据此查到旧名与旧证书。
create table device_history(
  device_id       text not null,
  change          text not null check(change in ('renew','rename')),
  binding_version integer not null,
  binding         blob not null,
  cert_pem        text not null,
  name            text not null,
  name_obj        blob,
  created_at      integer not null
) strict;
create index device_history_device on device_history(device_id, created_at);
`

// current 读出一台设备的当前记录并重新验签。设备不存在、已撤销都返回错误。
func (a *Admin) current(ctx context.Context, tx *sql.Tx, deviceID string) (b core.DeviceBinding, raw []byte, certPEM, name string, nameObj []byte, err error) {
	var state string
	err = tx.QueryRowContext(ctx, `select state, binding, cert_pem, name, name_obj from devices where device_id = ?`, deviceID).
		Scan(&state, &raw, &certPEM, &name, &nameObj)
	if errors.Is(err, sql.ErrNoRows) {
		err = identity.ErrUnknownDevice
		return
	}
	if err != nil {
		return
	}
	if state != "active" {
		err = ErrDeviceRevoked
		return
	}
	if err = core.Verify(raw, a.Trust.NetworkID, a.Trust.Resolver(), &b); err != nil {
		err = fmt.Errorf("admin: 登记簿里的绑定验证失败: %w", err)
	}
	return
}

func history(ctx context.Context, tx *sql.Tx, deviceID, change string, b core.DeviceBinding, raw []byte, certPEM, name string, nameObj []byte, now time.Time) error {
	_, err := tx.ExecContext(ctx, `insert into device_history(device_id, change, binding_version, binding, cert_pem, name, name_obj, created_at) values(?,?,?,?,?,?,?,?)`,
		deviceID, change, b.BindingVersion, raw, certPEM, name, nameObj, now.Unix())
	return err
}

// Renew 为一台活跃设备换发隧道证书：同一 device_id、同三把公钥、同一地址，绑定版本加一，有效期从现在起算。
// 设备已撤销或证书已过期时拒绝。新绑定、成员快照与策略在同一事务里更新；
// 状态签名器随下一份证明下发，网关据成员快照决定给出新旧哪一份绑定。
func (a *Admin) Renew(ctx context.Context, deviceID string) (*Issued, error) {
	var out *Issued
	err := a.db.Update(ctx, func(tx *sql.Tx) error {
		if err := notRecovering(ctx, tx); err != nil {
			return err
		}
		cur, raw, certPEM, name, nameObj, err := a.current(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		now := a.now()
		if now.Unix() >= cur.NotAfter {
			return ErrCertExpired
		}
		next := cur
		next.BindingVersion++
		pem, err := a.issueCert(&next)
		if err != nil {
			return err
		}
		if err := identity.CheckBinding(a.Trust.NetworkID, a.Trust.Prefix(), next); err != nil {
			return err
		}
		if err := identity.CheckRenewal(cur, next); err != nil {
			return err
		}
		signed, err := core.Sign(a.issuer, next)
		if err != nil {
			return err
		}
		if err := history(ctx, tx, deviceID, "renew", cur, raw, certPEM, name, nameObj, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update devices set binding = ?, cert_pem = ? where device_id = ? and state = 'active'`, signed, string(pem), deviceID); err != nil {
			return err
		}
		out = &Issued{DeviceID: deviceID, Binding: signed, CertPEM: pem, Name: nameObj}
		_, _, err = a.signState(ctx, tx, nil) // 成员快照登记的是绑定摘要：同一事务里出新版本
		return err
	})
	return out, err
}

// Rename 给一台活跃设备签一个新的显示名（名称版本加一）。名称先规范化，不能与另一台活跃设备的名称相同。
// 改名不动绑定与成员快照：名称是独立的带版本元数据（core.DeviceName）。
func (a *Admin) Rename(ctx context.Context, deviceID, newName string) ([]byte, error) {
	display, key, err := identity.NormalizeName(newName)
	if err != nil {
		return nil, err
	}
	var out []byte
	err = a.db.Update(ctx, func(tx *sql.Tx) error {
		if err := notRecovering(ctx, tx); err != nil {
			return err
		}
		cur, raw, certPEM, name, nameObj, err := a.current(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `select device_id, name from devices where state = 'active' and device_id <> ?`, deviceID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, n string
			if err := rows.Scan(&id, &n); err != nil {
				rows.Close()
				return err
			}
			if _, k, err := identity.NormalizeName(n); err == nil && k == key {
				rows.Close()
				return fmt.Errorf("%w（%s）", ErrNameTaken, id)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		ver := cur.NameVersion
		if nameObj != nil {
			var dn core.DeviceName
			if err := core.Verify(nameObj, a.Trust.NetworkID, a.Trust.Resolver(), &dn); err != nil {
				return fmt.Errorf("admin: 登记簿里的名称对象验证失败: %w", err)
			}
			if dn.NameVersion > ver {
				ver = dn.NameVersion
			}
		}
		signed, err := a.signName(deviceID, display, ver+1)
		if err != nil {
			return err
		}
		if err := history(ctx, tx, deviceID, "rename", cur, raw, certPEM, name, nameObj, a.now()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update devices set name = ?, name_obj = ? where device_id = ?`, display, signed, deviceID); err != nil {
			return err
		}
		out = signed
		return nil
	})
	return out, err
}

// Due 列出证书在 within 之内到期（含已过期）的活跃设备，按到期时间排序。
func (a *Admin) Due(ctx context.Context, within time.Duration) ([]Device, error) {
	all, err := a.Devices(ctx)
	if err != nil {
		return nil, err
	}
	limit := a.now().Add(within)
	var out []Device
	for _, d := range all {
		if d.State == "active" && !d.NotAfter.IsZero() && !d.NotAfter.After(limit) {
			out = append(out, d)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].NotAfter.Before(out[j-1].NotAfter); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

// HistoryEntry 是设备的一份历史版本。
type HistoryEntry struct {
	Change         string
	BindingVersion uint64
	Name           string
	At             time.Time
}

// History 列出一台设备的历史版本，从旧到新。
func (a *Admin) History(ctx context.Context, deviceID string) ([]HistoryEntry, error) {
	var out []HistoryEntry
	err := a.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `select change, binding_version, name, created_at from device_history where device_id = ? order by created_at, rowid`, deviceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e HistoryEntry
			var at int64
			if err := rows.Scan(&e.Change, &e.BindingVersion, &e.Name, &at); err != nil {
				return err
			}
			e.At = time.Unix(at, 0)
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

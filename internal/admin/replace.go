package admin

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
)

// 换机（ADR 0022 第 1 条）：批准新机的申请、撤销旧设备、记下替换关系，在同一事务里。
// 换钥即换机（ADR 0019 第 2 条）：新设备是新编号、新地址、新密钥，授权一律不继承。

const migrationReplace = `
-- 换机（ADR 0022）：新设备替换了哪一台。只作记录，不据此继承任何授权。
alter table devices add column replaces text;
`

var (
	// ErrReplaceSelf：新申请里的授权公钥就是被替换设备的。换机须用新机上新生成的密钥。
	ErrReplaceSelf = errors.New("admin: 新申请用的是被替换设备自己的密钥；换机须在新机上生成新密钥")
	// ErrReplacedOther：这台新设备已经记为替换了另一台设备。
	ErrReplacedOther = errors.New("admin: 这台设备已记为替换另一台设备")
)

// Replace 核对新申请的指纹后，在一个事务里批准它、撤销旧设备（已撤销的不再动）、记下“替换自”，再重签状态。
// 指纹不符、旧设备不存在、新申请用的是旧设备的密钥时什么都不改。同一组参数重复执行是幂等的（交给网关失败后可原样重试）。
func (a *Admin) Replace(ctx context.Context, oldID string, rawRequest []byte, candidateIP, expectFingerprint string) (*Issued, error) {
	rv, err := a.Inspect(rawRequest, candidateIP)
	if err != nil {
		return nil, err
	}
	if !core.EqualFingerprint(rv.Fingerprint, expectFingerprint) {
		return nil, ErrFingerprint
	}
	var out *Issued
	err = a.db.Update(ctx, func(tx *sql.Tx) error {
		if err := notRecovering(ctx, tx); err != nil {
			return err
		}
		var state string
		var oldKey []byte
		err := tx.QueryRowContext(ctx, `select state, auth_key from devices where device_id = ?`, oldID).Scan(&state, &oldKey)
		if errors.Is(err, sql.ErrNoRows) {
			return identity.ErrUnknownDevice
		}
		if err != nil {
			return err
		}
		if bytes.Equal(oldKey, rv.Request.AuthPublicKey) {
			return ErrReplaceSelf
		}
		if out, _, err = a.approveTx(ctx, tx, rv); err != nil {
			return err
		}
		var prev sql.NullString
		if err := tx.QueryRowContext(ctx, `select replaces from devices where device_id = ?`, out.DeviceID).Scan(&prev); err != nil {
			return err
		}
		if prev.Valid && prev.String != oldID {
			return ErrReplacedOther
		}
		if state == "active" {
			if err := a.revokeTx(ctx, tx, oldID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `update devices set replaces = ? where device_id = ?`, oldID, out.DeviceID); err != nil {
			return err
		}
		_, _, err = a.signState(ctx, tx, nil) // 新成员与撤销在同一版状态里
		return err
	})
	return out, err
}

package admin

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"time"

	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/recovery"
	"github.com/mumusds/qiao/internal/store"
)

// 签发端的加密备份与恢复（T10、ADR 0020）。加密与打包在 internal/keystore，命令在 cmd/qiao-admin。

// FileDB 是登记簿的文件名：备份时另做一致快照，不直接拷贝。
const FileDB = fileDB

// BackupRequired 是恢复时备份里必须有的文件。
func BackupRequired() []string {
	return []string{fileDB, fileTrust, fileIssuer, filePolicy, fileFreshness}
}

// BackupSkip 报告状态目录里不进备份的文件：登记簿另做快照（连同它的日志文件），本机自动解锁秘密永不随备份走。
// 检查点目录不是普通文件，本来就不进备份；它应在另一块盘上，恢复后作为核对的证据。
func BackupSkip(name string) bool {
	switch name {
	case fileDB, fileDB + "-wal", fileDB + "-shm", fileDB + "-journal", "unlock.local":
		return true
	}
	return false
}

// Snapshot 把 dir 里的登记簿做一份一致快照写到 dst，并返回签名器已提交的状态序号。不需要解锁秘密。
func Snapshot(ctx context.Context, dir, dst string) (stateSeq uint64, err error) {
	db, err := store.Open(ctx, filepath.Join(dir, fileDB), migrations)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	if err := db.View(ctx, func(tx *sql.Tx) error {
		s, err := loadSaved(ctx, tx)
		stateSeq = s.Sequence
		return err
	}); err != nil {
		return 0, err
	}
	return stateSeq, db.Backup(ctx, dst)
}

// EnterRecovery 在刚从备份恢复的目录里置恢复模式（qiao-admin restore）：此后签署、批准、撤销、发布与签发一律拒绝，
// 直到 qiao-admin reconcile 按证据核对。返回备份里签名器已提交的状态序号。
func EnterRecovery(ctx context.Context, dir string, now, backupAt time.Time) (stateSeq uint64, err error) {
	path := filepath.Join(dir, fileDB)
	if err := store.CheckIntegrity(ctx, path); err != nil {
		return 0, err
	}
	db, err := store.Open(ctx, path, migrations)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	err = db.Update(ctx, func(tx *sql.Tx) error {
		s, err := loadSaved(ctx, tx)
		if err != nil {
			return err
		}
		stateSeq = s.Sequence
		return recovery.Enter(ctx, tx, now, backupAt, stateSeq)
	})
	return stateSeq, err
}

// Redelivery 是网关缺少或落后的一台活跃设备（网关从备份恢复之后；ADR 0020）。
type Redelivery struct {
	DeviceID, Name string
	Missing        bool // 网关没有它的登记：补登
	Binding        bool // 网关的绑定比登记簿旧（备份之后续过证）：按续证交去
	NameObj        bool // 网关的显示名比登记簿旧（备份之后改过名）：按改名交去
	BindingRaw     []byte
	CertPEM        string
	NameRaw        []byte
}

// Redeliveries 对照网关导出的登记（检查点格式），列出网关缺少或落后的活跃设备。
// 导出里的每份对象都验签，验不过的当作没有；交去的全是签发端已签的对象，不签任何新东西。
func (a *Admin) Redeliveries(ctx context.Context, gw *checkpoint.File) ([]Redelivery, error) {
	bindVer, nameVer := map[string]uint64{}, map[string]uint64{}
	seen := map[string]bool{}
	for _, raw := range gw.Bindings {
		var b core.DeviceBinding
		if core.Verify(raw, a.Trust.NetworkID, a.Trust.Resolver(), &b) != nil {
			continue
		}
		seen[b.DeviceID] = true
		bindVer[b.DeviceID] = max(bindVer[b.DeviceID], b.BindingVersion)
	}
	for _, raw := range gw.Names {
		var n core.DeviceName
		if core.Verify(raw, a.Trust.NetworkID, a.Trust.Resolver(), &n) != nil {
			continue
		}
		nameVer[n.DeviceID] = max(nameVer[n.DeviceID], n.NameVersion)
	}
	var out []Redelivery
	err := a.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `select device_id, name, binding, cert_pem, name_obj from devices where state = 'active' order by created_at, device_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Redelivery
			if err := rows.Scan(&r.DeviceID, &r.Name, &r.BindingRaw, &r.CertPEM, &r.NameRaw); err != nil {
				return err
			}
			var b core.DeviceBinding
			if err := core.Verify(r.BindingRaw, a.Trust.NetworkID, a.Trust.Resolver(), &b); err != nil {
				return fmt.Errorf("admin: 登记簿里 %s 的绑定验证失败: %w", r.DeviceID, err)
			}
			var n core.DeviceName
			hasName := r.NameRaw != nil && core.Verify(r.NameRaw, a.Trust.NetworkID, a.Trust.Resolver(), &n) == nil
			switch {
			case !seen[r.DeviceID]:
				r.Missing = true
			default:
				r.Binding = b.BindingVersion > bindVer[r.DeviceID]
				r.NameObj = hasName && n.NameVersion > nameVer[r.DeviceID]
			}
			if r.Missing || r.Binding || r.NameObj {
				out = append(out, r)
			}
		}
		return rows.Err()
	})
	return out, err
}

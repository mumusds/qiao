package sync

import (
	"context"
	"database/sql"
	"errors"

	"github.com/mumusds/qiao/internal/store"
)

// 最近一次加密备份与它的读回核验（L152），供网站的维护页显示。只记一行，新的覆盖旧的。
// 记录由 qiao-gateway backup 写入；它在备份快照取完之后才写，备份里没有这一行自己。

// migrationBackup 是第 13 版迁移。
const migrationBackup = `
create table backup_record(
  id        integer primary key check (id = 1),
  made_at   integer not null,
  state_seq integer not null,
  bytes     integer not null,
  verified  integer not null, -- 1：读回、解密、库完整性检查都通过
  detail    text not null     -- 没通过时的原因
) strict;
`

// BackupRecord 是最近一次加密备份。
type BackupRecord struct {
	MadeAt   int64
	StateSeq uint64
	Bytes    int64
	Verified bool
	Detail   string
}

// RecordBackup 记下最近一次加密备份。
func RecordBackup(ctx context.Context, db *store.DB, r BackupRecord) error {
	return db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `insert into backup_record(id, made_at, state_seq, bytes, verified, detail) values(1,?,?,?,?,?)
			on conflict(id) do update set made_at=excluded.made_at, state_seq=excluded.state_seq, bytes=excluded.bytes,
			verified=excluded.verified, detail=excluded.detail`, r.MadeAt, r.StateSeq, r.Bytes, r.Verified, r.Detail)
		return err
	})
}

// LastBackup 读最近一次加密备份；没有做过时返回 nil, nil。
func (s *Service) LastBackup(ctx context.Context) (*BackupRecord, error) {
	var r BackupRecord
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `select made_at, state_seq, bytes, verified, detail from backup_record where id = 1`).
			Scan(&r.MadeAt, &r.StateSeq, &r.Bytes, &r.Verified, &r.Detail)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

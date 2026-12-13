package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	_ "modernc.org/sqlite" // 纯 Go 的 SQLite，无 cgo；选型见 docs/adr/0003
)

// MinSQLiteVersion 是可接受的最低 SQLite 版本。3.7.0～3.51.2 存在 WAL 重置缺陷，
// 3.51.3 修复；低于它一律拒绝启动。
const MinSQLiteVersion = "3.51.3"

var (
	ErrSQLiteTooOld = errors.New("store: 内置 SQLite 版本低于下限")
	ErrBadPragma    = errors.New("store: 数据库未处于要求的持久化模式")
	ErrNewerSchema  = errors.New("store: 数据库模式版本高于本程序，拒绝打开")
)

// Migration 是一次模式迁移。Version 从 1 起连续递增，已发布的迁移不得修改。
type Migration struct {
	Version int
	SQL     string
}

// DB 是打开后的数据库。写操作经单个连接串行执行；Update 返回 nil 即表示已落盘
// （WAL + synchronous=FULL，提交时 fsync）。
type DB struct {
	sql           *sql.DB
	path          string
	SQLiteVersion string
	health        health
}

// Open 打开或创建数据库，校验 SQLite 版本与持久化模式，并应用迁移。
func Open(ctx context.Context, path string, migrations []Migration) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	q := url.Values{}
	for _, p := range []string{"journal_mode(WAL)", "synchronous(FULL)", "foreign_keys(1)", "busy_timeout(5000)", "secure_delete(1)"} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	sdb, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	// 单连接：写入串行，且每个连接上的 PRAGMA 都确定生效。
	sdb.SetMaxOpenConns(1)
	db := &DB{sql: sdb, path: path}
	if err := db.verify(ctx); err != nil {
		sdb.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		sdb.Close()
		return nil, err
	}
	if err := db.migrate(ctx, migrations); err != nil {
		sdb.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) verify(ctx context.Context) error {
	var jm string
	var syn, fk int
	if err := db.sql.QueryRowContext(ctx, "select sqlite_version()").Scan(&db.SQLiteVersion); err != nil {
		return err
	}
	if !versionAtLeast(db.SQLiteVersion, MinSQLiteVersion) {
		return fmt.Errorf("%w: %s < %s", ErrSQLiteTooOld, db.SQLiteVersion, MinSQLiteVersion)
	}
	if err := db.sql.QueryRowContext(ctx, "pragma journal_mode").Scan(&jm); err != nil {
		return err
	}
	if err := db.sql.QueryRowContext(ctx, "pragma synchronous").Scan(&syn); err != nil {
		return err
	}
	if err := db.sql.QueryRowContext(ctx, "pragma foreign_keys").Scan(&fk); err != nil {
		return err
	}
	if !strings.EqualFold(jm, "wal") || syn != 2 || fk != 1 {
		return fmt.Errorf("%w: journal_mode=%s synchronous=%d foreign_keys=%d", ErrBadPragma, jm, syn, fk)
	}
	return nil
}

func versionAtLeast(have, min string) bool {
	h, m := strings.Split(have, "."), strings.Split(min, ".")
	for i := 0; i < len(m); i++ {
		var a, b int
		if i < len(h) {
			a, _ = strconv.Atoi(h[i])
		}
		b, _ = strconv.Atoi(m[i])
		if a != b {
			return a > b
		}
	}
	return true
}

func (db *DB) migrate(ctx context.Context, ms []Migration) error {
	for i, m := range ms {
		if m.Version != i+1 {
			return fmt.Errorf("store: 迁移版本须从 1 起连续，位置 %d 处为 %d", i, m.Version)
		}
	}
	return db.Update(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `create table if not exists schema_migrations(version integer primary key, applied_at integer not null) strict`); err != nil {
			return err
		}
		var cur int
		if err := tx.QueryRowContext(ctx, `select coalesce(max(version),0) from schema_migrations`).Scan(&cur); err != nil {
			return err
		}
		if cur > len(ms) {
			return fmt.Errorf("%w: 数据库为 %d，程序为 %d", ErrNewerSchema, cur, len(ms))
		}
		for _, m := range ms[cur:] {
			if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
				return fmt.Errorf("store: 迁移 %d: %w", m.Version, err)
			}
			if _, err := tx.ExecContext(ctx, `insert into schema_migrations(version, applied_at) values(?, unixepoch())`, m.Version); err != nil {
				return err
			}
		}
		return nil
	})
}

// Update 在一个写事务里执行 fn。fn 返回错误则回滚；Update 返回 nil 表示事务已提交并落盘。
// 存储故障归为 ErrStorage，并记进 Health。
func (db *DB) Update(ctx context.Context, fn func(*sql.Tx) error) (err error) {
	defer func() {
		err = classify(err)
		db.health.note(err)
	}()
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	// fn 里 panic（外层 recover，例如 net/http）时也要回滚：库只有一条连接，不回滚就永远占着。提交之后回滚是空操作。
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// View 在只读事务里执行 fn。读不出的存储故障同样归为 ErrStorage（不改变 Health，它只看写入）。
func (db *DB) View(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := db.sql.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return classify(err)
	}
	defer tx.Rollback()
	return classify(fn(tx))
}

// Backup 把一致的快照写到 dst（不得已存在），权限 0600，并做完整性检查（GW-05）。
// 备份文件含与原库相同的敏感内容，加密与离机存放由调用方负责。
func (db *DB) Backup(ctx context.Context, dst string) error {
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("store: 备份目标 %s 已存在", dst)
	}
	if _, err := db.sql.ExecContext(ctx, `vacuum into ?`, dst); err != nil {
		return err
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		return err
	}
	return CheckIntegrity(ctx, dst)
}

// CheckIntegrity 以只读方式打开 path 并运行完整性检查。恢复前必须先通过它。
func CheckIntegrity(ctx context.Context, path string) error {
	sdb, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer sdb.Close()
	var res string
	if err := sdb.QueryRowContext(ctx, "pragma integrity_check").Scan(&res); err != nil {
		return err
	}
	if res != "ok" {
		return fmt.Errorf("store: 完整性检查未通过: %s", res)
	}
	return nil
}

func (db *DB) Close() error { return db.sql.Close() }

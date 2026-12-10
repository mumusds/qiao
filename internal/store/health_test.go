package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 存储故障（这里用 max_page_count 让 SQLite 报“磁盘已满”）归为 ErrStorage 并记进 Health；
// 小的写入照样成功时不清除；距最近一次故障满 HealthSettle 又有写入成功才清除；
// 约束冲突之类的数据错误不算存储故障，也不改变 Health。
func TestStorageClassifiedAndHealth(t *testing.T) {
	db, err := Open(ctx, filepath.Join(t.TempDir(), "q.db"), testMigrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Unix(1_800_000_000, 0)
	db.health.now = func() time.Time { return now }
	if h := db.Health(); h.Err != "" {
		t.Fatalf("新库：%+v", h)
	}
	var pages int
	if err := db.sql.QueryRow(`pragma page_count`).Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.Exec(`pragma max_page_count = ` + strconv.Itoa(pages)); err != nil {
		t.Fatal(err)
	}
	put := func(k int) error {
		return db.Update(ctx, func(tx *sql.Tx) error {
			_, err := tx.Exec(`insert into kv(k, v) values(?, ?)`, k, strings.Repeat("x", 64<<10))
			return err
		})
	}
	small := func() error { // 只改一页里的几个字节：磁盘将满时这种写入照样写得进
		return db.Update(ctx, func(tx *sql.Tx) error {
			_, err := tx.Exec(`delete from kv where k = -1`)
			return err
		})
	}
	err = put(1)
	if !errors.Is(err, ErrStorage) || !IsStorage(err) {
		t.Fatalf("写满时的错误没有归为存储故障：%v", err)
	}
	h := db.Health()
	if h.Err == "" || h.Since.IsZero() {
		t.Fatalf("Health 没有记下：%+v", h)
	}
	now = now.Add(10 * time.Second)
	if put(2) == nil || db.Health().Since != h.Since {
		t.Fatal("一直写不进时应保留最早的起始时刻")
	}
	now = now.Add(10 * time.Second)
	if err := small(); err != nil {
		t.Fatal(err)
	}
	if db.Health().Err == "" {
		t.Fatal("大的写不进、小的写得进时被一次小写入清除了")
	}

	if _, err := db.sql.Exec(`pragma max_page_count = 1000000`); err != nil {
		t.Fatal(err)
	}
	if err := put(1); err != nil {
		t.Fatal(err)
	}
	if db.Health().Err == "" {
		t.Fatal("距最近一次故障不满 HealthSettle 就清除了")
	}
	now = now.Add(HealthSettle)
	if err := small(); err != nil {
		t.Fatal(err)
	}
	if h := db.Health(); h.Err != "" {
		t.Fatalf("恢复后 Health 没有清除：%+v", h)
	}
	err = put(1) // 主键冲突
	if err == nil || IsStorage(err) || errors.Is(err, ErrStorage) {
		t.Fatalf("约束冲突被当成存储故障：%v", err)
	}
	if h := db.Health(); h.Err != "" {
		t.Fatalf("数据错误改变了 Health：%+v", h)
	}
}

package store

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var testMigrations = []Migration{
	{1, `create table kv(k integer primary key, v text not null) strict`},
	{2, `create table marks(name text primary key, n integer not null) strict`},
}

var ctx = context.Background()

func TestOpenVerifiesModeAndVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "q.db")
	db, err := Open(ctx, path, testMigrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	t.Logf("内置 SQLite %s（下限 %s）", db.SQLiteVersion, MinSQLiteVersion)
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("数据库文件权限 %04o", fi.Mode().Perm())
	}
	for have, want := range map[string]bool{"3.51.3": true, "3.51.2": false, "3.54.1": true, "3.7.0": false, "4.0.0": true, "3.52": true} {
		if got := versionAtLeast(have, MinSQLiteVersion); got != want {
			t.Errorf("versionAtLeast(%s) = %v", have, got)
		}
	}
}

func TestMigrationsAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.db")
	db, err := Open(ctx, path, testMigrations[:1])
	if err != nil {
		t.Fatal(err)
	}
	// 事务内出错整体回滚。
	boom := errors.New("boom")
	err = db.Update(ctx, func(tx *sql.Tx) error {
		tx.Exec(`insert into kv values(1,'a')`)
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	var n int
	db.View(ctx, func(tx *sql.Tx) error { return tx.QueryRow(`select count(*) from kv`).Scan(&n) })
	if n != 0 {
		t.Errorf("回滚后仍有 %d 行", n)
	}
	db.Close()
	// 升级到两个迁移。
	db, err = Open(ctx, path, testMigrations)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(ctx, func(tx *sql.Tx) error { _, e := tx.Exec(`insert into marks values('x',1)`); return e }); err != nil {
		t.Errorf("第二个迁移未生效: %v", err)
	}
	db.Close()
	// 旧程序打开新库：拒绝，而不是带着不认识的模式运行。
	if _, err := Open(ctx, path, testMigrations[:1]); !errors.Is(err, ErrNewerSchema) {
		t.Errorf("旧程序打开新库: %v", err)
	}
	// 迁移编号不连续。
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "x.db"), []Migration{{2, `select 1`}}); err == nil {
		t.Error("不连续的迁移编号未被拒绝")
	}
}

func TestBackup(t *testing.T) {
	dir := t.TempDir()
	db, _ := Open(ctx, filepath.Join(dir, "q.db"), testMigrations)
	defer db.Close()
	db.Update(ctx, func(tx *sql.Tx) error { _, e := tx.Exec(`insert into kv values(1,'hello')`); return e })
	bak := filepath.Join(dir, "q.bak")
	if err := db.Backup(ctx, bak); err != nil {
		t.Fatal(err)
	}
	if err := db.Backup(ctx, bak); err == nil {
		t.Error("覆盖已有备份未被拒绝")
	}
	fi, _ := os.Stat(bak)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("备份权限 %04o", fi.Mode().Perm())
	}
	// 备份之后的写入不在备份里；备份可独立打开。
	db.Update(ctx, func(tx *sql.Tx) error { _, e := tx.Exec(`insert into kv values(2,'later')`); return e })
	r, err := Open(ctx, bak, testMigrations)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var n int
	r.View(ctx, func(tx *sql.Tx) error { return tx.QueryRow(`select count(*) from kv`).Scan(&n) })
	if n != 1 {
		t.Errorf("备份里有 %d 行，应为 1", n)
	}
	// 损坏的文件过不了完整性检查。
	raw, _ := os.ReadFile(bak)
	bad := filepath.Join(dir, "bad.bak")
	for i := 4096; i < len(raw) && i < 4096+512; i++ {
		raw[i] ^= 0xff
	}
	os.WriteFile(bad, raw, 0o600)
	if err := CheckIntegrity(ctx, bad); err == nil {
		t.Error("损坏的备份通过了完整性检查")
	}
}

// 子进程：逐条提交，每次提交返回后才向标准输出报告序号。
func TestHelperWriter(t *testing.T) {
	path := os.Getenv("QIAO_STORE_CRASH_DB")
	if path == "" {
		t.Skip("仅作为崩溃测试的子进程运行")
	}
	db, err := Open(ctx, path, testMigrations)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(os.Stdout)
	for i := 1; ; i++ {
		if err := db.Update(ctx, func(tx *sql.Tx) error {
			_, e := tx.Exec(`insert into kv values(?, 'x')`, i)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		w.WriteString("ACK " + strconv.Itoa(i) + "\n")
		w.Flush()
	}
}

// 进程被 SIGKILL 后，所有已向调用方确认的提交都必须还在，且数据库完好。
// 注意：这验证的是进程崩溃，不是掉电；掉电持久性取决于磁盘与文件系统是否如实执行 fsync，
// 属于待内网真机验证项。
func TestAcknowledgedCommitsSurviveKill(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	for round := 0; round < 5; round++ {
		path := filepath.Join(t.TempDir(), "crash.db")
		cmd := exec.Command(os.Args[0], "-test.run", "^TestHelperWriter$")
		cmd.Env = append(os.Environ(), "QIAO_STORE_CRASH_DB="+path)
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		acked := 0
		sc := bufio.NewScanner(out)
		deadline := time.Now().Add(time.Duration(50+round*40) * time.Millisecond)
		for sc.Scan() {
			if s, ok := strings.CutPrefix(sc.Text(), "ACK "); ok {
				acked, _ = strconv.Atoi(s)
			}
			if time.Now().After(deadline) && acked > 0 {
				break
			}
		}
		cmd.Process.Signal(syscall.SIGKILL)
		cmd.Wait()

		db, err := Open(ctx, path, testMigrations)
		if err != nil {
			t.Fatalf("崩溃后无法打开: %v", err)
		}
		var n, max int
		db.View(ctx, func(tx *sql.Tx) error {
			return tx.QueryRow(`select count(*), coalesce(max(k),0) from kv`).Scan(&n, &max)
		})
		db.Close()
		if err := CheckIntegrity(ctx, path); err != nil {
			t.Fatal(err)
		}
		if n != max {
			t.Fatalf("第 %d 轮: 行数 %d 与最大序号 %d 不符，中间有缺口", round, n, max)
		}
		if max < acked {
			t.Fatalf("第 %d 轮: 已确认到 %d，崩溃后只剩 %d", round, acked, max)
		}
		t.Logf("第 %d 轮: 已确认 %d，崩溃后存有 %d", round, acked, max)
	}
}

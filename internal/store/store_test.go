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
	{Version: 1, SQL: `create table kv(k integer primary key, v text not null) strict`},
	{Version: 2, SQL: `create table marks(name text primary key, n integer not null) strict`},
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
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "x.db"), []Migration{{Version: 2, SQL: `select 1`}}); err == nil {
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

func TestCheckAdditive(t *testing.T) {
	for _, ok := range []string{
		"create table t(a integer) strict; create index t_a on t(a);",
		"ALTER TABLE t ADD COLUMN b text not null default ''",
		"alter table t add column c integer;\ncreate unique index u on t(c)",
		"",
	} {
		if err := CheckAdditive(ok); err != nil {
			t.Errorf("%q：%v", ok, err)
		}
	}
	for _, bad := range []string{
		"drop table t", "alter table t rename to u", "alter table t drop column a", "alter table t rename column a to b",
		"update t set a = 1", "delete from t", "insert into t values(1)", "create table t(a); drop index t_a",
		"alter table t add column b text not null", "create trigger x after insert on t begin select 1; end", "pragma foreign_keys=0",
	} {
		if err := CheckAdditive(bad); !errors.Is(err, ErrNotAdditive) {
			t.Errorf("%q 应当拒绝：%v", bad, err)
		}
	}
}

// 上一版程序（少认识若干迁移）打开新版本写过的库：新迁移全部只增不改才打开，并照原样读写；否则拒绝。
func TestOlderProgramOpensAdditiveSchema(t *testing.T) {
	ctx := context.Background()
	base := []Migration{{Version: 1, SQL: `create table t(a integer not null) strict`}}
	add := Migration{Version: 2, SQL: `alter table t add column b text not null default 'x'; create table u(c integer) strict`, Additive: true}
	brk := Migration{Version: 3, SQL: `drop table u`}

	path := filepath.Join(t.TempDir(), "a.db")
	db, err := Open(ctx, path, append(append([]Migration{}, base...), add))
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	// 上一版：不认识第 2 次迁移，照常打开、读写，不执行任何迁移
	old, err := Open(ctx, path, base)
	if err != nil {
		t.Fatalf("只增不改的新迁移应当打得开：%v", err)
	}
	if old.NewerMigrations != 1 {
		t.Errorf("NewerMigrations=%d", old.NewerMigrations)
	}
	if err := old.Update(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, `insert into t(a) values(7)`); return err }); err != nil {
		t.Fatalf("上一版写入：%v", err)
	}
	old.Close()
	// 新版再打开：上一版写的行在，新列取默认值
	db, err = Open(ctx, path, append(append([]Migration{}, base...), add))
	if err != nil {
		t.Fatal(err)
	}
	var b string
	if err := db.View(ctx, func(tx *sql.Tx) error { return tx.QueryRowContext(ctx, `select b from t where a = 7`).Scan(&b) }); err != nil || b != "x" {
		t.Fatalf("b=%q err=%v", b, err)
	}
	db.Close()
	// 再加一次不是只增不改的迁移：上一版与上上版都拒绝
	db, err = Open(ctx, path, append(append([]Migration{}, base...), add, brk))
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(ctx, path, base); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("有不是只增不改的新迁移应当拒绝：%v", err)
	}
	if _, err := Open(ctx, path, append(append([]Migration{}, base...), add)); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("应当拒绝：%v", err)
	}

	// 声明为只增不改、其实不是：程序自己就起不来
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "b.db"), []Migration{{Version: 1, SQL: `create table t(a); drop table t`, Additive: true}}); !errors.Is(err, ErrNotAdditive) {
		t.Fatalf("应当报 ErrNotAdditive：%v", err)
	}

	// 这个机制之前的版本建的库（迁移表没有 additive 一列）：补上列，旧行不算只增不改
	legacy := filepath.Join(t.TempDir(), "c.db")
	db, err = Open(ctx, legacy, base)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `alter table schema_migrations drop column additive; insert into schema_migrations(version, applied_at) values(2, 0)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(ctx, legacy, base); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("旧式迁移表里的新版本应当拒绝：%v", err)
	}
}

func TestCheckFormat(t *testing.T) {
	dir := t.TempDir()
	read := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, FormatFile))
		return strings.TrimSpace(string(b))
	}
	// 没有标记：写成本程序的
	if f, err := CheckFormat(dir, 1, 1); err != nil || f != (Format{1, 1}) || read() != `{"format":1,"min_reader":1}` {
		t.Fatalf("%v %v %q", f, err, read())
	}
	// 新版本（格式 2，旧程序仍读得了）：抬高 format，不抬 min_reader
	if f, err := CheckFormat(dir, 2, 1); err != nil || f != (Format{2, 1}) {
		t.Fatalf("%v %v", f, err)
	}
	// 回退到格式 1 的程序：读得了，标记不动
	if f, err := CheckFormat(dir, 1, 1); err != nil || f != (Format{2, 1}) || read() != `{"format":2,"min_reader":1}` {
		t.Fatalf("%v %v %q", f, err, read())
	}
	// 新版本（格式 3，旧程序读不对）
	if _, err := CheckFormat(dir, 3, 3); err != nil {
		t.Fatal(err)
	}
	before := read()
	if _, err := CheckFormat(dir, 2, 1); !errors.Is(err, ErrNewerFormat) || read() != before {
		t.Fatalf("应当拒绝且不改标记：%v %q", err, read())
	}
	// 读不出、不合规的标记：报错，不猜
	for _, bad := range []string{"", "{", `{"format":1,"min_reader":2}`, `{"format":0,"min_reader":0}`} {
		os.WriteFile(filepath.Join(dir, FormatFile), []byte(bad), 0o600)
		if _, err := CheckFormat(dir, 3, 3); err == nil || errors.Is(err, ErrNewerFormat) {
			t.Errorf("%q 应当报错：%v", bad, err)
		}
	}
	if _, err := CheckFormat(dir, 1, 2); err == nil {
		t.Error("min_reader 高于 current 应当报错")
	}
	// 更新的版本加的未知字段不妨碍旧程序
	os.WriteFile(filepath.Join(dir, FormatFile), []byte(`{"format":5,"min_reader":1,"note":"x"}`), 0o600)
	if _, err := CheckFormat(dir, 1, 1); err != nil {
		t.Errorf("未知字段：%v", err)
	}
}

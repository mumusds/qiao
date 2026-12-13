package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.json")
	for _, v := range []string{"一", "二"} {
		if err := WriteFileAtomic(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(p)
		if err != nil || string(got) != v {
			t.Fatalf("读回 %q %v", got, err)
		}
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("权限 %v", st.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("留下了临时文件: %v", ents)
	}
	// 目录不存在：失败，不留东西。
	if err := WriteFileAtomic(filepath.Join(dir, "none", "a"), []byte("x"), 0o600); err == nil {
		t.Error("目录不存在时没有报错")
	}
}

// fn 里 panic 而外层 recover 之后，事务必须已回滚：库只有一条连接，否则之后的读写全部卡死。
func TestUpdateRollsBackOnPanic(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "x.db"), []Migration{{Version: 1, SQL: `create table t(x integer) strict`}})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	func() {
		defer func() { recover() }()
		db.Update(ctx, func(tx *sql.Tx) error {
			if _, err := tx.Exec(`insert into t values(1)`); err != nil {
				t.Fatal(err)
			}
			panic("处理函数出错")
		})
	}()
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var n int
	if err := db.View(cctx, func(tx *sql.Tx) error { return tx.QueryRow(`select count(*) from t`).Scan(&n) }); err != nil {
		t.Fatalf("panic 之后库不可用: %v", err)
	}
	if n != 0 {
		t.Errorf("panic 的事务没有回滚，表里有 %d 行", n)
	}
}

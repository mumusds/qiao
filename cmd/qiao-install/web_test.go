package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/gateway/conf"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/store"
)

// 首次配置后台网站缺 --recovery-out，或它指向已有的文件：在改动任何东西之前就停（WEB-03）。
func TestInstallWebRecoveryOutFirst(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, conf.FileDB), gwsync.Migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exists := filepath.Join(t.TempDir(), "recovery")
	os.WriteFile(exists, []byte("old"), 0o600)
	for out, want := range map[string]string{"": "需要 --recovery-out", exists: "已存在"} {
		cfg := &conf.Config{Listen: ":8443"}
		_, err := installWeb(ctx, dir, cfg, db, []byte("unlock secret for test"), webOpts{
			set: map[string]bool{"web-listen": true, "web-url": true}, listen: "127.0.0.1:9443", url: "https://admin.example:9443",
			admin: "admin@example.com", recoveryOut: out})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("--recovery-out=%q：%v", out, err)
		}
		if cfg.Web != nil {
			t.Error("报错前改了网站配置")
		}
		if _, err := os.Stat(filepath.Join(dir, conf.FileWebKey)); err == nil {
			t.Error("报错前生成了网站服务秘密")
		}
		var n int
		if err := db.View(ctx, func(tx *sql.Tx) error { return tx.QueryRow(`select count(*) from accounts`).Scan(&n) }); err != nil || n != 0 {
			t.Errorf("报错前加了 %d 个账号（%v）", n, err)
		}
	}
	if b, _ := os.ReadFile(exists); string(b) != "old" {
		t.Error("已有的文件被改了")
	}
}

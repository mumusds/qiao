package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/gateway/conf"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// 备份的读回核验（L152）：解密、库的完整性、状态序号（元数据里的与库里实际的）几项，任一项不对都报出来。
func TestVerifyBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "src.db")
	db, err := store.Open(ctx, dbPath, []store.Migration{{Version: 1, SQL: `create table state_bundle(id integer primary key, sequence integer not null) strict; insert into state_bundle values(1, 7);`}})
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	good, _ := os.ReadFile(dbPath)
	secret := []byte("backup-secret-for-tests")
	kdf := keystore.KDFParams{Time: 1, MemKiB: 19 << 10, Threads: 1}
	write := func(name string, dbData []byte, seq string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		f, _ := os.Create(p)
		defer f.Close()
		files := []keystore.BackupFile{{Name: conf.FileConfig, Mode: 0o600, Data: []byte("{}")}}
		if dbData != nil {
			files = append(files, keystore.BackupFile{Name: conf.FileDB, Mode: 0o600, Data: dbData})
		}
		if err := keystore.WriteBackup(f, keystore.PurposeGatewayBackup, secret, kdf, time.Now(), map[string]string{"state_seq": seq}, files); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := verifyBackup(ctx, write("ok", good, "7"), secret, 7); err != nil {
		t.Fatalf("好的备份：%v", err)
	}
	broken := append([]byte{}, good...)
	for i := 100; i < len(broken) && i < 4096; i++ {
		broken[i] ^= 0xff
	}
	for name, c := range map[string]struct {
		path   string
		secret string
		seq    uint64
		want   string
	}{
		"秘密不对": {write("a", good, "7"), "other-secret", 7, "解密"},
		"序号不对": {write("b", good, "6"), string(secret), 7, "状态序号"},
		// 元数据写的是 9，库里实际是 7：元数据与期望一致也不能放过（序号须从库里读回核对）。
		"库里的序号不对": {write("e", good, "9"), string(secret), 9, "备份里的库状态序号是 7"},
		"库坏了":     {write("c", broken, "7"), string(secret), 7, ""},
		"没有库文件":   {write("d", nil, "7"), string(secret), 7, conf.FileDB},
	} {
		err := verifyBackup(ctx, c.path, []byte(c.secret), c.seq)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：%v", name, err)
		}
	}
}

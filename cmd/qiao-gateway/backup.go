package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/conf"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/recovery"
	"github.com/mumusds/qiao/internal/store"
)

// 网关的加密备份与恢复（T10、GW-05、ADR 0020）。
//
// 备份：库的一致快照加状态目录里的其他文件（配置、信任根、已封存的密钥）。本机自动解锁秘密（unlock.local）不进备份。
// 恢复：只写进空目录；写好后检查库的完整性，作废会话、邀请与一次性恢复材料，进入恢复模式。

// backupSkip 是不进备份的文件：库文件另做快照，日志与临时文件不要，本机解锁秘密永不随备份走。
func backupSkip(name string) bool {
	switch name {
	case conf.FileDB, conf.FileDB + "-wal", conf.FileDB + "-shm", conf.FileDB + "-journal", "unlock.local":
		return true
	}
	return false
}

func cmdBackup(dir string, args []string) error {
	fs := cli.NewFlagSet(program, "backup", "")
	out := fs.String("out", "", "写入加密备份的新文件（仅属主可读）")
	secretFile := fs.String("secret-file", "", "备份秘密文件；不给时用解锁秘密")
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件")
	cli.ParseFlags(fs, args, 0)
	if *out == "" {
		return cli.Usagef("需要 --out")
	}
	secret, err := cli.BackupSecret(dir, *secretFile, *unlockFile, false)
	if err != nil {
		return err
	}
	ctx := context.Background()
	_, trust, db, err := open(ctx, dir)
	if err != nil {
		return err
	}
	defer db.Close()
	tmp, err := os.MkdirTemp("", "qiao-backup-") // 0700：库的快照与原库一样敏感，用完即删
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, conf.FileDB)
	if err := db.Backup(ctx, snap); err != nil {
		return err
	}
	data, err := os.ReadFile(snap)
	if err != nil {
		return err
	}
	// 序号从快照里读，不从正在运行的库读：快照做完之后签名器可能又推来新状态，
	// 那样记下的序号会比备份里实际的新，恢复后的核对（ADR 0020）就对不上。
	seq, err := snapshotSeq(ctx, snap)
	if err != nil {
		return err
	}
	files, others, err := keystore.ReadDirFiles(dir, backupSkip)
	if err != nil {
		return err
	}
	files = append(files, keystore.BackupFile{Name: conf.FileDB, Mode: 0o600, Data: data})
	now := time.Now()
	meta := map[string]string{"network": trust.NetworkID, "generation": strconv.FormatUint(trust.Generation, 10), "state_seq": strconv.FormatUint(seq, 10)}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := keystore.WriteBackup(f, keystore.PurposeGatewayBackup, secret, keystore.DefaultKDF, now, meta, files); err != nil {
		f.Close()
		os.Remove(*out)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(*out)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, f.Name)
	}
	// 读回核验（L152）：重新读文件、用同一份秘密解密，库通过完整性检查，序号与写入时相同。结果记进库，维护页显示。
	rec := gwsync.BackupRecord{MadeAt: now.Unix(), StateSeq: seq}
	if st, err := os.Stat(*out); err == nil {
		rec.Bytes = st.Size()
	}
	if err := verifyBackup(ctx, *out, secret, seq); err != nil {
		rec.Detail = err.Error()
	} else {
		rec.Verified = true
	}
	if err := gwsync.RecordBackup(ctx, db, rec); err != nil {
		fmt.Printf("注意：备份记录没能写进网关的库（维护页看不到这次备份）：%v\n", err)
	}
	fmt.Printf("加密备份已写入 %s\n", *out)
	fmt.Printf("  时间      %s\n", now.Format("2006-01-02 15:04:05"))
	fmt.Printf("  网络      %s（第 %d 代）\n", trust.NetworkID, trust.Generation)
	fmt.Printf("  状态序号  %d\n", seq)
	fmt.Printf("  文件      %s\n", strings.Join(names, " "))
	if len(others) > 0 {
		fmt.Printf("  未备份    %s（不是普通文件）\n", strings.Join(others, " "))
	}
	fmt.Println("备份不含任何端点私钥与本机自动解锁秘密。恢复需要同一份秘密；请与备份分开保存。")
	if !rec.Verified {
		return fmt.Errorf("读回核验没通过，这份备份不能用：%s", rec.Detail)
	}
	fmt.Println("读回核验：通过（重新读出、解密，库的完整性检查与状态序号都对）。这不能代替在干净主机上的恢复演练。")
	return nil
}

// snapshotSeq 读一份库文件（快照或从备份里解出的）里的状态序号；还没有状态时为 0。
func snapshotSeq(ctx context.Context, path string) (seq uint64, err error) {
	sdb, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return 0, err
	}
	defer sdb.Close()
	err = sdb.QueryRowContext(ctx, `select sequence from state_bundle where id = 1`).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

// verifyBackup 读回刚写的备份：解密，库通过完整性检查，元数据里的状态序号、解出的库里实际的状态序号都与写入时相同。
func verifyBackup(ctx context.Context, path string, secret []byte, seq uint64) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	hdr, files, err := keystore.ReadBackup(data, keystore.PurposeGatewayBackup, secret)
	if err != nil {
		return fmt.Errorf("解密：%w", err)
	}
	if hdr.Meta["state_seq"] != strconv.FormatUint(seq, 10) {
		return fmt.Errorf("备份里的状态序号是 %q，不是 %d", hdr.Meta["state_seq"], seq)
	}
	tmp, err := os.MkdirTemp("", "qiao-backup-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, f := range files {
		if f.Name != conf.FileDB {
			continue
		}
		p := filepath.Join(tmp, conf.FileDB)
		if err := os.WriteFile(p, f.Data, 0o600); err != nil {
			return err
		}
		if err := store.CheckIntegrity(ctx, p); err != nil {
			return err
		}
		got, err := snapshotSeq(ctx, p)
		if err != nil {
			return fmt.Errorf("读备份里的库：%w", err)
		}
		if got != seq {
			return fmt.Errorf("备份里的库状态序号是 %d，不是 %d", got, seq)
		}
		return nil
	}
	return fmt.Errorf("备份里没有 %s", conf.FileDB)
}

func cmdRestore(dir string, args []string) error {
	fs := cli.NewFlagSet(program, "restore", "")
	from := fs.String("from", "", "加密备份文件")
	secretFile := fs.String("secret-file", "", "制作备份时用的秘密文件")
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件（备份默认用它加密；也用来核对隧道密钥能否打开）")
	cli.ParseFlags(fs, args, 0)
	if *from == "" {
		return cli.Usagef("需要 --from")
	}
	switch ents, err := os.ReadDir(dir); {
	case err == nil && len(ents) > 0:
		return fmt.Errorf("%s 不是空目录：恢复只写进干净的目录，不覆盖现有的网关", dir)
	case err != nil && !errors.Is(err, os.ErrNotExist):
		// 例如 --dir 误填成一个已有的普通文件：后面会先删掉 dir 再把恢复出的目录改名过去，不能放行。
		return fmt.Errorf("%s 不是可用的目录：%w", dir, err)
	}
	secret, err := cli.BackupSecret(dir, *secretFile, *unlockFile, true)
	if err != nil {
		return err
	}
	if st, err := os.Stat(*from); err != nil {
		return err
	} else if st.Size() > keystore.MaxBackupSize+(8<<20) {
		return errors.New("备份文件过大")
	}
	data, err := os.ReadFile(*from)
	if err != nil {
		return err
	}
	hdr, files, err := keystore.ReadBackup(data, keystore.PurposeGatewayBackup, secret)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, f := range files {
		have[f.Name] = true
	}
	for _, need := range []string{conf.FileDB, conf.FileConfig, conf.FileTrust} {
		if !have[need] {
			return fmt.Errorf("备份里缺少 %s", need)
		}
	}
	// 先写进旁边的临时目录，全部做完再换上：中途失败不留下半个网关。
	parent, base := filepath.Dir(filepath.Clean(dir)), filepath.Base(filepath.Clean(dir))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, "."+base+".restoring-")
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			os.RemoveAll(tmp)
		}
	}()
	if err := keystore.WriteDirFiles(tmp, files); err != nil {
		return err
	}
	ctx := context.Background()
	if err := store.CheckIntegrity(ctx, filepath.Join(tmp, conf.FileDB)); err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(tmp, conf.FileTrust))
	if err != nil {
		return err
	}
	trust, err := core.ParseTrustBundle(raw)
	if err != nil {
		return err
	}
	if hdr.Meta["network"] != trust.NetworkID {
		return errors.New("备份说明里的网络与其中的信任根不一致")
	}
	db, err := store.Open(ctx, filepath.Join(tmp, conf.FileDB), gwsync.Migrations)
	if err != nil {
		return err
	}
	now := time.Now()
	var seq uint64
	var voided recovery.Voided
	err = db.Update(ctx, func(tx *sql.Tx) error {
		e := tx.QueryRowContext(ctx, `select sequence from state_bundle where id = 1`).Scan(&seq)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if err := recovery.Enter(ctx, tx, now, time.Unix(hdr.CreatedAt, 0), seq); err != nil {
			return err
		}
		var err error
		voided, err = recovery.Void(ctx, tx, now)
		return err
	})
	if cerr := db.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	tunnelNote := ""
	if *unlockFile != "" && have[conf.FileTunnelKey] {
		u, err := keystore.ReadSecretFile(*unlockFile)
		if err != nil {
			return err
		}
		if _, err := keystore.LoadTunnel(filepath.Join(tmp, conf.FileTunnelKey), u); err != nil {
			tunnelNote = "隧道密钥用这份解锁秘密打不开：启动前换成原来的解锁秘密"
		}
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return err
	}
	done = true
	fmt.Printf("网关已从备份恢复到 %s\n", dir)
	fmt.Printf("  备份时间  %s\n", time.Unix(hdr.CreatedAt, 0).Format("2006-01-02 15:04:05"))
	fmt.Printf("  网络      %s（第 %d 代）\n", trust.NetworkID, trust.Generation)
	fmt.Printf("  状态序号  %d（备份时）\n", seq)
	fmt.Printf("  已作废    网页会话 %d、登录挑战 %d、未用邀请 %d、恢复码 %d、待发邮件 %d", voided.Sessions, voided.Challenges, voided.Invites, voided.RecoveryCodes, voided.Mail)
	if voided.Credential {
		fmt.Print("、独立恢复凭据")
	}
	fmt.Println()
	if tunnelNote != "" {
		fmt.Printf("  注意      %s\n", tunnelNote)
	}
	fmt.Println("网关处于恢复模式：不让设备互相发现，拒绝入网、签发、续证、改名与发布。")
	fmt.Println("→ 启动网关后，状态签名器推来恢复之后签发的状态即自动解除；之后用 qiao-gateway checkpoint-check 对照独立检查点。")
	fmt.Println("→ 恢复码与独立恢复凭据的消费情况无从得知，已全部作废：请各账号重新生成恢复码，并重新生成独立恢复凭据。")
	return nil
}

// cmdCheckpointCheck 用独立检查点核对网关库（T10、AUD-03）。不一致时以非零退出。
func cmdCheckpointCheck(dir string, args []string) error {
	fs := cli.NewFlagSet(program, "checkpoint-check", "")
	file := fs.String("file", "", "检查点文件（状态签名器写在 --checkpoint-dir 里）")
	asJSON := fs.Bool("json", false, "输出 JSON")
	cli.ParseFlags(fs, args, 0)
	if *file == "" {
		return cli.Usagef("需要 --file")
	}
	ctx := context.Background()
	_, trust, db, err := open(ctx, dir)
	if err != nil {
		return err
	}
	defer db.Close()
	f, err := checkpoint.Read(*file)
	if err != nil {
		return err
	}
	v, err := checkpoint.Verify(f, trust)
	if err != nil {
		return err
	}
	svc, err := gwsync.NewService(ctx, db, trust, time.Now)
	if err != nil {
		return err
	}
	r, err := svc.CheckCheckpoint(ctx, v)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			return err
		}
	} else {
		printCheckpoint(r)
	}
	if !r.OK() {
		os.Exit(cli.ExitFailed)
	}
	return nil
}

func printCheckpoint(r *gwsync.CheckpointReport) {
	st := cli.StyleFor(os.Stdout)
	mark := func(ok bool) string {
		if ok {
			return st.OK("✓")
		}
		return st.Bad("✗")
	}
	fmt.Printf("检查点  %s，状态序号 %d，撤销第 %d 版\n", time.Unix(r.CreatedAt, 0).Format("2006-01-02 15:04:05"), r.CheckpointSeq, r.RevocationCP)
	stateText := map[string]string{gwsync.StateNewer: "高于检查点", gwsync.StateSame: "与检查点相同", gwsync.StateBehind: "落后于检查点：等状态签名器推送最新状态",
		gwsync.StateFork: "与检查点同一序号、内容不同：须人工核对", gwsync.StateNone: "网关没有任何状态：等状态签名器推送"}[r.State]
	stateOK := (r.State == gwsync.StateNewer || r.State == gwsync.StateSame) && r.RevocationGW >= r.RevocationCP
	fmt.Printf("%s 状态    网关状态序号 %d，撤销第 %d 版，%s\n", mark(stateOK), r.GatewaySeq, r.RevocationGW, stateText)
	bad := 0
	for _, c := range r.Chains {
		ok := (c.Status == gwsync.ChainOK || c.Status == gwsync.ChainPruned) && c.Gaps == 0 && c.Broken == 0
		var text string
		switch c.Status {
		case gwsync.ChainOK:
			text = fmt.Sprintf("至第 %d 批一致", c.BatchSeq)
		case gwsync.ChainPruned:
			text = fmt.Sprintf("第 %d 批已过中央保留期", c.BatchSeq)
		case gwsync.ChainMissing:
			text = fmt.Sprintf("没有第 %d 批（网关只到第 %d 批）：端点留存时会自动补传", c.BatchSeq, c.Have)
		case gwsync.ChainAltered:
			text = fmt.Sprintf("第 %d 批与检查点内容不同", c.BatchSeq)
		}
		if c.Gaps > 0 {
			text += fmt.Sprintf("，此前缺 %d 批", c.Gaps)
		}
		if c.Broken > 0 {
			text += fmt.Sprintf("，%d 处接不上", c.Broken)
		}
		if !ok {
			bad++
		}
		fmt.Printf("%s 审计链  %s  队列 %s  %s\n", mark(ok), cli.CleanLine(c.DeviceID), cli.CleanLine(c.QueueID), text)
	}
	if !stateOK {
		bad++
	}
	if bad == 0 {
		fmt.Printf("结果：网关覆盖了这份检查点（%d 条审计链）\n", len(r.Chains))
	} else {
		fmt.Printf("结果：%d 项不一致\n", bad)
	}
}

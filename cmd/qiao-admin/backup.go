package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// 签发端的加密备份、恢复与核对（T10、T13、ADR 0020）。
//
// 备份：登记簿的一致快照加状态目录里的其他文件（信任根、三份已封存的角色密钥、网关引导文件）。本机自动解锁秘密不进备份；
// 检查点目录也不进，它应在另一块盘上，恢复后作核对的证据。
// 恢复：只写进空目录，置恢复模式，什么都不签。核对：按证据重建登记簿，跳过余量重签一版，解除恢复模式。

func cmdBackup(ctx context.Context, c common, out, secretFile string) error {
	if out == "" {
		return cli.Usagef("需要 --out")
	}
	dir := c.dir
	secret, err := cli.BackupSecret(*dir, secretFile, *c.unlockFile, false)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(*dir, "trust.json"))
	if err != nil {
		return fmt.Errorf("%s 不是管理端目录：%w", *dir, err)
	}
	trust, err := core.ParseTrustBundle(raw)
	if err != nil {
		return err
	}
	// 明文快照与原库一样敏感：放在状态目录里（0700，与原库同一块盘、同样的保护），不放系统临时目录；
	// 读进内存后立刻删掉。收到中断信号时快照中止，下面的清理照常执行。
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	tmp, err := os.MkdirTemp(*dir, ".backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, admin.FileDB)
	seq, err := admin.Snapshot(ctx, *dir, snap)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(snap)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return errors.New("已中断，没有写出备份")
	}
	files, others, err := keystore.ReadDirFiles(*dir, admin.BackupSkip)
	if err != nil {
		return err
	}
	files = append(files, keystore.BackupFile{Name: admin.FileDB, Mode: 0o600, Data: data})
	now := time.Now()
	meta := map[string]string{"network": trust.NetworkID, "generation": strconv.FormatUint(trust.Generation, 10), "state_seq": strconv.FormatUint(seq, 10)}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := keystore.WriteBackup(f, keystore.PurposeAdminBackup, secret, keystore.DefaultKDF, now, meta, files); err != nil {
		f.Close()
		os.Remove(out)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(out)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(out)
		return err
	}
	if err := store.SyncDir(filepath.Dir(out)); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, f.Name)
	}
	fmt.Printf("加密备份已写入 %s\n", out)
	fmt.Printf("  时间      %s\n", now.Format("2006-01-02 15:04:05"))
	fmt.Printf("  网络      %s（第 %d 代）\n", trust.NetworkID, trust.Generation)
	fmt.Printf("  状态序号  %d\n", seq)
	fmt.Printf("  文件      %s\n", strings.Join(names, " "))
	if len(others) > 0 {
		fmt.Printf("  未备份    %s（目录或特殊文件）\n", strings.Join(others, " "))
	}
	fmt.Println("三份角色密钥在备份里仍是封存的；恢复需要同一份秘密，请与备份分开保存。")
	return nil
}

func cmdRestore(ctx context.Context, c common, from, secretFile string) error {
	if from == "" {
		return cli.Usagef("需要 --from")
	}
	dir := c.dir
	if ents, err := os.ReadDir(*dir); err == nil && len(ents) > 0 {
		return fmt.Errorf("%s 不是空目录：恢复只写进干净的目录，不覆盖现有的管理端", *dir)
	}
	secret, err := cli.BackupSecret(*dir, secretFile, *c.unlockFile, true)
	if err != nil {
		return err
	}
	if st, err := os.Stat(from); err != nil {
		return err
	} else if st.Size() > keystore.MaxBackupSize+(8<<20) {
		return errors.New("备份文件过大")
	}
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	hdr, files, err := keystore.ReadBackup(data, keystore.PurposeAdminBackup, secret)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, f := range files {
		have[f.Name] = true
	}
	for _, need := range admin.BackupRequired() {
		if !have[need] {
			return fmt.Errorf("备份里缺少 %s", need)
		}
	}
	// 先写进旁边的临时目录，全部做完再换上：中途失败不留下半个管理端。
	clean := filepath.Clean(*dir)
	parent, base := filepath.Dir(clean), filepath.Base(clean)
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
	raw, err := os.ReadFile(filepath.Join(tmp, "trust.json"))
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
	seq, err := admin.EnterRecovery(ctx, tmp, time.Now(), time.Unix(hdr.CreatedAt, 0))
	if err != nil {
		return err
	}
	if err := os.Remove(clean); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmp, clean); err != nil {
		return err
	}
	done = true
	if err := store.SyncDir(filepath.Dir(clean)); err != nil {
		return err
	}
	fmt.Printf("管理端已从备份恢复到 %s\n", clean)
	fmt.Printf("  备份时间  %s\n", time.Unix(hdr.CreatedAt, 0).Format("2006-01-02 15:04:05"))
	fmt.Printf("  网络      %s（第 %d 代）\n", trust.NetworkID, trust.Generation)
	fmt.Printf("  状态序号  %d（备份时）\n", seq)
	fmt.Println("管理端处于恢复模式：备份之后的设备、撤销、续证与策略它都不知道，签署、批准、撤销、发布与状态签名一律拒绝。")
	fmt.Println("→ 运行 qiao-admin reconcile：从网关取当前状态与全部登记，按证据重建登记簿后解除。")
	fmt.Println("  状态签名器检查点目录里的 latest.json 是最新确认记录；独立检查点、端点导出（qiaoctl export-state）")
	fmt.Println("  可作补充。都用 --evidence 文件 给出。")
	return nil
}

// evidenceFlag 收集可重复的 --evidence。
type evidenceFlag []string

func (e *evidenceFlag) String() string     { return strings.Join(*e, ",") }
func (e *evidenceFlag) Set(v string) error { *e = append(*e, v); return nil }

func cmdReconcile(ctx context.Context, c common, files []string, margin uint64, noGateway bool) error {
	if margin == 0 {
		return cli.Usagef("--margin 须大于 0")
	}
	var evs []admin.Evidence
	for _, p := range files {
		f, err := checkpoint.Read(p)
		if err != nil {
			return err
		}
		evs = append(evs, admin.Evidence{Source: p, File: f, Current: f.Kind == checkpoint.KindLatest})
	}
	run := func(a *admin.Admin) error {
		r, err := a.Reconcile(ctx, evs, margin)
		printReconcile(r, err)
		return err
	}
	if noGateway {
		return withAdmin(ctx, c, run)
	}
	return withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
		gctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		f, err := gw.ExportState(gctx, a)
		if err != nil {
			return fmt.Errorf("取不到网关的状态：%w（网关也丢了时用 --no-gateway 只用 --evidence）", err)
		}
		src := "网关"
		if f.Recovering {
			src = "网关（恢复模式中，不是最新确认记录）"
		}
		evs = append([]admin.Evidence{{Source: src, File: f, Current: !f.Recovering}}, evs...)
		return run(a)
	})
}

func printReconcile(r *admin.ReconcileReport, err error) {
	if r == nil {
		return
	}
	st := cli.StyleFor(os.Stdout)
	current := map[string]bool{}
	for _, s := range r.Current {
		current[s] = true
	}
	for _, s := range r.Used {
		mark := ""
		if current[s] {
			mark = "（最新确认记录）"
		}
		fmt.Printf("%s 证据  %s%s\n", st.OK("✓"), s, mark)
	}
	for _, s := range r.Rejected {
		fmt.Printf("%s 证据  %s：验不过或不属于这个网络，未用\n", st.Bad("✗"), s)
	}
	switch {
	case errors.Is(err, admin.ErrEvidenceMissing):
		fmt.Printf("基准：%s（状态序号 %d），但下列设备找不到绑定：\n", r.Base, r.BaseSeq)
		for _, id := range r.Missing {
			fmt.Printf("  %s\n", id)
		}
		fmt.Println("管理端仍在恢复模式。")
		fmt.Println("→ 在这些设备上运行 qiaoctl export-state --out 文件，再用 --evidence 文件 重试。")
		fmt.Println("  拿不到时只能建立新的信任世代（ADR 0020）。")
		return
	case errors.Is(err, admin.ErrEvidenceFork):
		fmt.Println("管理端仍在恢复模式：证据里同一状态序号有两份不同的内容，不能自动判断哪份是真的。")
		fmt.Println("→ 停用可疑的签发端副本，保留全部证据，按 ADR 0020 建立新的信任世代。")
		return
	case errors.Is(err, admin.ErrNoEvidence):
		fmt.Println("管理端仍在恢复模式：没有一份验得过的状态证据。")
		return
	case errors.Is(err, admin.ErrNotCurrent):
		fmt.Println("管理端仍在恢复模式：缺少最新确认记录，证据里可能没有备份之后的撤销，按它们重建会让撤销复活。")
		fmt.Println("→ 给出状态签名器写在检查点目录里的 latest.json（--evidence），或等网关解除恢复模式后重试。")
		fmt.Println("  两者都拿不到时只能建立新的信任世代（ADR 0020）。")
		return
	case err != nil:
		return
	}
	v := r.BaseVersions
	fmt.Printf("基准    %s：状态序号 %d；策略 %d、成员 %d、撤销 %d\n", r.Base, r.BaseSeq, v[0], v[1], v[2])
	fmt.Printf("登记簿  活跃 %d 台、已撤销 %d 台；补登 %d 台、更新 %d 台\n", r.Active, r.Revoked, r.Added, r.Updated)
	if len(r.KeptRevoked) > 0 {
		// 本机已撤销、证据里却还是成员：撤销是在签名器提交之前做的。撤销不可逆，保持撤销，随新的一版发布。
		fmt.Printf("保持撤销  %s（本机登记簿里已撤销，证据里还是成员：撤销不因证据撤回）\n", strings.Join(r.KeptRevoked, " "))
	}
	n := r.NewVersions
	fmt.Printf("新的一版  状态序号 %d；策略 %d、成员 %d、撤销 %d\n", r.NewSeq, n[0], n[1], n[2])
	fmt.Println("管理端已解除恢复模式。")
	fmt.Println("→ 重新启动状态签名器（qiao-admin signer），由它发布新的一版。")
}

// cmdRedeliver 把网关缺少或落后的设备重新交给网关（网关从备份恢复、解除恢复模式之后；ADR 0020）。
// 交去的全是登记簿里已签的对象：缺登记的补登，绑定旧的按续证、显示名旧的按改名，网关逐份按原规则验证。
func cmdRedeliver(ctx context.Context, c common) error {
	return withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
		gctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		f, err := gw.ExportState(gctx, a)
		if err != nil {
			return fmt.Errorf("取不到网关的登记：%w", err)
		}
		list, err := a.Redeliveries(ctx, f)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("网关的登记与签发端一致，没有要补交的设备。")
			return nil
		}
		st := cli.StyleFor(os.Stdout)
		failed := 0
		for _, r := range list {
			var done []string
			var err error
			switch {
			case r.Missing && r.NameRaw == nil:
				err = errors.New("登记簿里没有它的显示名对象：先用 qiao-admin rename 补签")
			case r.Missing:
				if err = gw.Redeliver(ctx, a, control.RedeliverPayload{Binding: r.BindingRaw, CertPEM: r.CertPEM, Name: r.NameRaw}); err == nil {
					done = append(done, "补登")
				}
			default:
				if r.Binding {
					if err = gw.Renew(ctx, a, control.RenewPayload{Binding: r.BindingRaw, CertPEM: r.CertPEM}); err == nil {
						done = append(done, "换上新绑定")
					}
				}
				if r.NameObj && err == nil {
					if err = gw.Rename(ctx, a, control.NamePayload{Name: r.NameRaw}); err == nil {
						done = append(done, "换上新名称")
					}
				}
			}
			if err != nil {
				failed++
				fmt.Printf("%s %s  %s：%v\n", st.Bad("✗"), r.DeviceID, r.Name, err)
				continue
			}
			fmt.Printf("%s %s  %s：%s\n", st.OK("✓"), r.DeviceID, r.Name, strings.Join(done, "、"))
		}
		if failed > 0 {
			return fmt.Errorf("%d 台没有交上（可原样重试）", failed)
		}
		fmt.Println("→ 用 qiao-gateway checkpoint-check 对照最新的独立检查点。")
		return nil
	})
}

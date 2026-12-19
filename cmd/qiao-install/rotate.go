package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/gateway/conf"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/store"
)

// 信任世代轮换（ADR 0022 第 3、4 条）：网关与端点各自把旧世代的状态归档，按新信任根从头安装。

// accountTables 是跨世代迁入新库的网页账号表（原样迁入；web.key 不变，种子与恢复码的摘要照样可用）。
// 会话、登录挑战、邮件队列、操作记录不迁；入网登记、策略、状态、审计从空开始。
var accountTables = []string{"accounts", "recovery_codes", "recovery_credential"}

// gatewayGenFiles 是属于一个信任世代的网关文件：轮换时移进归档。网关配置、web.key、smtp.cred、unlock.local 留下。
var gatewayGenFiles = []string{conf.FileDB, conf.FileDB + "-wal", conf.FileDB + "-shm", conf.FileTrust, conf.FileBootstrap,
	"control-tls.key", "control-tls.crt", conf.FileTunnelKey, conf.FileTunnelPub, conf.FileTunnelCrt}

// nextTrust 读新信任根并核对：指纹与带外拿到的一致、同一网络、同一网段、世代更高。
func nextTrust(cur *core.TrustBundle, path, fp string, sameOverlay bool) (*core.TrustBundle, []byte, error) {
	if path == "" || fp == "" {
		return nil, nil, errors.New("轮换需要新世代的 --trust（或 --bootstrap）与 --trust-fingerprint")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	nt, err := core.ParseTrustBundle(data)
	if err != nil {
		return nil, nil, err
	}
	return nt, data, checkNext(cur, nt, fp, sameOverlay)
}

// already 报告本机是否已经在 path 给出的这一世代上（轮换中断后重跑，或轮换完成后再跑一次）。
func already(cur *core.TrustBundle, path, fp string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	t, err := core.ParseTrustBundle(data)
	return err == nil && t.Fingerprint() == cur.Fingerprint() && core.EqualFingerprint(cur.Fingerprint(), fp)
}

func checkNext(cur, nt *core.TrustBundle, fp string, sameOverlay bool) error {
	switch {
	case !core.EqualFingerprint(nt.Fingerprint(), fp):
		return errors.New("新信任根的指纹与 --trust-fingerprint 不符，未做任何改动")
	case nt.NetworkID != cur.NetworkID:
		return fmt.Errorf("新信任根属于另一个网络（%s，本机是 %s）：轮换只在同一网络内进行", nt.NetworkID, cur.NetworkID)
	case sameOverlay && nt.Overlay != cur.Overlay:
		return fmt.Errorf("新信任根的网段 %s 与现有的 %s 不同", nt.Overlay, cur.Overlay)
	case nt.Generation <= cur.Generation:
		return fmt.Errorf("新信任根是第 %d 世代，不高于本机已有的第 %d 世代：只能向前轮换", nt.Generation, cur.Generation)
	}
	return nil
}

// archiveDir 返回本次轮换的归档目录 <dir>/archive/gen-<旧世代>-<时间>。
func archiveDir(dir string, gen uint64) string {
	return filepath.Join(dir, "archive", fmt.Sprintf("gen-%d-%s", gen, time.Now().UTC().Format("20060102T150405Z")))
}

// interrupted 找出装着旧库的归档目录（最新的一个）；没有则返回空串。
func interrupted(dir string) string {
	m, _ := filepath.Glob(filepath.Join(dir, "archive", "gen-*", conf.FileDB))
	if len(m) == 0 {
		return ""
	}
	sort.Strings(m)
	return filepath.Dir(m[len(m)-1])
}

// listening 报告本机能否连上 addr（监听地址为空主机或任意地址时连回环）：用来判断网关或 qiaod 是否还在运行。
func listening(network, addr string) bool {
	if network == "tcp" {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return false
		}
		if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
			host = "127.0.0.1"
		}
		addr = net.JoinHostPort(host, port)
	}
	c, err := net.DialTimeout(network, addr, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// rotateGateway 把一台已安装的网关换到新的信任世代（ADR 0022 第 3 条）。只做“换库换信任根”这一步：
// 核对新信任根，确认网关已停，把旧世代的文件移进归档，建新库并迁入网页账号，最后写新信任根。
// 之后由调用方按首次安装补齐控制通路 TLS、隧道密钥与引导文件。返回归档目录。
func rotateGateway(ctx context.Context, dir string, cfg *conf.Config, trustPath, fp string) (string, *core.TrustBundle, error) {
	data, err := os.ReadFile(filepath.Join(dir, conf.FileTrust))
	if err != nil {
		if a := interrupted(dir); a != "" {
			return "", nil, fmt.Errorf("上一次轮换在归档途中被打断：旧世代的文件一部分已在 %s。把那里的文件原样移回 %s 后重跑本命令；未做任何改动", a, dir)
		}
		return "", nil, fmt.Errorf("这台网关还没有安装（%w）：首次安装不加 --rotate", err)
	}
	cur, err := core.ParseTrustBundle(data)
	if err != nil {
		return "", nil, err
	}
	if already(cur, trustPath, fp) {
		return "", cur, nil // 上次已换到这一世代：按普通的重复安装补齐其余部分
	}
	nt, raw, err := nextTrust(cur, trustPath, fp, true)
	if err != nil {
		return "", nil, err
	}
	if listening("tcp", cfg.Listen) {
		return "", nil, fmt.Errorf("网关还在运行（控制端口 %s 能连上）：先停止 qiao-gateway 再轮换", cfg.Listen)
	}
	// 旧库不在原地而归档里有：上一次轮换在归档途中被打断。这时照常往下走会新建一个空库、
	// 把空的账号表“迁”过去，网页账号就丢了。停下，让操作者先把归档移回来。
	if _, serr := os.Stat(filepath.Join(dir, conf.FileDB)); errors.Is(serr, os.ErrNotExist) {
		if a := interrupted(dir); a != "" {
			return "", nil, fmt.Errorf("上一次轮换在归档途中被打断：旧库已在 %s。把那里的文件原样移回 %s 后重跑本命令；未做任何改动", a, dir)
		}
	}
	rows, err := readAccounts(ctx, filepath.Join(dir, conf.FileDB))
	if err != nil {
		return "", nil, fmt.Errorf("读不到旧库里的网页账号，未做任何改动：%w", err)
	}
	// 先在旁边建好新库，再成组改名：中途失败时旧文件要么原地未动，要么都在归档里。
	staged := filepath.Join(dir, conf.FileDB+".rotate")
	for _, s := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(staged + s); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", nil, err
		}
	}
	arch := archiveDir(dir, cur.Generation)
	if err := writeNewGatewayDB(ctx, staged, rows, cur.Generation, nt.Generation, arch, dir); err != nil {
		return "", nil, fmt.Errorf("新库没有建成，未做任何改动：%w", err)
	}
	if err := os.MkdirAll(arch, 0o700); err != nil {
		return "", nil, err
	}
	for _, f := range gatewayGenFiles {
		if err := os.Rename(filepath.Join(dir, f), filepath.Join(arch, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", nil, fmt.Errorf("归档 %s 失败（已归档的在 %s）：%w", f, arch, err)
		}
	}
	if err := os.Rename(staged, filepath.Join(dir, conf.FileDB)); err != nil {
		return "", nil, fmt.Errorf("新库没有换上（旧文件在 %s）：%w", arch, err)
	}
	// 新信任根最后写：它存在即表示换库完成。
	if err := writeAtomic(filepath.Join(dir, conf.FileTrust), raw, 0o644); err != nil {
		return "", nil, fmt.Errorf("新信任根没有写上（旧文件在 %s）：%w", arch, err)
	}
	return arch, nt, nil
}

// tableRows 是一张表的列名与全部行。
type tableRows struct {
	cols []string
	rows [][]any
}

// readAccounts 读出旧库里的网页账号表。先按当前迁移打开，保证列与新库一致。
func readAccounts(ctx context.Context, path string) (map[string]tableRows, error) {
	db, err := store.Open(ctx, path, gwsync.Migrations)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	out := map[string]tableRows{}
	err = db.View(ctx, func(tx *sql.Tx) error {
		for _, t := range accountTables {
			rs, err := tx.QueryContext(ctx, `select * from `+t)
			if err != nil {
				return err
			}
			cols, err := rs.Columns()
			if err != nil {
				rs.Close()
				return err
			}
			tr := tableRows{cols: cols}
			for rs.Next() {
				vals := make([]any, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				if err := rs.Scan(ptrs...); err != nil {
					rs.Close()
					return err
				}
				tr.rows = append(tr.rows, vals)
			}
			if err := rs.Close(); err != nil {
				return err
			}
			out[t] = tr
		}
		return nil
	})
	return out, err
}

// writeNewGatewayDB 建新世代的空库，迁入网页账号，并记一条操作记录。
func writeNewGatewayDB(ctx context.Context, path string, in map[string]tableRows, from, to uint64, arch, dir string) error {
	db, err := store.Open(ctx, path, gwsync.Migrations)
	if err != nil {
		return err
	}
	defer db.Close()
	rel, _ := filepath.Rel(dir, arch)
	return db.Update(ctx, func(tx *sql.Tx) error {
		for _, t := range accountTables {
			tr := in[t]
			q := `insert into ` + t + `(` + strings.Join(tr.cols, ", ") + `) values(` + strings.TrimSuffix(strings.Repeat("?, ", len(tr.cols)), ", ") + `)`
			for _, r := range tr.rows {
				if _, err := tx.ExecContext(ctx, q, r...); err != nil {
					return fmt.Errorf("%s: %w", t, err)
				}
			}
		}
		_, err := tx.ExecContext(ctx, `insert into web_ops(at, actor, action, object, result, detail, source) values(?, 'console', 'gateway.rotate', ?, 'ok', ?, 'local')`,
			time.Now().Unix(), fmt.Sprintf("第 %d 世代 → 第 %d 世代", from, to),
			fmt.Sprintf("旧库与密钥归档于 %s；网页账号已迁入，入网登记、策略、状态、审计从空开始", rel))
		return err
	})
}

// writeAtomic 原子地写文件。状态目录属于服务账户而安装器以 root 运行：临时文件名随机、独占创建，
// 改名不跟随目标处的符号链接，所以目录里预先放好的链接不会让 root 写到别处去。
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return store.WriteFileAtomic(path, data, mode)
}

// rejoinClient 把一台入过网的端点换到同一网络的新信任世代（ADR 0022 第 4 条）：核对新引导文件，确认 qiaod 已停，
// 把状态目录里除本机解锁文件外的一切移进归档。之后由调用方按首次安装用全新的密钥入网。
// 返回归档目录与旧名称（新入网默认沿用）；已在这一世代上（重跑）时归档目录为空。
func rejoinClient(dir string, next *core.Bootstrap, fp string) (arch, oldName string, err error) {
	cur, err := endpoint.LoadBootstrap(dir)
	if err != nil {
		return "", "", fmt.Errorf("本机还没有入过网（%w）：首次安装不加 --rejoin", err)
	}
	if next == nil {
		return "", "", errors.New("--rejoin 需要新世代的 --bootstrap 与 --trust-fingerprint")
	}
	if next.Trust.Fingerprint() == cur.Trust.Fingerprint() && core.EqualFingerprint(cur.Trust.Fingerprint(), fp) {
		// 上次已归档、但入网没走完（比如邀请无效）：名称取本机现有的，没有就取最近一份归档里的。
		if oldName = endpoint.CurrentName(dir); oldName == "" {
			oldName = endpoint.CurrentName(newestArchive(dir))
		}
		return "", oldName, nil
	}
	if err := checkNext(&cur.Trust, &next.Trust, fp, true); err != nil {
		return "", "", err
	}
	if sock := ipc.SocketFor(dir, cli.DefaultClientDir, ""); listening("unix", sock) {
		return "", "", fmt.Errorf("qiaod 还在运行（%s 能连上）：先停止 qiaod 再重新入网", sock)
	}
	oldName = endpoint.CurrentName(dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", "", err
	}
	arch = archiveDir(dir, cur.Trust.Generation)
	if err := os.MkdirAll(arch, 0o700); err != nil {
		return "", "", err
	}
	for _, e := range entries {
		if e.Name() == cli.LocalUnlockFile || e.Name() == "archive" {
			continue
		}
		if err := os.Rename(filepath.Join(dir, e.Name()), filepath.Join(arch, e.Name())); err != nil {
			return "", "", fmt.Errorf("归档 %s 失败（已归档的在 %s）：%w", e.Name(), arch, err)
		}
	}
	return arch, oldName, nil
}

// newestArchive 返回 dir/archive 下最近建立的一份归档；没有时为空。
func newestArchive(dir string) string {
	entries, err := os.ReadDir(filepath.Join(dir, "archive"))
	if err != nil {
		return ""
	}
	var best string
	var at time.Time
	for _, e := range entries {
		info, err := e.Info()
		if err == nil && e.IsDir() && info.ModTime().After(at) {
			best, at = filepath.Join(dir, "archive", e.Name()), info.ModTime()
		}
	}
	return best
}

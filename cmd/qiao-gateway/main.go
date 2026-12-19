// qiao-gateway：网关服务。控制面（入网、状态与策略同步、审计收集）、后台网站与可选的中继都由 serve 运行；
// 其余子命令是网关主机控制台上的管理操作（邀请码、账号、SMTP、备份与恢复）。
//
// 网关不持有任何签名私钥，也不持有端点私钥；它只保存并转交经信任根验证过的对象。
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/conf"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/gateway/web"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/release"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/tunnel"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiao-gateway"

// auditPruneEvery 是中央审计定时清理的间隔。保留期本身是配置项 audit.keep（dev/10）；这里只决定过期后最晚多久删掉。
const auditPruneEvery = time.Hour

const usage = `用法：qiao-gateway <命令> [选项]

  serve    运行网关控制服务
  invite   生成一次性邀请码，写入 --out 指定的新文件（仅属主可读）
  web-set      配置后台网站的监听地址与访问地址（--listen --public-url --site-name --tls-cert --tls-key）
  smtp-set     配置发验证码用的内网 SMTP（--addr --tls --from --username --password-file --ca-file --timeout）
  smtp-test    试发一封测试邮件（--to），回填收到的验证码后才启用网页登录（WEB-04）
  mail-status  邮件队列与最近一次投递的情况；--json
  account      管理账号白名单：add|list|disable|enable|role（--email --role admin|operator|auditor）；
               recover：邮箱与认证器都失去时，凭 --credential-file 清除该账号的动态码与会话（可加 --new-email）
  recovery-credential  生成独立恢复凭据，写入 --out 指定的新文件；已有一份未用的时拒绝
  policy-status  每台设备的策略三态：已发布 / 已送达 / 设备确认已在本机生效（GW-03），及是否已确认当前撤销名单（T07）；--json
  backup       加密备份网关状态到 --out 指定的新文件（--secret-file 或 --unlock-file）
  restore      从 --from 指定的加密备份恢复到空的 --dir，并进入恢复模式
  checkpoint-check  对照独立检查点（--file）核对网关库：审计链与状态序号
`

func open(ctx context.Context, dir string) (*conf.Config, *core.TrustBundle, *store.DB, error) {
	cfg, err := conf.Load(dir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("网关尚未安装（先运行 qiao-install gateway）：%w", err)
	}
	if err := cfg.Validate(); err != nil { // 手改配置越界时拒绝启动并指出参数（dev/10）
		return nil, nil, nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, conf.FileTrust))
	if err != nil {
		return nil, nil, nil, err
	}
	trust, err := core.ParseTrustBundle(data)
	if err != nil {
		return nil, nil, nil, err
	}
	db, err := store.Open(ctx, filepath.Join(dir, conf.FileDB), gwsync.Migrations)
	return cfg, trust, db, err
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	cmd := os.Args[1]
	if cli.IsHelp(cmd) { // 显式求助：写到标准输出，退出码 0
		fmt.Print(usage)
		return
	}
	fs := cli.NewFlagSet(program, cmd, "")
	dir := fs.String("dir", cli.DefaultGatewayDir, "网关状态目录")
	var err error
	switch cmd {
	case "--version", "version":
		fmt.Println(version.String(program))
	case "serve":
		unlockFile := fs.String("unlock-file", "", "解锁秘密文件（网关隧道密钥）")
		installRoot := fs.String("install-root", "/", "安装根：维护页从这里读安装器保存的发布信任；实验网指向暂存目录")
		cli.ParseFlags(fs, os.Args[2:], 0)
		err = serve(*dir, *unlockFile, *installRoot)
	case "policy-status":
		asJSON := fs.Bool("json", false, "输出 JSON")
		cli.ParseFlags(fs, os.Args[2:], 0)
		if err := policyStatus(*dir, *asJSON); err != nil {
			cli.Die(program, cli.ExitFailed, err)
		}
	case "web-set":
		err = webSet(*dirOf(os.Args[2:]), stripDir(os.Args[2:]))
	case "smtp-set":
		err = smtpSet(*dirOf(os.Args[2:]), stripDir(os.Args[2:]))
	case "smtp-test":
		err = smtpTest(*dirOf(os.Args[2:]), stripDir(os.Args[2:]))
	case "mail-status":
		err = mailStatus(*dirOf(os.Args[2:]), stripDir(os.Args[2:]))
	case "account":
		err = account(*dirOf(os.Args[2:]), stripDir(os.Args[2:]))
	case "recovery-credential":
		err = recoveryCredential(*dirOf(os.Args[2:]), stripDir(os.Args[2:]))
	case "backup":
		err = cmdBackup(*dirOf(os.Args[2:]), stripDir(os.Args[2:]))
	case "restore":
		err = cmdRestore(*dirOf(os.Args[2:]), stripDir(os.Args[2:]))
	case "checkpoint-check":
		err = cmdCheckpointCheck(*dirOf(os.Args[2:]), stripDir(os.Args[2:]))
	case "invite":
		ttl := fs.Duration("ttl", enroll.DefaultInviteTTL, "有效期，最长 7 天")
		out := fs.String("out", "", "写入邀请码的新文件")
		cli.ParseFlags(fs, os.Args[2:], 0)
		err = invite(*dir, *ttl, *out)
	default:
		cli.UnknownCommand(program, cmd)
	}
	if err != nil {
		code := cli.ExitFailed
		var ue *cli.UsageError
		if errors.As(err, &ue) { // 缺必填选项、子命令写错：参数错误
			code = cli.ExitUsage
		}
		cli.Die(program, code, err)
	}
}

// dirOf 从参数里取 --dir（这些子命令各有自己的旗标集合，--dir 可以出现在任何位置）。
func dirOf(args []string) *string {
	d := cli.DefaultGatewayDir
	for i, a := range args {
		switch {
		case (a == "--dir" || a == "-dir") && i+1 < len(args):
			d = args[i+1]
		case strings.HasPrefix(a, "--dir="):
			d = strings.TrimPrefix(a, "--dir=")
		case strings.HasPrefix(a, "-dir="):
			d = strings.TrimPrefix(a, "-dir=")
		}
	}
	return &d
}

// stripDir 去掉参数里的 --dir。
func stripDir(args []string) (out []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--dir" || a == "-dir":
			i++
		case strings.HasPrefix(a, "--dir=") || strings.HasPrefix(a, "-dir="):
		default:
			out = append(out, a)
		}
	}
	return
}

func invite(dir string, ttl time.Duration, out string) error {
	if out == "" {
		return cli.Usagef("需要 --out：邀请码只写进文件，不打印到终端或日志")
	}
	ctx := context.Background()
	_, trust, db, err := open(ctx, dir)
	if err != nil {
		return err
	}
	defer db.Close()
	svc, err := enroll.NewService(db, trust, time.Now)
	if err != nil {
		return err
	}
	tok, exp, err := svc.CreateInvite(ctx, ttl)
	if err != nil {
		return err
	}
	if err := cli.WriteSecretFile(out, []byte(tok+"\n")); err != nil {
		return err
	}
	fmt.Printf("邀请码已写入 %s，%s 前有效，只能用一次。请经安全途径交给安装设备的人。\n", out, exp.Format(time.RFC3339))
	return nil
}

func serve(dir, unlockFile, installRoot string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cfg, trust, db, err := open(ctx, dir)
	if err != nil {
		return err
	}
	defer db.Close()
	svc, err := enroll.NewService(db, trust, time.Now)
	if err != nil {
		return err
	}
	syn, err := gwsync.NewService(ctx, db, trust, time.Now)
	if err != nil {
		return err
	}
	svc.SetRateLimit(cfg.EnrollLimit())
	syn.SetDirectory(cfg.DirectoryVisible())
	syn.SetRelay(cfg.RelayEnabled())
	syn.SetStaleAfter(cfg.StaleAfter(gwsync.DefaultStaleAfter))
	syn.SetAuditKeep(cfg.AuditKeep(gwsync.DefaultAuditKeep))
	syn.SetAuditLimits(cfg.AuditLimits())
	cert, pin, err := keystore.EnsureServerTLS(dir, nil)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	tun, err := startTunnel(dir, unlockFile, cfg, trust, syn, log)
	if err != nil {
		return err
	}
	var relayLimited func() []web.RelayHit
	if tun != nil {
		defer tun.Stop()
		if cfg.RelayEnabled() {
			rw := newRelayWatch()
			go rw.run(ctx, tun.RelayDrops, log)
			relayLimited = rw.list
		}
	}
	// 新设备签发后要进入视图；定期刷新即可，发布策略时另有即时刷新。
	// 同一循环里看库的写入健康（store.Health），存储故障与恢复各写一行日志（GW-06）；
	// 每小时按保留期清理一次中央审计，不等设备上传（AUD-04）。
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		sick := ""
		var pruned time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := syn.Refresh(ctx); err != nil && ctx.Err() == nil {
					log.Warn("刷新成员视图失败", "error", err)
				}
				if time.Since(pruned) >= auditPruneEvery {
					if err := syn.PruneAudit(ctx); err != nil && ctx.Err() == nil {
						log.Warn("清理中央审计失败", "error", err)
					} else {
						pruned = time.Now()
					}
				}
				if h := db.Health(); h.Err != sick {
					if h.Err != "" {
						log.Error("网关存储故障：库写不进，设备取不到新的状态证明；腾出空间或修复磁盘后自动恢复", "error", h.Err)
					} else {
						log.Info("网关存储已恢复")
					}
					sick = h.Err
				}
			}
		}
	}()

	releaseTrust := func() (*release.Trust, error) { return release.LoadTrust(installRoot) }
	site, err := startWeb(ctx, dir, unlockFile, cfg, db, cert, syn, svc, log, gatewayCertNotAfter(dir, trust), relayLimited, releaseTrust)
	if err != nil {
		return err
	}

	mux := svc.Mux(log)
	syn.Register(mux, log, svc.CheckAdmin)
	srv := &http.Server{
		Handler:           mux,
		TLSConfig:         control.ServerTLS(cert), // 只用 X25519MLKEM768（ADR 0023）
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	srv.RegisterOnShutdown(syn.WakeWatchers) // 挂着的状态提示马上答，关停不用等它们挂满
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	log.Info("网关控制服务已启动", "listen", cfg.Listen, "network", trust.NetworkID, "tls_pin", pin)
	return serveUntil(ctx, func() error { return srv.ServeTLS(ln, "", "") }, func(sctx context.Context) {
		if site != nil {
			site.Shutdown(sctx)
		}
		srv.Shutdown(sctx)
	})
}

// serveUntil 运行 serve，直到 ctx 取消后关停；返回前等 shutdown 做完（在途请求答完或 5 秒到）。
// http.Server 的 Serve 在关停一开始就返回 ErrServerClosed：不等的话，调用方随即关库，
// 在途的请求（包括关停时被叫醒的状态提示）就会读到已关闭的库。
func serveUntil(ctx context.Context, serve func() error, shutdown func(context.Context)) error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdown(sctx)
	}()
	if err := serve(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}

// gatewayCertNotAfter 给出网关隧道证书的截止时间，供网站提醒换发：0 表示还没有证书，-1 表示证书验不过。
func gatewayCertNotAfter(dir string, trust *core.TrustBundle) int64 {
	crt, err := os.ReadFile(filepath.Join(dir, conf.FileTunnelCrt))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	info, err := nebcert.VerifyDevice([]byte(trust.CACertPEM), crt, time.Now())
	if err != nil {
		return -1
	}
	return info.NotAfter.Unix()
}

// startTunnel 起网关的隧道节点：发现（按许可关系应答）与密文中继。
// 还没有隧道证书时只提供控制服务，返回 nil。
func startTunnel(dir, unlockFile string, cfg *conf.Config, trust *core.TrustBundle, syn *gwsync.Service, log *slog.Logger) (*tunnel.Tunnel, error) {
	crt, err := os.ReadFile(filepath.Join(dir, conf.FileTunnelCrt))
	if errors.Is(err, os.ErrNotExist) {
		log.Warn("网关还没有隧道证书：只提供控制服务，设备之间无法建立数据路径。见 qiao-install gateway 的提示")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	secret, _, err := cli.Unlock(dir, unlockFile, false)
	if err != nil {
		return nil, err
	}
	key, err := keystore.LoadTunnel(filepath.Join(dir, conf.FileTunnelKey), secret)
	if err != nil {
		return nil, err
	}
	debug.FreeOSMemory() // 口令派生用掉的内存立即归还系统
	listen, err := netip.ParseAddrPort(cfg.TunnelListen)
	if err != nil {
		return nil, fmt.Errorf("tunnel_listen 须为 IP:端口：%w", err)
	}
	t, err := tunnel.Start(tunnel.Config{Gateway: true, CAPEM: []byte(trust.CACertPEM), CertPEM: crt, Key: key,
		Self: preflight.GatewayAddr(trust.Prefix()), Overlay: trust.Prefix(), Listen: listen, Relay: cfg.RelayEnabled(), Logger: log,
		Tuning: tunnel.Tuning{IdleTimeout: conf.Dur(cfg.TunnelIdle, tunnel.DefaultIdleTimeout), RelayRate: cfg.RelayRate(tunnel.DefaultRelayRate),
			SocketBuffer: cfg.TunnelBuffer}})
	if err != nil {
		return nil, err
	}
	t.SetQueryFilter(syn.Allowed)
	syn.SetEstablished(t.Established)
	log.Info("网关隧道已启动", "listen", cfg.TunnelListen, "relay", cfg.RelayEnabled(), "relay_rate_mbit", cfg.RelayRate(tunnel.DefaultRelayRate)*8/1_000_000,
		"tunnel_buffer", cmp.Or(cfg.TunnelBuffer, tunnel.DefaultSocketBuffer))
	return t, nil
}

// policyStatus 显示每台设备的策略三态。“已送达”是网关自己的记录；“已生效”只来自设备签名的确认，
// 网关不能代替设备声称规则已生效（GW-03）。
func policyStatus(dir string, asJSON bool) error {
	ctx := context.Background()
	_, trust, db, err := open(ctx, dir)
	if err != nil {
		return err
	}
	defer db.Close()
	syn, err := gwsync.NewService(ctx, db, trust, time.Now)
	if err != nil {
		return err
	}
	list, err := syn.Status(ctx)
	if err != nil {
		return err
	}
	type row struct {
		gwsync.DeviceStatus
		State string `json:"state"`
	}
	rows := make([]row, 0, len(list))
	for _, d := range list {
		rows = append(rows, row{d, d.State()})
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(rows)
	}
	text := map[string]string{gwsync.PolicyApplied: "已生效（设备签名确认）", gwsync.PolicyDelivered: "已送达，未确认", gwsync.PolicyNotDelivered: "未送达",
		gwsync.PolicyFailed: "设备报告未生效", gwsync.PolicyNone: "尚无策略"}
	for _, r := range rows {
		fmt.Printf("%s\t发布 %d\t送达 %d\t确认 %d\t%s", r.DeviceID, r.Published, r.Delivered, r.AckVersion, text[r.State])
		if r.State == "failed" {
			fmt.Printf("：%s", cli.CleanLine(r.AckReason)) // 设备签名对象里的文字：过滤终端控制字符
		}
		// 撤销名单（T07）：设备签名确认已按当前版本执行，否则标“未确认”。
		rev := "已确认"
		if r.AckRevocation < r.Revocation {
			rev = "未确认"
		}
		fmt.Printf("\t撤销名单 %d：%s", r.Revocation, rev)
		fmt.Println()
	}
	return nil
}

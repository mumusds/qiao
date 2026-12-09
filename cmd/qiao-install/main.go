// qiao-install：安装器（OPS-01、OPS-05、CL-01）。
//
// 两个子命令都可以反复执行：已有的密钥、身份与配置原样保留，只补齐缺的部分。
// 安装器不改默认路由、不改 DNS、不碰组网网段以外的任何网络配置。
// 秘密（邀请码、解锁秘密）只从文件读，不经命令行参数。
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mumusds/qiao/deploy"
	"github.com/mumusds/qiao/desktop"
	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/desktopui"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/gateway/conf"
	"github.com/mumusds/qiao/internal/gateway/mail"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiao-install"

const usage = `用法：qiao-install <gateway|client|ui> [选项]

  gateway  在网关主机上安装：登记信任根、生成控制通路 TLS 密钥、建库、输出引导文件
             --rotate 换到同一网络的新信任世代（旧库归档，网页账号迁入；见 docs/dev/13）
  client   在端点上安装并入网：核对信任根指纹、生成本机密钥、提交入网申请、领取身份
             --rejoin 网络换到新信任世代后重新入网（旧状态归档，全新密钥，授权不继承）
             --ui auto|cli|tray 选择操作界面：auto（默认）在有 GTK 4 的桌面上装托盘，否则只用命令行
             --operator 账户 把这个本机账户加进操作组（可批准、撤回）；组不存在时先建
  ui       单独安装或移除桌面托盘：--mode auto|cli|tray（以后装了桌面，或想改回只用命令行）

都可重复执行。加 -h 查看各自选项。
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	var err error
	code := cli.ExitFailed
	switch os.Args[1] {
	case "--version", "version":
		fmt.Println(version.String(program))
	case "gateway":
		code, err = installGateway(os.Args[2:])
	case "client":
		code, err = installClient(os.Args[2:])
	case "ui":
		code, err = installUI(os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	if err != nil {
		cli.Die(program, code, err)
	}
	os.Exit(code)
}

// preflightOverlay 检查组网网段与本机已有网络是否重叠（CL-02、T29）。
func preflightOverlay(overlay netip.Prefix, tun string) error {
	nets, err := preflight.LocalNets()
	if err != nil {
		return err
	}
	cs := preflight.FindConflicts(overlay, nets, tun)
	if len(cs) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("预检未通过，未做任何改动：\n")
	for _, c := range cs {
		fmt.Fprintf(&b, "  - %s\n", c)
	}
	b.WriteString("请调整本机上冲突的网络，或让管理员为组网另选网段。")
	return errors.New(b.String())
}

func installGateway(args []string) (int, error) {
	fs := flag.NewFlagSet(program+" gateway", flag.ExitOnError)
	dir := fs.String("dir", cli.DefaultGatewayDir, "网关状态目录")
	trustPath := fs.String("trust", "", "管理端 qiao-admin init 生成的信任根文件")
	trustFP := fs.String("trust-fingerprint", "", "经另一条途径拿到的信任根指纹")
	listen := fs.String("listen", ":8443", "控制服务监听地址")
	publicURL := fs.String("public-url", "", "端点访问网关用的地址，如 https://203.0.113.5:8443")
	tunnelListen := fs.String("tunnel-listen", fmt.Sprintf("0.0.0.0:%d", defaultTunnelPort), "隧道（发现与中继）的 UDP 监听地址")
	tunnelPublic := fs.String("tunnel-public", "", "端点访问隧道用的 host:port，默认取 --public-url 的主机加隧道端口")
	tunnelCert := fs.String("tunnel-cert", "", "管理端 qiao-admin gateway-cert 签发的证书")
	noRelay := fs.Bool("no-relay", false, "只做发现，不转发密文")
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件（保护网关隧道密钥）")
	unlockLocal := fs.Bool("unlock-local", false, "把随机解锁秘密存在状态目录内（保护弱）")
	tun := fs.String("tun", cli.DefaultTun, "隧道接口名")
	webListen := fs.String("web-listen", "", "后台网站监听地址（管理入口，不与控制端口合用）；给出即配置网站")
	webURL := fs.String("web-url", "", "浏览器访问后台网站用的地址，如 https://admin.corp.example:9443")
	siteName := fs.String("site-name", "", "邮件与页面上显示的站点名")
	adminEmail := fs.String("admin-email", "", "首位管理员的邮箱（加入登录白名单）")
	smtpAddr := fs.String("smtp-addr", "", "内网 SMTP 服务器 host:port")
	smtpTLS := fs.String("smtp-tls", mail.TLSStartTLS, "starttls / implicit / none（none 只用于本机测试）")
	smtpFrom := fs.String("smtp-from", "", "发件地址")
	smtpUser := fs.String("smtp-username", "", "SMTP 用户名；空则不认证")
	smtpPwFile := fs.String("smtp-password-file", "", "存放 SMTP 口令的文件（仅属主可读）；不给则在终端上隐藏输入")
	smtpCA := fs.String("smtp-ca-file", "", "校验 SMTP 服务器证书用的 CA（PEM）")
	recoveryOut := fs.String("recovery-out", "", "把独立恢复凭据写入这个新文件（仅属主可读）；首次配置网站时必须给出")
	rotate := fs.Bool("rotate", false, "换到同一网络的新信任世代（--trust 新信任根 --trust-fingerprint 新指纹）：旧库与密钥归档，网页账号迁入新库；网关须先停止")
	fs.Parse(args)
	ctx := context.Background()

	savedTrust := filepath.Join(*dir, conf.FileTrust)
	cfg, err := conf.Load(*dir)
	if errors.Is(err, os.ErrNotExist) {
		cfg = &conf.Config{}
	} else if err != nil {
		return cli.ExitFailed, err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if cfg.Listen == "" || set["listen"] {
		cfg.Listen = *listen
	}
	if set["public-url"] {
		cfg.PublicURL = *publicURL
	}
	if cfg.TunnelListen == "" || set["tunnel-listen"] {
		cfg.TunnelListen = *tunnelListen
	}
	if set["no-relay"] {
		relay := !*noRelay
		cfg.Relay = &relay
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return cli.ExitUsage, errors.New("需要 --public-url，且必须是 https:// 地址")
	}
	if set["tunnel-public"] {
		cfg.TunnelPublic = *tunnelPublic
	}
	if cfg.TunnelPublic == "" {
		_, port, err := net.SplitHostPort(cfg.TunnelListen)
		if err != nil {
			return cli.ExitUsage, fmt.Errorf("--tunnel-listen 无效：%w", err)
		}
		cfg.TunnelPublic = net.JoinHostPort(u.Hostname(), port)
	}
	if err := cfg.Validate(); err != nil {
		return cli.ExitUsage, err
	}
	var archived string
	if *rotate {
		// 换库之后要用解锁秘密新建隧道密钥：在动任何文件之前确认拿得到。
		if _, _, err := cli.Unlock(*dir, *unlockFile, false); err != nil {
			return cli.ExitUsage, err
		}
		if archived, _, err = rotateGateway(ctx, *dir, cfg, *trustPath, *trustFP); err != nil {
			return cli.ExitFailed, err
		}
	}

	// 信任根：首次须与带外指纹核对；之后只接受同一个网络。
	var trust *core.TrustBundle
	old, oldErr := os.ReadFile(savedTrust)
	switch {
	case oldErr == nil:
		if trust, err = core.ParseTrustBundle(old); err != nil {
			return cli.ExitFailed, err
		}
		if *trustPath != "" {
			data, err := os.ReadFile(*trustPath)
			if err != nil {
				return cli.ExitFailed, err
			}
			nt, err := core.ParseTrustBundle(data)
			if err != nil {
				return cli.ExitFailed, err
			}
			if nt.Fingerprint() != trust.Fingerprint() {
				if nt.NetworkID == trust.NetworkID && nt.Generation > trust.Generation {
					return cli.ExitFailed, fmt.Errorf("信任根是本网络的第 %d 世代（网关是第 %d 世代）：停止网关后加 --rotate 换过去", nt.Generation, trust.Generation)
				}
				return cli.ExitFailed, errors.New("这台网关已属于另一个网络；不覆盖现有信任根")
			}
		}
	case errors.Is(oldErr, os.ErrNotExist):
		if *trustPath == "" || *trustFP == "" {
			return cli.ExitUsage, errors.New("首次安装需要 --trust 与 --trust-fingerprint")
		}
		data, err := os.ReadFile(*trustPath)
		if err != nil {
			return cli.ExitFailed, err
		}
		if trust, err = core.ParseTrustBundle(data); err != nil {
			return cli.ExitFailed, err
		}
		if !core.EqualFingerprint(trust.Fingerprint(), *trustFP) {
			return cli.ExitFailed, errors.New("信任根文件的指纹与 --trust-fingerprint 不符，未做任何改动")
		}
		old = data
	default:
		return cli.ExitFailed, oldErr
	}
	if err := preflightOverlay(trust.Prefix(), *tun); err != nil {
		return cli.ExitConflict, err
	}
	// 证书（若给了）在落盘前先验：根证书签发、地址是网关地址、对应本机隧道密钥。验证放在密钥就绪之后。
	keyPath := filepath.Join(*dir, conf.FileTunnelKey)
	_, keyErr := os.Stat(keyPath)
	var secret []byte
	var local bool
	if errors.Is(keyErr, os.ErrNotExist) {
		// 只有需要新建密钥时才要解锁秘密；缺少时在落任何文件之前就停。
		if secret, local, err = cli.Unlock(*dir, *unlockFile, *unlockLocal); err != nil {
			return cli.ExitUsage, err
		}
	}

	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return cli.ExitFailed, err
	}
	if err := os.Chmod(*dir, 0o700); err != nil {
		return cli.ExitFailed, err
	}
	if errors.Is(oldErr, os.ErrNotExist) {
		if err := os.WriteFile(savedTrust, old, 0o644); err != nil {
			return cli.ExitFailed, err
		}
	}
	_, pin, err := keystore.EnsureServerTLS(*dir, []string{u.Hostname()})
	if err != nil {
		return cli.ExitFailed, err
	}
	if errors.Is(keyErr, os.ErrNotExist) {
		k, err := keystore.GenerateTunnel()
		if err != nil {
			return cli.ExitFailed, err
		}
		blob, err := keystore.SealTunnel(k, secret, keystore.DefaultKDF)
		if err != nil {
			return cli.ExitFailed, err
		}
		if err := keystore.Save(keyPath, blob); err != nil {
			return cli.ExitFailed, err
		}
	}
	_, tunnelPub, err := keystore.PublicOf(keyPath)
	if err != nil {
		return cli.ExitFailed, err
	}
	if err := os.WriteFile(filepath.Join(*dir, conf.FileTunnelPub), []byte(hex.EncodeToString(tunnelPub)+"\n"), 0o644); err != nil {
		return cli.ExitFailed, err
	}
	crtPath := filepath.Join(*dir, conf.FileTunnelCrt)
	if *tunnelCert != "" {
		pem, err := os.ReadFile(*tunnelCert)
		if err != nil {
			return cli.ExitFailed, err
		}
		if err := checkGatewayCert(trust, pem, tunnelPub); err != nil {
			return cli.ExitFailed, fmt.Errorf("证书未采用：%w", err)
		}
		if err := os.WriteFile(crtPath, pem, 0o644); err != nil {
			return cli.ExitFailed, err
		}
	}
	haveCert := false
	if pem, err := os.ReadFile(crtPath); err == nil {
		haveCert = checkGatewayCert(trust, pem, tunnelPub) == nil
	}
	db, err := store.Open(ctx, filepath.Join(*dir, conf.FileDB), gwsync.Migrations)
	if err != nil {
		return cli.ExitFailed, err
	}
	webNotes, err := installWeb(ctx, *dir, cfg, db, secret, webOpts{set: set, listen: *webListen, url: *webURL, site: *siteName, admin: *adminEmail,
		smtp: mail.Config{Addr: *smtpAddr, TLS: *smtpTLS, From: *smtpFrom, Username: *smtpUser, CAFile: *smtpCA}, pwFile: *smtpPwFile, recoveryOut: *recoveryOut, unlockFile: *unlockFile})
	db.Close()
	if err != nil {
		return cli.ExitFailed, err
	}
	if err := conf.Save(*dir, cfg); err != nil {
		return cli.ExitFailed, err
	}
	boot := core.Bootstrap{Trust: *trust, GatewayURL: cfg.PublicURL, GatewayPin: pin, GatewayTunnel: cfg.TunnelPublic}
	if err := boot.Validate(); err != nil {
		return cli.ExitFailed, err
	}
	data, _ := json.MarshalIndent(boot, "", "  ")
	bootPath := filepath.Join(*dir, conf.FileBootstrap)
	if err := os.WriteFile(bootPath, data, 0o644); err != nil {
		return cli.ExitFailed, err
	}
	if archived != "" {
		fmt.Printf("已换到第 %d 世代：旧世代的库、信任根、引导文件、控制通路 TLS 与隧道密钥已移到 %s；网页账号已迁入新库，网页会话全部失效。\n", trust.Generation, archived)
	}
	fmt.Printf("网关已安装（重复执行不会改变已有密钥与数据）。\n  网络标识：%s\n  组网网段：%s\n  控制服务：%s（端点访问 %s）\n  隧道：%s/udp（端点访问 %s），中继%s\n  引导文件：%s\n",
		trust.NetworkID, trust.Overlay, cfg.Listen, cfg.PublicURL, cfg.TunnelListen, cfg.TunnelPublic, map[bool]string{true: "开启", false: "关闭"}[cfg.RelayEnabled()], bootPath)
	if haveCert {
		fmt.Println("  隧道身份：已就绪")
	} else {
		fmt.Printf("  隧道身份：尚无证书。把 %s 交给管理端运行 qiao-admin gateway-cert，核对指纹 %s 后，用 --tunnel-cert 把证书装回来。\n",
			filepath.Join(*dir, conf.FileTunnelPub), core.KeyFingerprint(tunnelPub))
	}
	for _, n := range webNotes {
		fmt.Println("  " + n)
	}
	if local {
		fmt.Println("注意：解锁秘密存放在状态目录内，网关隧道密钥、网站服务秘密与 SMTP 口令的保护只相当于文件权限。")
	}
	fmt.Println("对本机的影响：新增状态目录、一个 TCP 监听端口（控制）与一个 UDP 监听端口（隧道），启用后台网站后再加一个 TCP 监听端口；未改动路由、DNS 与防火墙，不创建网络接口。")
	fmt.Println("建议：给状态目录所在的磁盘启用操作系统的磁盘加密（如 LUKS）。网关的库里有设备名单、账号邮箱、操作记录与授权日志，磁盘或其镜像外泄时只有磁盘加密能保护它们。")
	fmt.Println("引导文件不含秘密，可分发给要入网的设备与管理端；设备安装时仍须核对带外拿到的信任根指纹。")
	return cli.ExitOK, nil
}

// checkGatewayCert 核对一张网关隧道证书：根证书签发且在有效期内、地址是网关地址、公钥是本机隧道公钥。
func checkGatewayCert(trust *core.TrustBundle, pem, tunnelPub []byte) error {
	info, err := nebcert.VerifyDevice([]byte(trust.CACertPEM), pem, time.Now())
	if err != nil {
		return err
	}
	if info.IP != preflight.GatewayAddr(trust.Prefix()) {
		return fmt.Errorf("证书地址 %s 不是网关地址", info.IP)
	}
	if !bytes.Equal(info.TunnelPublicKey, tunnelPub) {
		return errors.New("证书不是签给本机隧道密钥的")
	}
	return nil
}

const defaultTunnelPort = 4242

func installClient(args []string) (int, error) {
	fs := flag.NewFlagSet(program+" client", flag.ExitOnError)
	dir := fs.String("dir", cli.DefaultClientDir, "端点状态目录")
	bootPath := fs.String("bootstrap", "", "引导文件")
	trustFP := fs.String("trust-fingerprint", "", "经另一条途径拿到的信任根指纹")
	inviteFile := fs.String("invite-file", "", "存放邀请码的文件（仅属主可读）")
	name := fs.String("name", "", "设备名称，默认取主机名")
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件（仅属主可读）")
	unlockLocal := fs.Bool("unlock-local", false, "把随机解锁秘密存在状态目录内（保护弱）")
	tun := fs.String("tun", cli.DefaultTun, "隧道接口名")
	abandon := fs.Bool("abandon", false, "放弃尚未完成的入网申请（保留本机密钥）")
	rejoin := fs.Bool("rejoin", false, "换到同一网络的新信任世代后重新入网（--bootstrap 新引导文件 --trust-fingerprint 新指纹 --invite-file 新邀请）：旧状态归档，用全新的密钥按新设备入网；qiaod 须先停止")
	ui := fs.String("ui", desktopui.ModeAuto, "操作界面：auto（有 GTK 4 就装托盘）、cli（只用命令行）、tray（必须装托盘）")
	operator := fs.String("operator", "", "把这个本机账户加进操作组（托盘与 qiaoctl 的批准、拒绝、撤回）；组不存在时先建")
	readGroup := fs.String("read-group", ipc.DefaultReadGroup, "本机接口的读取组，须与 qiaod --read-group 一致")
	opGroup := fs.String("operator-group", ipc.DefaultOperatorGroup, "本机接口的操作组，须与 qiaod --operator-group 一致")
	fs.Parse(args)
	ctx := context.Background()
	switch *ui {
	case desktopui.ModeAuto, desktopui.ModeCLI, desktopui.ModeTray:
	default:
		return cli.ExitUsage, fmt.Errorf("--ui 须为 auto、cli 或 tray：%q", *ui)
	}

	if *abandon {
		return cli.ExitOK, endpoint.Abandon(*dir)
	}
	o := endpoint.Options{Dir: *dir, ExpectTrustFP: *trustFP, Name: *name, KDF: keystore.DefaultKDF, Now: time.Now}
	if *bootPath != "" {
		data, err := os.ReadFile(*bootPath)
		if err != nil {
			return cli.ExitFailed, err
		}
		if o.Bootstrap, err = core.ParseBootstrap(data); err != nil {
			return cli.ExitFailed, err
		}
	}
	// 预检在写任何东西之前做。
	boot := o.Bootstrap
	if boot == nil {
		var err error
		if boot, err = endpoint.LoadBootstrap(*dir); err != nil {
			return cli.ExitUsage, errors.New("首次安装需要 --bootstrap、--trust-fingerprint 与 --invite-file")
		}
	}
	if err := preflightOverlay(boot.Trust.Prefix(), *tun); err != nil {
		return cli.ExitConflict, err
	}
	if *inviteFile != "" {
		inv, err := keystore.ReadSecretFile(*inviteFile)
		if err != nil {
			return cli.ExitFailed, fmt.Errorf("读取邀请码：%w", err)
		}
		o.Invite = strings.TrimSpace(string(inv))
	}
	if o.Name == "" {
		o.Name, _ = os.Hostname()
	}
	secret, local, err := cli.Unlock(*dir, *unlockFile, *unlockLocal)
	if err != nil {
		return cli.ExitUsage, err
	}
	o.Secret = secret
	if *rejoin {
		arch, oldName, err := rejoinClient(*dir, o.Bootstrap, *trustFP)
		if err != nil {
			return cli.ExitFailed, err
		}
		if arch != "" {
			fmt.Printf("旧世代的状态（身份、密钥、授权、审计记录）已移到 %s；本机将用全新的密钥按新设备入网，原有授权不继承。\n", arch)
		}
		if *name == "" && oldName != "" {
			o.Name = oldName
		}
	}

	st, err := endpoint.Enroll(ctx, o)
	if errors.Is(err, endpoint.ErrOtherNetwork) && o.Bootstrap != nil {
		if cur, lerr := endpoint.LoadBootstrap(*dir); lerr == nil && cur.Trust.NetworkID == o.Bootstrap.Trust.NetworkID && o.Bootstrap.Trust.Generation > cur.Trust.Generation {
			return cli.ExitFailed, fmt.Errorf("引导文件是本网络的第 %d 世代（本机是第 %d 世代）：停止 qiaod 后加 --rejoin 重新入网", o.Bootstrap.Trust.Generation, cur.Trust.Generation)
		}
	}
	if err != nil {
		return cli.ExitFailed, err
	}
	if local {
		fmt.Println("注意：解锁秘密存放在状态目录内，本机密钥的保护只相当于文件权限。")
	}
	// 账户组（ADR 0012）：默认安装位置总是建组；别的状态目录（测试、同机多实例）只在给了 --operator 时动系统账户库。
	if *operator != "" || *dir == cli.DefaultClientDir {
		if err := setupGroups(ctx, *readGroup, *opGroup, *operator); err != nil {
			return cli.ExitFailed, err
		}
	}
	switch st.Phase {
	case endpoint.PhaseEnrolled:
		fmt.Printf("本机已入网（已注册待激活）。\n  名称：%s\n  组网地址：%s\n  设备编号：%s\n", st.Name, st.VirtualIP, st.DeviceID)
		fmt.Printf("对本机的影响：qiaod 运行时新增隧道接口 %s 与一条 %s 路由，并装入针对该网段的出站保护；默认路由、DNS 与其他流量不变。\n", *tun, boot.Trust.Overlay)
		// 界面只在默认安装位置处理：给了别的状态目录的是测试或同机多实例，不动系统目录。
		if *dir != cli.DefaultClientDir {
			return cli.ExitOK, nil
		}
		return applyUI(*ui, "/", desktopui.DefaultPython)
	case endpoint.PhasePending:
		fmt.Printf("入网申请已提交，等待签发端批准。\n  名称：%s\n  申请编号：%s\n  本机指纹：%s\n", st.Name, st.EnrollmentID, st.Fingerprint)
		fmt.Println("请把上面的指纹经另一条途径（当面、电话）告诉管理员核对；批准后再次运行本命令即可完成。")
		return cli.ExitPending, nil
	}
	return cli.ExitFailed, fmt.Errorf("入网未完成：%s %s", st.Phase, st.Reason)
}

// setupGroups 建本机接口的读取组与操作组，并把操作者加进操作组（ADR 0012）。只加不减。
func setupGroups(ctx context.Context, readGroup, opGroup, operator string) error {
	made, err := hostnet.EnsureGroups(ctx, readGroup, opGroup)
	if err != nil {
		return err
	}
	if len(made) > 0 {
		fmt.Printf("本机账户组：已建 %s（%s 可查看，%s 可申请、批准、撤回）。\n", strings.Join(made, "、"), readGroup, opGroup)
	}
	if operator == "" {
		return nil
	}
	added, err := hostnet.AddToGroup(ctx, operator, opGroup)
	if err != nil {
		return err
	}
	if added {
		fmt.Printf("已把账户 %s 加进 %s：立即可以用托盘或 qiaoctl 申请、批准、撤回（qiaod 每次调用现查组成员）。\n", operator, opGroup)
	} else {
		fmt.Printf("账户 %s 已在 %s 里。\n", operator, opGroup)
	}
	return nil
}

// installUI 单独安装或移除桌面托盘（OPS-03）。与入网无关，可在任何时候重复执行。
func installUI(args []string) (int, error) {
	fs := flag.NewFlagSet(program+" ui", flag.ExitOnError)
	mode := fs.String("mode", desktopui.ModeAuto, "auto（有 GTK 4 就装托盘）、cli（移除托盘，只用命令行）、tray（必须装托盘）")
	root := fs.String("root", "/", "安装根；打包时指向暂存目录")
	python := fs.String("python", desktopui.DefaultPython, "运行托盘的 Python 解释器（须带 GTK 4 绑定）")
	fs.Parse(args)
	return applyUI(*mode, *root, *python)
}

func applyUI(mode, root, python string) (int, error) {
	r, err := desktopui.Apply(desktop.Files, desktopui.Options{Mode: mode, Root: root, Unit: deploy.TrayUnit, Python: python})
	if err != nil {
		return cli.ExitFailed, fmt.Errorf("安装操作界面：%w", err)
	}
	switch {
	case r.Installed:
		fmt.Println("操作界面：已安装桌面托盘 qiao-tray，下次登录图形会话时自动启动；也可以从应用菜单打开 qiao。")
		fmt.Println("  托盘与 qiaoctl 用同一个本机接口：查看需属于 qiao 组，批准、拒绝、撤回需属于 qiao-operator 组；qiao-install client --operator 账户 可把人加进操作组。")
	case r.Removed:
		fmt.Println("操作界面：已移除桌面托盘，使用 qiaoctl。")
	case mode == desktopui.ModeCLI:
		fmt.Println("操作界面：使用 qiaoctl。")
	default:
		fmt.Printf("操作界面：使用 qiaoctl（没有安装托盘：%s）。以后装了桌面，运行 qiao-install ui --mode tray。\n", r.Reason)
	}
	return cli.ExitOK, nil
}

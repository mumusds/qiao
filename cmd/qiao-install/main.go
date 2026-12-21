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
	iofs "io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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

const usage = `用法：qiao-install <verify|install|upgrade|leave|uninstall|gateway|client|ui|otp> [选项]

  verify   核对一个发行目录：发布根链、清单签名、到期、回退、每个文件的大小与 SHA-256；只读
  install  核对后从发行目录安装一个组件（--component qiao-gateway|qiao-client|qiao-admin）：
             装到 /opt/qiao/<组件>/releases/<版本>，切换 current，程序链到 /usr/local/bin，单元放进 /etc/systemd/system
             首次安装须给 --release-root-fingerprint（发布者经独立途径公布）；以后用本机保存的发布根与高水位
  upgrade  核对后升级一个已装的组件：自检 → 停服务并快照状态目录 → 切换 → 启动 → 健康检查；
             不通过就切回原版本，原版本用不了当前状态时才换回快照；上次被打断的升级：新版本在正常运行就
             继续完成，否则回退。合法回退也用它（发布者签的序号更高的清单）
  leave    退网，先撤销再删密钥：停 qiaod（出站保护留着）→ 通知网关（记为待撤销）→ 等管理员在签发端撤销、
             本机收到签名的撤销状态 → 撤出站保护 → 擦除密钥、删状态目录。没等到撤销时密钥保留（退出码 3）；
             连不上网关或 --no-wait 时照样清理并写明“待远端撤销”（退出码 3）
  uninstall 只删一个组件的程序与单元（--component）；状态目录与本机信任保留，并提示。要确认，非交互时加 --yes
  gateway  在网关主机上安装：登记信任根、生成控制通路 TLS 密钥、建库、输出引导文件
             --rotate 换到同一网络的新信任世代（旧库归档，网页账号迁入；见 docs/dev/13）
  client   在端点上安装并入网：核对信任根指纹、生成本机密钥、提交入网申请、领取身份
             --rejoin 网络换到新信任世代后重新入网（旧状态归档，全新密钥，授权不继承）
             --ui auto|cli|tray 选择操作界面：auto（默认）在有 GTK 4 的桌面上装托盘，否则只用命令行
             --operator 账户 把这个本机账户加进操作组（可批准、撤回）；组不存在时先建
             --otp 入网完成后启用凭动态码批准访问申请，并在终端显示一次二维码与种子（见 otp；无桌面的主机同样适用）
             --otp-qr-out 文件.png 同 --otp，但把二维码写成仅属主可读的图片而不显示（无人值守安装）
             --otp-seed-out 文件 同上，写出的是 otpauth 地址（手填种子用）；两个可以都给
  ui       单独安装或移除桌面托盘：--mode auto|cli|tray（以后装了桌面，或想改回只用命令行）
  otp      凭动态码批准访问申请（勘误 D4）：enroll 生成本机种子并显示一次二维码，disable 停用，status 查看

  help     显示本说明；version 显示版本

只给 gateway 或 client（可加 --dir）且在终端上运行时进入交互向导：逐项提问，回答随时保存，中断后再运行从断点继续。
无人值守时用 --config 参数文件（YAML 或 JSON，键与选项名一一对应）。三种方式走同一套预检。
都可重复执行。qiao-install <命令> --help 查看各自选项。

退出码：0 成功；1 失败；2 用法或参数错误；3 还有后续步骤（等待批准、待远端撤销、只做了预检）；4 预检发现冲突。
`

func main() {
	// 程序目录、服务单元要让服务账户读得到，状态目录与秘密文件各自显式给 0700 / 0600：
	// 不让调用者的 umask（比如加固过的 077，或放开的 000）决定装出来的权限。
	syscall.Umask(0o022)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	var err error
	code := cli.ExitFailed
	switch os.Args[1] {
	case "help", "-h", "--help", "-help":
		fmt.Print(usage)
		code = cli.ExitOK
	case "--version", "version":
		fmt.Println(version.String(program))
		code = cli.ExitOK
	case "verify":
		code, err = verifyRelease(os.Args[2:])
	case "install":
		code, err = installRelease(os.Args[2:])
	case "upgrade":
		code, err = upgradeRelease(os.Args[2:])
	case "leave":
		code, err = leave(os.Args[2:])
	case "uninstall":
		code, err = uninstall(os.Args[2:])
	case "gateway":
		code, err = installGateway(os.Args[2:])
	case "client":
		code, err = installClient(os.Args[2:])
	case "otp":
		code, err = installOTP(os.Args[2:])
	case "ui":
		code, err = installUI(os.Args[2:])
	default:
		cli.UnknownCommand(program, os.Args[1])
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

// lockState 锁住状态目录（OPS-01：两个安装不能同时改同一个目录）。目录不存在时，
// create 为真就先建（0700），否则什么都不做：此时还没有任何东西要保护。
func lockState(dir string, create bool) error {
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	err := cli.LockDir(dir)
	if errors.Is(err, os.ErrNotExist) && !create {
		return nil
	}
	return err
}

// overlayOnly 处理“只给了网段、还没有信任根”：在本机预检这个网段，再说明管理端要做什么（OPS-05）。
// 网段由管理端选定并签进信任根，网关无权签发，所以这里只检查、不落任何文件。
func overlayOnly(p netip.Prefix, tun string) (int, error) {
	if err := preflightOverlay(p, tun); err != nil {
		return cli.ExitConflict, err
	}
	fmt.Printf("组网网段 %s 在本机预检通过（可分配给设备的地址 %d 个）。没有做任何改动。\n", p, preflight.UsableDevices(p))
	fmt.Println("网段由管理端选定并签进信任根，网关不能自行决定。接下来：")
	fmt.Printf("  1. 在管理端运行：qiao-admin init --overlay %s\n", p)
	fmt.Println("  2. 把它生成的 trust.json 带到本机；它显示的信任根指纹经另一条途径（当面、电话）带来")
	fmt.Println("  3. 再运行 qiao-install gateway，给出 --trust 与 --trust-fingerprint（用向导的直接再运行 sudo qiao-install gateway）")
	return cli.ExitPending, nil
}

type gatewayFlags struct {
	fs                                            *flag.FlagSet
	dir, trustPath, trustFP, networkCIDR, config  string
	listen, publicURL, tunnelListen, tunnelPublic string
	tunnelCert, unlockFile, tun                   string
	noRelay, unlockLocal, rotate                  bool
	webListen, webURL, siteName, adminEmail       string
	smtpAddr, smtpTLS, smtpFrom, smtpUser         string
	smtpPwFile, smtpCA, recoveryOut               string
	serviceUser                                   string
}

func newGatewayFlags() *gatewayFlags {
	g := &gatewayFlags{fs: cli.NewFlagSet(program, "gateway", "[选项]；只给 --dir 或不给选项时在终端上进入向导")}
	fs := g.fs
	fs.StringVar(&g.dir, "dir", cli.DefaultGatewayDir, "网关状态目录")
	fs.StringVar(&g.trustPath, "trust", "", "管理端 qiao-admin init 生成的信任根文件")
	fs.StringVar(&g.trustFP, "trust-fingerprint", "", "经另一条途径拿到的信任根指纹")
	fs.StringVar(&g.networkCIDR, "network-cidr", "", "预期的组网网段（OPS-05）：须与信任根里的一致；还没有信任根时只做预检，并给出管理端要运行的 qiao-admin init 命令")
	fs.StringVar(&g.listen, "listen", ":8443", "控制服务监听地址")
	fs.StringVar(&g.publicURL, "public-url", "", "端点访问网关用的地址，如 https://203.0.113.5:8443")
	fs.StringVar(&g.tunnelListen, "tunnel-listen", fmt.Sprintf("0.0.0.0:%d", defaultTunnelPort), "隧道（发现与中继）的 UDP 监听地址")
	fs.StringVar(&g.tunnelPublic, "tunnel-public", "", "端点访问隧道用的 host:port，默认取 --public-url 的主机加隧道端口")
	fs.StringVar(&g.tunnelCert, "tunnel-cert", "", "管理端 qiao-admin gateway-cert 签发的证书")
	fs.BoolVar(&g.noRelay, "no-relay", false, "只做发现，不转发密文")
	fs.StringVar(&g.unlockFile, "unlock-file", "", "解锁秘密文件（保护网关隧道密钥）")
	fs.BoolVar(&g.unlockLocal, "unlock-local", false, "把随机解锁秘密存在状态目录内（保护弱）")
	fs.StringVar(&g.tun, "tun", cli.DefaultTun, "隧道接口名")
	fs.StringVar(&g.webListen, "web-listen", "", "后台网站监听地址（管理入口，不与控制端口合用）；给出即配置网站")
	fs.StringVar(&g.webURL, "web-url", "", "浏览器访问后台网站用的地址，如 https://admin.corp.example:9443")
	fs.StringVar(&g.siteName, "site-name", "", "邮件与页面上显示的站点名")
	fs.StringVar(&g.adminEmail, "admin-email", "", "首位管理员的邮箱（加入登录白名单）")
	fs.StringVar(&g.smtpAddr, "smtp-addr", "", "内网 SMTP 服务器 host:port")
	fs.StringVar(&g.smtpTLS, "smtp-tls", mail.TLSStartTLS, "starttls / implicit / none（none 只用于本机测试）")
	fs.StringVar(&g.smtpFrom, "smtp-from", "", "发件地址")
	fs.StringVar(&g.smtpUser, "smtp-username", "", "SMTP 用户名；空则不认证")
	fs.StringVar(&g.smtpPwFile, "smtp-password-file", "", "存放 SMTP 口令的文件（仅属主可读）；不给则在终端上隐藏输入")
	fs.StringVar(&g.smtpCA, "smtp-ca-file", "", "校验 SMTP 服务器证书用的 CA（PEM）")
	fs.StringVar(&g.recoveryOut, "recovery-out", "", "把独立恢复凭据写入这个新文件（仅属主可读）；首次配置网站时必须给出")
	fs.StringVar(&g.serviceUser, "service-user", "", "运行网关服务的系统账户：装完把状态目录交给它（须与服务单元的 User= 一致）。默认：默认状态目录用 "+defaultGatewayUser+"，别的状态目录不改属主")
	fs.BoolVar(&g.rotate, "rotate", false, "换到同一网络的新信任世代（--trust 新信任根 --trust-fingerprint 新指纹）：旧库与密钥归档，网页账号迁入新库；网关须先停止")
	fs.StringVar(&g.config, "config", "", "参数文件（YAML 或 JSON）：每行“选项名: 值”，与命令行选项一一对应；与命令行同时给出且不同时报错")
	return g
}

func installGateway(args []string) (int, error) {
	g := newGatewayFlags()
	cli.ParseFlags(g.fs, args, 0)
	if g.config != "" {
		if err := applyConfig(g.fs, g.config); err != nil {
			return cli.ExitUsage, fmt.Errorf("--config：%w", err)
		}
	}
	g.dir = filepath.Clean(g.dir) // 在参数文件之后：其中的 dir 带尾部斜杠时也要与默认目录比得上
	var w *wizard
	if onlyLocation(g.fs) && cli.IsTTY(os.Stdin) && cli.IsTTY(os.Stdout) {
		w = newWizard(g.dir, "gateway")
		if err := w.gateway(g); err != nil {
			return wizardExit(err)
		}
	}
	code, err := runGateway(g)
	if w != nil && err == nil && code == cli.ExitOK {
		w.finish()
	}
	return code, err
}

// wizardExit 把向导返回的错误换成退出码。
func wizardExit(err error) (int, error) {
	var ee *exitError
	switch {
	case errors.As(err, &ee):
		return ee.code, ee.err
	case errors.Is(err, errDeclined):
		fmt.Println(err)
		return cli.ExitFailed, nil
	}
	return cli.ExitFailed, err
}

// runGateway 是三种方式共用的执行路径。
func runGateway(g *gatewayFlags) (int, error) {
	ctx := context.Background()
	if err := lockState(g.dir, false); err != nil {
		return cli.ExitFailed, err
	}

	savedTrust := filepath.Join(g.dir, conf.FileTrust)
	var wantOverlay netip.Prefix
	if g.networkCIDR != "" {
		p, err := preflight.ParseOverlay(g.networkCIDR)
		if err != nil {
			return cli.ExitUsage, err
		}
		wantOverlay = p
		if _, err := os.Stat(savedTrust); errors.Is(err, os.ErrNotExist) && g.trustPath == "" {
			return overlayOnly(p, g.tun)
		}
	}
	cfg, err := conf.Load(g.dir)
	if errors.Is(err, os.ErrNotExist) {
		cfg = &conf.Config{}
	} else if err != nil {
		return cli.ExitFailed, err
	}
	set := map[string]bool{}
	g.fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if cfg.Listen == "" || set["listen"] {
		cfg.Listen = g.listen
	}
	if set["public-url"] {
		cfg.PublicURL = g.publicURL
	}
	if cfg.TunnelListen == "" || set["tunnel-listen"] {
		cfg.TunnelListen = g.tunnelListen
	}
	if set["no-relay"] {
		relay := !g.noRelay
		cfg.Relay = &relay
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return cli.ExitUsage, errors.New("需要 --public-url，且必须是 https:// 地址")
	}
	if set["tunnel-public"] {
		cfg.TunnelPublic = g.tunnelPublic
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
	if g.rotate {
		// 换库之后要用解锁秘密新建隧道密钥：在动任何文件之前确认拿得到。
		if _, _, err := cli.Unlock(g.dir, g.unlockFile, false); err != nil {
			return cli.ExitUsage, err
		}
		if archived, _, err = rotateGateway(ctx, g.dir, cfg, g.trustPath, g.trustFP); err != nil {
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
		if g.trustPath != "" {
			data, err := os.ReadFile(g.trustPath)
			if err != nil {
				return cli.ExitFailed, fmt.Errorf("--trust：%w", err)
			}
			nt, err := core.ParseTrustBundle(data)
			if err != nil {
				return cli.ExitFailed, fmt.Errorf("--trust %s：%w", g.trustPath, err)
			}
			if nt.Fingerprint() != trust.Fingerprint() {
				if nt.NetworkID == trust.NetworkID && nt.Generation > trust.Generation {
					return cli.ExitFailed, fmt.Errorf("信任根是本网络的第 %d 世代（网关是第 %d 世代）：停止网关后加 --rotate 换过去", nt.Generation, trust.Generation)
				}
				return cli.ExitFailed, errors.New("这台网关已属于另一个网络；不覆盖现有信任根")
			}
		}
	case errors.Is(oldErr, os.ErrNotExist):
		if g.trustPath == "" || g.trustFP == "" {
			return cli.ExitUsage, errors.New("首次安装需要 --trust 与 --trust-fingerprint")
		}
		data, err := os.ReadFile(g.trustPath)
		if err != nil {
			return cli.ExitFailed, fmt.Errorf("--trust：%w", err)
		}
		if trust, err = core.ParseTrustBundle(data); err != nil {
			return cli.ExitFailed, fmt.Errorf("--trust %s：%w", g.trustPath, err)
		}
		if !core.EqualFingerprint(trust.Fingerprint(), g.trustFP) {
			return cli.ExitFailed, errors.New("信任根文件的指纹与 --trust-fingerprint 不符，未做任何改动")
		}
		old = data
	default:
		return cli.ExitFailed, oldErr
	}
	if wantOverlay.IsValid() && trust.Prefix() != wantOverlay {
		return cli.ExitUsage, fmt.Errorf("信任根里的组网网段是 %s，不是 --network-cidr 给的 %s。网段由管理端 qiao-admin init --overlay 选定并签进信任根，网关不能改；要换网段，须在签发任何设备之前于管理端重新 init", trust.Prefix(), wantOverlay)
	}
	if err := preflightOverlay(trust.Prefix(), g.tun); err != nil {
		return cli.ExitConflict, err
	}
	// 证书（若给了）在落盘前先验：根证书签发、地址是网关地址、对应本机隧道密钥。验证放在密钥就绪之后。
	keyPath := filepath.Join(g.dir, conf.FileTunnelKey)
	_, keyErr := os.Stat(keyPath)
	var secret []byte
	var local bool
	if errors.Is(keyErr, os.ErrNotExist) {
		// 只有需要新建密钥时才要解锁秘密；缺少时在落任何文件之前就停。
		if g.unlockLocal {
			if err := lockState(g.dir, true); err != nil {
				return cli.ExitFailed, err
			}
		}
		if secret, local, err = cli.Unlock(g.dir, g.unlockFile, g.unlockLocal); err != nil {
			return cli.ExitUsage, err
		}
	}

	if err := lockState(g.dir, true); err != nil {
		return cli.ExitFailed, err
	}
	if err := os.Chmod(g.dir, 0o700); err != nil {
		return cli.ExitFailed, err
	}
	if errors.Is(oldErr, os.ErrNotExist) {
		if err := store.WriteFileAtomic(savedTrust, old, 0o644); err != nil {
			return cli.ExitFailed, err
		}
	}
	_, pin, err := keystore.EnsureServerTLS(g.dir, []string{u.Hostname()})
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
	if err := store.WriteFileAtomic(filepath.Join(g.dir, conf.FileTunnelPub), []byte(hex.EncodeToString(tunnelPub)+"\n"), 0o644); err != nil {
		return cli.ExitFailed, err
	}
	crtPath := filepath.Join(g.dir, conf.FileTunnelCrt)
	if g.tunnelCert != "" {
		pem, err := os.ReadFile(g.tunnelCert)
		if err != nil {
			return cli.ExitFailed, fmt.Errorf("--tunnel-cert：%w", err)
		}
		if err := checkGatewayCert(trust, pem, tunnelPub); err != nil {
			return cli.ExitFailed, fmt.Errorf("证书未采用：%w", err)
		}
		if err := store.WriteFileAtomic(crtPath, pem, 0o644); err != nil {
			return cli.ExitFailed, err
		}
	}
	haveCert := false
	if pem, err := os.ReadFile(crtPath); err == nil {
		haveCert = checkGatewayCert(trust, pem, tunnelPub) == nil
	}
	db, err := store.Open(ctx, filepath.Join(g.dir, conf.FileDB), gwsync.Migrations)
	if err != nil {
		return cli.ExitFailed, err
	}
	webNotes, err := installWeb(ctx, g.dir, cfg, db, secret, webOpts{set: set, listen: g.webListen, url: g.webURL, site: g.siteName, admin: g.adminEmail,
		smtp: mail.Config{Addr: g.smtpAddr, TLS: g.smtpTLS, From: g.smtpFrom, Username: g.smtpUser, CAFile: g.smtpCA}, pwFile: g.smtpPwFile, recoveryOut: g.recoveryOut, unlockFile: g.unlockFile})
	db.Close()
	if err != nil {
		return cli.ExitFailed, err
	}
	if err := conf.Save(g.dir, cfg); err != nil {
		return cli.ExitFailed, err
	}
	boot := core.Bootstrap{Trust: *trust, GatewayURL: cfg.PublicURL, GatewayPin: pin, GatewayTunnel: cfg.TunnelPublic}
	if err := boot.Validate(); err != nil {
		return cli.ExitFailed, err
	}
	data, _ := json.MarshalIndent(boot, "", "  ")
	bootPath := filepath.Join(g.dir, conf.FileBootstrap)
	if err := store.WriteFileAtomic(bootPath, data, 0o644); err != nil {
		return cli.ExitFailed, err
	}
	svcUser := g.serviceUser
	if !set["service-user"] && g.dir == cli.DefaultGatewayDir {
		svcUser = defaultGatewayUser
	}
	ownerNote, err := handOver(g.dir, svcUser)
	if err != nil {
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
			filepath.Join(g.dir, conf.FileTunnelPub), core.KeyFingerprint(tunnelPub))
	}
	for _, n := range webNotes {
		fmt.Println("  " + n)
	}
	if ownerNote != "" {
		fmt.Println("  " + ownerNote)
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

// defaultGatewayUser 是服务单元 deploy/systemd/qiao-gateway.service 里 User= 的账户（dev/10）。
const defaultGatewayUser = "qiao-gateway"

// handOver 把网关状态目录整棵交给运行服务的账户：安装器以 root 运行，建出来的目录属 root、0700，
// 服务单元以 account 运行，不交给它就读不了。account 为空时什么都不做。返回一行给操作者看的说明。
// 账户不在时不建（建系统账户是特权操作，归 internal/hostnet），说明怎么建、建完再运行一次。
func handOver(dir, account string) (string, error) {
	if account == "" {
		return "", nil
	}
	u, err := user.Lookup(account)
	if err != nil {
		return fmt.Sprintf("服务账户：本机还没有 %s，状态目录仍属当前账户，服务单元（User=%s）起不来。先建账户：useradd --system --no-create-home --shell /usr/sbin/nologin %s，再运行一次本命令；要用别的账户，给 --service-user 并把单元里的 User=、Group= 改成一致。", account, account, account), nil
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return "", fmt.Errorf("账户 %s 的编号不是数字：%s:%s", account, u.Uid, u.Gid)
	}
	if os.Geteuid() != 0 && os.Geteuid() != uid {
		return fmt.Sprintf("服务账户：当前不是 root，没有把状态目录交给 %s；以 root 再运行一次本命令。", account), nil
	}
	if err := chownTree(dir, uid, gid); err != nil {
		return "", fmt.Errorf("把状态目录交给 %s：%w", account, err)
	}
	return fmt.Sprintf("服务账户：状态目录已交给 %s。之后以 root 在这个目录上运行 qiao-gateway 的管理命令（web-set、smtp-set、restore 等）后，再运行一次本命令把新文件交还给它。", account), nil
}

// chownTree 把 dir 及其下所有条目的属主改成 uid:gid；不跟随符号链接。
func chownTree(dir string, uid, gid int) error {
	return filepath.WalkDir(dir, func(p string, _ iofs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, gid)
	})
}

type clientFlags struct {
	fs                                  *flag.FlagSet
	dir, bootPath, trustFP, inviteFile  string
	name, unlockFile, tun, ui, operator string
	otpSeedOut, otpQROut                string
	readGroup, opGroup, config          string
	unlockLocal, abandon, rejoin, otp   bool
	invite                              string // 向导里隐藏输入的邀请码，只在内存里
}

func newClientFlags() *clientFlags {
	c := &clientFlags{fs: cli.NewFlagSet(program, "client", "[选项]；只给 --dir 或不给选项时在终端上进入向导")}
	fs := c.fs
	fs.StringVar(&c.dir, "dir", cli.DefaultClientDir, "端点状态目录")
	fs.StringVar(&c.bootPath, "bootstrap", "", "引导文件")
	fs.StringVar(&c.trustFP, "trust-fingerprint", "", "经另一条途径拿到的信任根指纹")
	fs.StringVar(&c.inviteFile, "invite-file", "", "存放邀请码的文件（仅属主可读）")
	fs.StringVar(&c.name, "name", "", "设备名称，默认取主机名")
	fs.StringVar(&c.unlockFile, "unlock-file", "", "解锁秘密文件（仅属主可读）")
	fs.BoolVar(&c.unlockLocal, "unlock-local", false, "把随机解锁秘密存在状态目录内（保护弱）")
	fs.StringVar(&c.tun, "tun", cli.DefaultTun, "隧道接口名")
	fs.BoolVar(&c.abandon, "abandon", false, "放弃尚未完成的入网申请（保留本机密钥）")
	fs.BoolVar(&c.rejoin, "rejoin", false, "换到同一网络的新信任世代后重新入网（--bootstrap 新引导文件 --trust-fingerprint 新指纹 --invite-file 新邀请）：旧状态归档，用全新的密钥按新设备入网；qiaod 须先停止")
	fs.StringVar(&c.ui, "ui", desktopui.ModeAuto, "操作界面：auto（有 GTK 4 就装托盘）、cli（只用命令行）、tray（必须装托盘）")
	fs.StringVar(&c.operator, "operator", "", "把这个本机账户加进操作组（托盘与 qiaoctl 的批准、拒绝、撤回）；组不存在时先建")
	fs.StringVar(&c.readGroup, "read-group", ipc.DefaultReadGroup, "本机接口的读取组，须与 qiaod --read-group 一致")
	fs.StringVar(&c.opGroup, "operator-group", ipc.DefaultOperatorGroup, "本机接口的操作组，须与 qiaod --operator-group 一致")
	fs.BoolVar(&c.otp, "otp", false, "入网完成后启用凭动态码批准访问申请：生成本机种子并在终端显示一次二维码（勘误 D4；以后可用 qiao-install otp 启用、换绑、停用）")
	fs.StringVar(&c.otpSeedOut, "otp-seed-out", "", "同 --otp，但不在终端显示：把 otpauth 地址写进这个新文件（仅属主可读；无人值守安装用，录入认证器后请删除）")
	fs.StringVar(&c.otpQROut, "otp-qr-out", "", "同 --otp，但不在终端显示：把二维码写成这个新的 PNG 图片（仅属主可读；无人值守安装用，扫码后请删除）")
	fs.StringVar(&c.config, "config", "", "参数文件（YAML 或 JSON）：每行“选项名: 值”，与命令行选项一一对应；与命令行同时给出且不同时报错")
	return c
}

func installClient(args []string) (int, error) {
	c := newClientFlags()
	cli.ParseFlags(c.fs, args, 0)
	if c.config != "" {
		if err := applyConfig(c.fs, c.config); err != nil {
			return cli.ExitUsage, fmt.Errorf("--config：%w", err)
		}
	}
	c.dir = filepath.Clean(c.dir) // 在参数文件之后，理由同网关
	var w *wizard
	if onlyLocation(c.fs) && cli.IsTTY(os.Stdin) && cli.IsTTY(os.Stdout) {
		w = newWizard(c.dir, "client")
		if err := w.client(c); err != nil {
			return wizardExit(err)
		}
	}
	code, err := runClient(c)
	if w != nil && err == nil && code == cli.ExitOK {
		w.finish()
	}
	return code, err
}

// runClient 是三种方式共用的执行路径。
func runClient(c *clientFlags) (int, error) {
	ctx := context.Background()
	if err := lockState(c.dir, false); err != nil {
		return cli.ExitFailed, err
	}
	switch c.ui {
	case desktopui.ModeAuto, desktopui.ModeCLI, desktopui.ModeTray:
	default:
		return cli.ExitUsage, fmt.Errorf("--ui 须为 auto、cli 或 tray：%q", c.ui)
	}

	if c.abandon {
		st, _ := endpoint.LoadState(c.dir)
		if st == nil {
			return cli.ExitFailed, fmt.Errorf("状态目录 %s 里没有入网申请可放弃：没有改动。申请在别的目录时用 --dir 指出", c.dir)
		}
		if err := endpoint.Abandon(c.dir); err != nil {
			return cli.ExitFailed, err
		}
		fmt.Println("已放弃尚未完成的入网申请；本机密钥保留，再次入网时沿用。请告诉管理员不必再批准这份申请。")
		return cli.ExitOK, nil
	}
	o := endpoint.Options{Dir: c.dir, ExpectTrustFP: c.trustFP, Name: c.name, KDF: keystore.DefaultKDF, Now: time.Now}
	if c.bootPath != "" {
		data, err := os.ReadFile(c.bootPath)
		if err != nil {
			return cli.ExitFailed, fmt.Errorf("--bootstrap：%w", err)
		}
		if o.Bootstrap, err = core.ParseBootstrap(data); err != nil {
			return cli.ExitFailed, fmt.Errorf("--bootstrap %s：%w", c.bootPath, err)
		}
	}
	// 预检在写任何东西之前做。
	boot := o.Bootstrap
	if boot == nil {
		var err error
		if boot, err = endpoint.LoadBootstrap(c.dir); err != nil {
			return cli.ExitUsage, errors.New("首次安装需要 --bootstrap、--trust-fingerprint 与 --invite-file")
		}
	}
	if err := preflightOverlay(boot.Trust.Prefix(), c.tun); err != nil {
		return cli.ExitConflict, err
	}
	if c.inviteFile != "" {
		inv, err := keystore.ReadSecretFile(c.inviteFile)
		if err != nil {
			return cli.ExitFailed, fmt.Errorf("--invite-file：%w", err)
		}
		o.Invite = strings.TrimSpace(string(inv))
	} else if c.invite != "" {
		o.Invite = c.invite
	}
	if o.Name == "" {
		o.Name, _ = os.Hostname()
	}
	if err := lockState(c.dir, true); err != nil {
		return cli.ExitFailed, err
	}
	secret, local, err := cli.Unlock(c.dir, c.unlockFile, c.unlockLocal)
	if err != nil {
		return cli.ExitUsage, err
	}
	o.Secret = secret
	if c.rejoin {
		arch, oldName, err := rejoinClient(c.dir, o.Bootstrap, c.trustFP)
		if err != nil {
			return cli.ExitFailed, err
		}
		if arch != "" {
			fmt.Printf("旧世代的状态（身份、密钥、授权、审计记录）已移到 %s；本机将用全新的密钥按新设备入网，原有授权不继承。\n", arch)
		}
		if c.name == "" && oldName != "" {
			o.Name = oldName
		}
	}

	st, err := endpoint.Enroll(ctx, o)
	if errors.Is(err, endpoint.ErrOtherNetwork) && o.Bootstrap != nil {
		if cur, lerr := endpoint.LoadBootstrap(c.dir); lerr == nil && cur.Trust.NetworkID == o.Bootstrap.Trust.NetworkID && o.Bootstrap.Trust.Generation > cur.Trust.Generation {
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
	if c.operator != "" || c.dir == cli.DefaultClientDir {
		if err := setupGroups(ctx, c.readGroup, c.opGroup, c.operator); err != nil {
			return cli.ExitFailed, err
		}
	}
	switch st.Phase {
	case endpoint.PhaseEnrolled:
		fmt.Printf("本机已入网（已注册待激活）。\n  名称：%s\n  组网地址：%s\n  设备编号：%s\n", st.Name, st.VirtualIP, st.DeviceID)
		fmt.Printf("对本机的影响：qiaod 运行时新增隧道接口 %s 与一条 %s 路由，并装入针对该网段的出站保护；默认路由、DNS 与其他流量不变。\n", c.tun, boot.Trust.Overlay)
		// 界面只在默认安装位置处理：给了别的状态目录的是测试或同机多实例，不动系统目录。
		if c.dir == cli.DefaultClientDir {
			if code, err := applyUI(c.ui, "/", desktopui.DefaultPython); err != nil || code != cli.ExitOK {
				return code, err
			}
		}
		// 凭动态码批准放在最后：它失败（例如不在终端上，种子没法显示）不影响入网与界面，之后可单独启用。
		if c.otp || c.otpSeedOut != "" || c.otpQROut != "" {
			if _, err := os.Lstat(filepath.Join(c.dir, keystore.OTPFileName)); err == nil {
				fmt.Println("凭动态码批准：已启用（换绑用 qiao-install otp enroll --replace）。")
			} else if code, err := enrollOTP(c.dir, c.unlockFile, otpOut{seed: c.otpSeedOut, qr: c.otpQROut}, false); err != nil {
				return code, fmt.Errorf("本机已入网，其余步骤都已完成，只是没能启用凭动态码批准（稍后运行 qiao-install otp enroll）：%w", err)
			}
		}
		return cli.ExitOK, nil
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
	fs := cli.NewFlagSet(program, "ui", "[--mode auto|cli|tray]")
	mode := fs.String("mode", desktopui.ModeAuto, "auto（有 GTK 4 就装托盘）、cli（移除托盘，只用命令行）、tray（必须装托盘）")
	fs.StringVar(mode, "ui", desktopui.ModeAuto, "同 --mode（与 qiao-install client --ui 同名）")
	root := fs.String("root", "/", "安装根；打包时指向暂存目录")
	python := fs.String("python", desktopui.DefaultPython, "运行托盘的 Python 解释器（须带 GTK 4 绑定）")
	cli.ParseFlags(fs, args, 0)
	switch *mode {
	case desktopui.ModeAuto, desktopui.ModeCLI, desktopui.ModeTray:
	default:
		return cli.ExitUsage, fmt.Errorf("--mode 须为 auto、cli 或 tray：%q", *mode)
	}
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

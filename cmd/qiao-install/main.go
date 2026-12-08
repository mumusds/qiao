// qiao-install：安装器（OPS-01、OPS-05、CL-01）。
//
// 两个子命令都可以反复执行：已有的密钥、身份与配置原样保留，只补齐缺的部分。
// 安装器不改默认路由、不改 DNS、不碰组网网段以外的任何网络配置。
// 秘密（邀请码、解锁秘密）只从文件读，不经命令行参数。
package main

import (
	"context"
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

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiao-install"

const usage = `用法：qiao-install <gateway|client> [选项]

  gateway  在网关主机上安装：登记信任根、生成控制通路 TLS 密钥、建库、输出引导文件
  client   在端点上安装并入网：核对信任根指纹、生成本机密钥、提交入网申请、领取身份

两者都可重复执行。加 -h 查看各自选项。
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

type gatewayConfig struct {
	Listen    string `json:"listen"`
	PublicURL string `json:"public_url"`
}

func installGateway(args []string) (int, error) {
	fs := flag.NewFlagSet(program+" gateway", flag.ExitOnError)
	dir := fs.String("dir", cli.DefaultGatewayDir, "网关状态目录")
	trustPath := fs.String("trust", "", "管理端 qiao-admin init 生成的信任根文件")
	trustFP := fs.String("trust-fingerprint", "", "经另一条途径拿到的信任根指纹")
	listen := fs.String("listen", ":8443", "控制服务监听地址")
	publicURL := fs.String("public-url", "", "端点访问网关用的地址，如 https://203.0.113.5:8443")
	tun := fs.String("tun", cli.DefaultTun, "隧道接口名")
	fs.Parse(args)
	ctx := context.Background()

	cfgPath := filepath.Join(*dir, "gateway.json")
	savedTrust := filepath.Join(*dir, "trust.json")
	var cfg gatewayConfig
	if data, err := os.ReadFile(cfgPath); err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cli.ExitFailed, fmt.Errorf("%s 损坏：%w", cfgPath, err)
		}
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if cfg.Listen == "" || set["listen"] {
		cfg.Listen = *listen
	}
	if set["public-url"] {
		cfg.PublicURL = *publicURL
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return cli.ExitUsage, errors.New("需要 --public-url，且必须是 https:// 地址")
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return cli.ExitUsage, fmt.Errorf("--listen 无效：%w", err)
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
	host := u.Hostname()
	_, pin, err := keystore.EnsureServerTLS(*dir, []string{host})
	if err != nil {
		return cli.ExitFailed, err
	}
	db, err := store.Open(ctx, filepath.Join(*dir, "gateway.db"), enroll.Migrations)
	if err != nil {
		return cli.ExitFailed, err
	}
	db.Close()
	data, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, data, 0o644); err != nil {
		return cli.ExitFailed, err
	}
	boot := core.Bootstrap{Trust: *trust, GatewayURL: cfg.PublicURL, GatewayPin: pin}
	if err := boot.Validate(); err != nil {
		return cli.ExitFailed, err
	}
	data, _ = json.MarshalIndent(boot, "", "  ")
	bootPath := filepath.Join(*dir, "bootstrap.json")
	if err := os.WriteFile(bootPath, data, 0o644); err != nil {
		return cli.ExitFailed, err
	}
	fmt.Printf("网关已安装（重复执行不会改变已有密钥与数据）。\n  网络标识：%s\n  组网网段：%s\n  监听：%s\n  端点访问地址：%s\n  引导文件：%s\n", trust.NetworkID, trust.Overlay, cfg.Listen, cfg.PublicURL, bootPath)
	fmt.Println("对本机的影响：新增状态目录与控制服务监听端口；未改动路由、DNS 与防火墙。")
	fmt.Println("引导文件不含秘密，可分发给要入网的设备与管理端；设备安装时仍须核对带外拿到的信任根指纹。")
	return cli.ExitOK, nil
}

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
	fs.Parse(args)
	ctx := context.Background()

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

	st, err := endpoint.Enroll(ctx, o)
	if err != nil {
		return cli.ExitFailed, err
	}
	if local {
		fmt.Println("注意：解锁秘密存放在状态目录内，本机密钥的保护只相当于文件权限。")
	}
	switch st.Phase {
	case endpoint.PhaseEnrolled:
		fmt.Printf("本机已入网（已注册待激活）。\n  名称：%s\n  组网地址：%s\n  设备编号：%s\n", st.Name, st.VirtualIP, st.DeviceID)
		fmt.Printf("对本机的影响：qiaod 运行时新增隧道接口 %s 与一条 %s 路由，并装入针对该网段的出站保护；默认路由、DNS 与其他流量不变。\n", *tun, boot.Trust.Overlay)
		return cli.ExitOK, nil
	case endpoint.PhasePending:
		fmt.Printf("入网申请已提交，等待签发端批准。\n  名称：%s\n  申请编号：%s\n  本机指纹：%s\n", st.Name, st.EnrollmentID, st.Fingerprint)
		fmt.Println("请把上面的指纹经另一条途径（当面、电话）告诉管理员核对；批准后再次运行本命令即可完成。")
		return cli.ExitPending, nil
	}
	return cli.ExitFailed, fmt.Errorf("入网未完成：%s %s", st.Phase, st.Reason)
}

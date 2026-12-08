// qiaod：端点系统服务（CL-01、CL-02）。
//
// 本里程碑它做三件事，顺序固定：先装出站保护，再建隧道接口并配上本机组网地址，
// 然后一直持有接口。隧道握手与数据面在 M1-B 接入；在那之前，发往组网地址的包进入
// 隧道接口后无人转发，不会从物理网卡出去。
//
// 退出时不拆除出站保护：服务停了，组网地址的流量应当被丢弃而不是走明文。
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiaod"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println(version.String(program))
		return
	}
	fs := flag.NewFlagSet(program, flag.ExitOnError)
	dir := fs.String("dir", cli.DefaultClientDir, "端点状态目录")
	tun := fs.String("tun", cli.DefaultTun, "隧道接口名")
	mtu := fs.Int("mtu", hostnet.DefaultMTU, "隧道接口 MTU")
	fs.Parse(os.Args[1:])
	if err := run(*dir, *tun, *mtu); err != nil {
		cli.Die(program, cli.ExitFailed, err)
	}
}

func run(dir, tun string, mtu int) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 身份每次启动都重新验证：绑定签名、证书、与本机密钥文件的一致性。
	en, err := endpoint.LoadEnrolled(dir, time.Now())
	if err != nil {
		return err
	}
	overlay := en.Bootstrap.Trust.Prefix()
	ip, err := netip.ParseAddr(en.Binding.VirtualIP)
	if err != nil {
		return err
	}
	nets, err := preflight.LocalNets()
	if err != nil {
		return err
	}
	if cs := preflight.FindConflicts(overlay, nets, tun); len(cs) > 0 {
		return fmt.Errorf("拒绝启动：%s", cs[0])
	}

	guard := hostnet.GuardConfig{TunName: tun, Overlay: overlay}
	if err := hostnet.ApplyGuard(ctx, hostnet.ExecNft, guard); err != nil {
		return fmt.Errorf("装入出站保护失败，不建立隧道接口：%w", err)
	}
	if err := hostnet.VerifyGuard(ctx, hostnet.ExecNft, guard); err != nil {
		return fmt.Errorf("出站保护读回不符，不建立隧道接口：%w", err)
	}
	f, err := hostnet.OpenTUN(tun)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := hostnet.ConfigureTUN(tun, ip, overlay, mtu); err != nil {
		return err
	}
	log.Info("端点已就绪（已注册待激活）", "device", en.Binding.DeviceID, "name", en.State.Name, "addr", ip.String(), "overlay", overlay.String(), "tun", tun)

	// 数据面接入前，读走并丢弃进入隧道接口的包，避免内核队列堆积。
	go func() {
		buf := make([]byte, 65535)
		for {
			if _, err := f.Read(buf); err != nil {
				return
			}
		}
	}()
	<-ctx.Done()
	log.Info("端点服务停止；出站保护保留")
	return nil
}

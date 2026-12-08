// qiaod：端点系统服务（CL-01、CL-02、GW-02、NET-01）。
//
// 启动顺序固定：验证身份 → 装出站保护并读回 → 建隧道接口、配上本机组网地址 → 起隧道数据面
// → 周期性向网关同步策略、换算规则。数据路径由数据面自动选择：直连优先，直连不通时经自有网关
// 中继，直连恢复后自动切回；没有手动开关。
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
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/tunnel"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiaod"

type options struct {
	dir, tun, unlockFile, listen string
	mtu                          int
	syncEvery, probeEvery        time.Duration
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println(version.String(program))
		return
	}
	var o options
	fs := flag.NewFlagSet(program, flag.ExitOnError)
	fs.StringVar(&o.dir, "dir", cli.DefaultClientDir, "端点状态目录")
	fs.StringVar(&o.tun, "tun", cli.DefaultTun, "隧道接口名")
	fs.IntVar(&o.mtu, "mtu", hostnet.DefaultMTU, "隧道接口 MTU")
	fs.StringVar(&o.unlockFile, "unlock-file", "", "解锁秘密文件（仅属主可读）")
	fs.StringVar(&o.listen, "listen", fmt.Sprintf("0.0.0.0:%d", tunnel.DefaultPort), "隧道的 UDP 监听地址")
	fs.DurationVar(&o.syncEvery, "sync-interval", 15*time.Second, "向网关同步策略的间隔")
	fs.DurationVar(&o.probeEvery, "probe-interval", 5*time.Second, "检查各对端数据路径的间隔")
	fs.Parse(os.Args[1:])
	if err := run(o); err != nil {
		cli.Die(program, cli.ExitFailed, err)
	}
}

func run(o options) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 身份每次启动都重新验证：绑定签名、证书、与本机密钥文件的一致性。
	en, err := endpoint.LoadEnrolled(o.dir, time.Now())
	if err != nil {
		return err
	}
	boot := en.Bootstrap
	overlay := boot.Trust.Prefix()
	ip, err := netip.ParseAddr(en.Binding.VirtualIP)
	if err != nil {
		return err
	}
	if boot.GatewayTunnel == "" {
		return fmt.Errorf("引导信息里没有网关隧道地址：请用网关重新生成的引导文件更新本机")
	}
	listen, err := netip.ParseAddrPort(o.listen)
	if err != nil {
		return fmt.Errorf("--listen 须为 IP:端口：%w", err)
	}
	secret, _, err := cli.Unlock(o.dir, o.unlockFile, false)
	if err != nil {
		return err
	}
	tunKey, err := keystore.LoadTunnel(filepath.Join(o.dir, "tunnel.key"), secret)
	if err != nil {
		return err
	}
	authKey, err := keystore.Load(filepath.Join(o.dir, "auth.key"), secret, core.PurposeDeviceAuth)
	if err != nil {
		return err
	}
	debug.FreeOSMemory() // 解锁时口令派生用掉的内存立即归还系统，不留到下一次垃圾回收
	gw, err := control.NewClient(boot.GatewayURL, boot.GatewayPin)
	if err != nil {
		return err
	}
	nets, err := preflight.LocalNets()
	if err != nil {
		return err
	}
	if cs := preflight.FindConflicts(overlay, nets, o.tun); len(cs) > 0 {
		return fmt.Errorf("拒绝启动：%s", cs[0])
	}

	guard := hostnet.GuardConfig{TunName: o.tun, Overlay: overlay}
	if err := hostnet.ApplyGuard(ctx, hostnet.ExecNft, guard); err != nil {
		return fmt.Errorf("装入出站保护失败，不建立隧道接口：%w", err)
	}
	if err := hostnet.VerifyGuard(ctx, hostnet.ExecNft, guard); err != nil {
		return fmt.Errorf("出站保护读回不符，不建立隧道接口：%w", err)
	}
	f, err := hostnet.OpenTUN(o.tun)
	if err != nil {
		return err
	}
	if err := hostnet.ConfigureTUN(o.tun, ip, overlay, o.mtu); err != nil {
		f.Close()
		return err
	}
	tn, err := tunnel.Start(tunnel.Config{CAPEM: []byte(boot.Trust.CACertPEM), CertPEM: en.CertPEM, Key: tunKey,
		Self: ip, Overlay: overlay, Listen: listen, GatewayUnderlay: boot.GatewayTunnel,
		TunName: o.tun, Tun: f, MTU: o.mtu, Logger: log})
	if err != nil {
		f.Close()
		return err
	}
	defer tn.Stop()
	log.Info("端点已就绪", "device", en.Binding.DeviceID, "name", en.State.Name, "addr", ip.String(), "overlay", overlay.String(), "tun", o.tun)

	pidFile := filepath.Join(o.dir, "qiaod.pid")
	if err := os.WriteFile(pidFile, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o644); err != nil {
		log.Warn("写进程号文件失败", "error", err)
	}
	defer os.Remove(pidFile)

	st := &endpoint.Status{Gateway: "unreachable", Peers: []endpoint.PeerStatus{}}
	since := map[string]endpoint.PeerStatus{}
	var view *endpoint.View

	// apply 从本机落盘的、重新验证过的对象算出规则并交给数据面。出错时规则为空（拒绝一切）。
	apply := func() {
		v, err := endpoint.LoadView(o.dir, en, time.Now())
		if err != nil {
			log.Warn("载入规则时有问题", "error", err)
		}
		peers := make([]netip.Addr, 0, len(v.Peers))
		for _, p := range v.Peers {
			peers = append(peers, p.IP)
		}
		conv := func(rs []endpoint.Rule) []tunnel.Rule {
			out := make([]tunnel.Rule, 0, len(rs))
			for _, r := range rs {
				out = append(out, tunnel.Rule{Peer: r.Peer, Proto: r.Proto, Port: r.Port})
			}
			return out
		}
		if err := tn.SetRules(peers, conv(v.In), conv(v.Out)); err != nil {
			log.Error("下发规则失败，保持原规则", "error", err)
			return
		}
		view = v
	}
	// 同步在自己的协程里做：网关不可达时一次同步要等到超时，不能让它拖住路径探测与规则下发。
	// 结果经 synced 交回主循环；主循环是唯一改动 st 与规则的地方。
	synced := make(chan error, 1)
	syncBusy := false
	startSync := func() {
		if syncBusy {
			return
		}
		syncBusy = true
		go func() {
			sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			synced <- endpoint.Sync(sctx, o.dir, en, authKey, gw, time.Now())
		}()
	}
	onSynced := func(err error) {
		syncBusy = false
		if err != nil {
			st.LastSyncError = err.Error()
			if len(st.LastSyncError) > 200 {
				st.LastSyncError = st.LastSyncError[:200]
			}
			return
		}
		st.LastSyncOK, st.LastSyncError = time.Now().Unix(), ""
	}
	probe := func() {
		now := time.Now().Unix()
		tn.Probe(tn.GatewayVIP())
		st.Gateway = "unreachable"
		if tn.Path(tn.GatewayVIP()).State != tunnel.PathNone {
			st.Gateway = "connected"
		}
		st.Peers = st.Peers[:0]
		for _, p := range view.Peers {
			tn.Probe(p.IP)
			ps := endpoint.PeerStatus{DeviceID: p.DeviceID, IP: p.IP.String(), Path: string(tn.Path(p.IP).State), Since: now}
			if old, ok := since[p.DeviceID]; ok && old.Path == ps.Path {
				ps.Since = old.Since
			} else if ok {
				log.Info("数据路径变化", "peer", p.DeviceID, "from", old.Path, "to", ps.Path)
			}
			since[p.DeviceID] = ps
			st.Peers = append(st.Peers, ps)
		}
		st.UpdatedAt, st.PolicyVersion = now, view.PolicyVersion
		st.In, st.Out, st.Pending = view.In, view.Out, view.Pending
		st.DropOutDst, st.DropOutSrc, st.DropInSrc, _ = tn.Drops()
		if err := endpoint.SaveStatus(o.dir, st); err != nil {
			log.Warn("写状态文件失败", "error", err)
		}
	}

	apply() // 先用本机已有的状态起来：网关不可达时，已验证过的规则仍可用
	probe()
	startSync()
	syncT, probeT := time.NewTicker(o.syncEvery), time.NewTicker(o.probeEvery)
	defer syncT.Stop()
	defer probeT.Stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	for {
		select {
		case <-ctx.Done():
			log.Info("端点服务停止；出站保护保留")
			return nil
		case <-syncT.C:
			startSync()
		case err := <-synced:
			onSynced(err)
			apply()
			probe()
		case <-hup: // 本机允许清单改动后立即生效
			apply()
			probe()
		case <-probeT.C:
			probe()
		}
	}
}

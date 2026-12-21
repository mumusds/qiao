// qiaod：端点系统服务（CL-01、CL-02、GW-02、NET-01）。
//
// 启动顺序固定：验证身份 → 装出站保护并读回 → 建隧道接口、配上本机组网地址 → 起隧道数据面
// → 打开授权库、在隧道接口上监听对端控制端口、建立本机受限接口（Unix 套接字）→ 周期性向网关同步中央状态、按六项判定换算规则（loop.go）。
// 启动时数据面一条业务规则都没有：每条授权都要重新验证后才开放（POL-04）。数据路径由数据面自动选择：直连优先，直连不通时经自有网关
// 中继，直连恢复后自动切回；没有手动开关。
//
// 退出时不拆除出站保护：服务停了，组网地址的流量应当被丢弃而不是走明文。
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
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
	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/peerctl"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/tunnel"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiaod"

type options struct {
	dir, tun, unlockFile, listen string
	mtu                          int
	syncEvery, probeEvery        time.Duration
	controlPort                  int
	socket, readGroup, opGroup   string
	checkEvery, alertAfter       time.Duration
	auditMax                     int64
	maxPending                   int
	requestTTL                   time.Duration
	historyKeep                  time.Duration
	auditKeep                    time.Duration
	linksMax                     int
	staleAfter                   time.Duration
	drillFailFile                string
	certOverlap, certWarn        time.Duration
	promoteCool, promoteMax      time.Duration
	retryMax                     time.Duration
	relayResetAfter              time.Duration
	relayResetSlow               time.Duration
	tunBuf                       int
	guardEvery                   time.Duration
	otp                          grants.OTPConfig
	otpMax                       time.Duration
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
	fs.IntVar(&o.controlPort, "control-port", peerctl.DefaultPort, "组网地址上保留给对端控制消息（申请、决定、回执）的 TCP 端口；全网须一致")
	fs.StringVar(&o.socket, "socket", "", "本机接口的 Unix 套接字路径（默认 "+ipc.DefaultSocket+"；--dir 非默认时为目录内的 qiaod.sock）")
	fs.StringVar(&o.readGroup, "read-group", ipc.DefaultReadGroup, "可经本机接口查看状态的 OS 组")
	fs.StringVar(&o.opGroup, "operator-group", ipc.DefaultOperatorGroup, "可经本机接口申请、批准、撤回的 OS 组（root 始终可以）")
	fs.DurationVar(&o.checkEvery, "check-interval", 10*time.Second, "同一条授权两次连接检查的最小间隔（UX-04：限频）")
	fs.StringVar(&o.drillFailFile, "drill-fail-file", "", "演练用：该文件存在期间把规则下发当作失败处理——本机全部阻断，并向网关签名上报“未应用”（X03）。只会收紧，不会放行")
	fs.DurationVar(&o.staleAfter, "stale-after", 0, "对端最近一次同步早于这么久即显示“状态陈旧”；0 取同步间隔的 3 倍（presence.stale_after）")
	fs.DurationVar(&o.alertAfter, "alert-after", time.Minute, "到对端持续没有数据路径多久后记为异常事件；身份不符要在这段时间内不再出现才记为已恢复（OPS-04）")
	fs.DurationVar(&o.requestTTL, "request-ttl", grants.DefaultPendingTTL, "本机发出的申请等待批准的期限，过了对方就不能再批准（UX-06；范围 1h～168h）")
	fs.DurationVar(&o.historyKeep, "history-keep", grants.DefaultHistoryKeep, "已终结的申请（已拒绝、已撤回、已取消、已过期）在本机列表里保留多久，过后删除（经过仍在授权日志里）；0 = 不删；否则不少于 24h")
	fs.IntVar(&o.maxPending, "max-pending-per-peer", grants.DefaultMaxPendingPerPeer, "同一对端之间待处理申请的条数上限：本机发出的超出时不提交，对方发来的超出时先不收、对方稍后重送（UX-03）。0 = 不限")
	fs.Int64Var(&o.auditMax, "audit-max-bytes", grants.DefaultAuditMaxBytes, "本机审计队列的字节上限；满了以后在日志传到网关之前拒绝新建申请与批准，已生效的授权、拒绝与撤回不受影响（AUD-04）。0 = 不限")
	fs.DurationVar(&o.auditKeep, "audit-keep", grants.DefaultAuditKeep, "网关已确认的审计批次在本机再保留多久（AUD-04）")
	fs.IntVar(&o.linksMax, "connections-max", grants.DefaultLinksMax, "本机连接日志保留的条数；写满后覆盖最旧的，不影响业务（勘误 D2）")
	fs.DurationVar(&o.certOverlap, "cert-overlap", 10*time.Minute, "对端续证换了隧道证书后，旧证书再接受多久（T19；规格 L339 的有限重叠窗口）")
	fs.DurationVar(&o.certWarn, "cert-warn-before", 240*time.Hour, "本机隧道证书剩余有效期不足这么久时，状态里提示续证（T19）")
	fs.DurationVar(&o.promoteCool, "promote-cooldown", tunnel.DefaultPromoteCooldown, "直连失效后这么久之内不探测直连、留在中继上（NET-01 回切冷却）")
	fs.DurationVar(&o.promoteMax, "promote-interval-max", tunnel.DefaultPromoteIntervalMax, "冷却之后探测直连的间隔上限：从 5 秒（不超过上限）起每次翻倍（NET-01、规格“限制探测频率”）")
	fs.DurationVar(&o.retryMax, "retry-interval-max", 8*time.Second, "到对端没有可用数据路径时自动重试的间隔上限：从 --probe-interval 起每次翻倍（规格 L328 退避重试；受 NFR-04 网络恢复后 10 秒内重连约束）")
	fs.DurationVar(&o.relayResetAfter, "relay-reset-after", 30*time.Second, "到对端持续这么久没有数据路径、而网关连着、中继开着、网关报它在线且到它的隧道连着时，重建本机到网关的会话再试（建中继卡死的兜底；连续重建的间隔每次翻倍，到 8 倍为止，之后降到 --relay-reset-slow）；0 = 关闭")
	fs.DurationVar(&o.relayResetSlow, "relay-reset-slow", 30*time.Minute, "兜底连续重建 4 次（间隔翻倍到 8 倍）仍没有让中继建起来之后，改用的重建间隔；不小于 --relay-reset-after 的 8 倍")
	fs.DurationVar(&o.guardEvery, "guard-interval", 10*time.Second, "每隔多久从内核读回一次出站保护，被别的工具清掉时重装；装不回去则暂停全部业务（CL-04；范围 1s～60s）")
	fs.IntVar(&o.tunBuf, "tunnel-buffer", tunnel.DefaultSocketBuffer, "隧道 UDP 套接字的收、发缓冲各多少字节，接住突发（NFR-05）；0 = 用系统默认")
	fs.IntVar(&o.otp.Skew, "otp-skew", grants.DefaultOTPSkew, "凭动态码批准（勘误 D4）：允许的相邻时间步数，0 或 1")
	fs.IntVar(&o.otp.PeerFails, "otp-peer-fails", grants.DefaultOTPPeerFails, "凭动态码批准：同一对端连续输错这么多次即锁定它的动态码途径（人工批准不受影响）")
	fs.DurationVar(&o.otp.PeerLock, "otp-peer-lock", grants.DefaultOTPPeerLock, "凭动态码批准：对端第一次被锁定多久；它凭动态码成功之前每再被锁定一次，时长翻倍")
	fs.DurationVar(&o.otp.PeerLockMax, "otp-peer-lock-max", grants.DefaultOTPPeerLockMax, "凭动态码批准：对端锁定时长翻倍的上限")
	fs.IntVar(&o.otp.TotalFails, "otp-total-fails", grants.DefaultOTPTotalFails, "凭动态码批准：所有对端在一个窗口内输错的总次数到这个数，整机的动态码途径锁定到窗口结束")
	fs.DurationVar(&o.otp.TotalWindow, "otp-total-window", grants.DefaultOTPTotalWindow, "凭动态码批准：整机失败计数的窗口")
	fs.DurationVar(&o.otpMax, "otp-max-duration", 0, "凭动态码批准的访问最长多久；0 = 不另设上限，保持到任一方断开（仍受申请时长与中央上限约束）")
	fs.Parse(os.Args[1:])
	if fs.NArg() != 0 {
		cli.Die(program, cli.ExitUsage, fmt.Errorf("多余的参数 %q：qiaod 没有子命令，只接受选项（qiaod --help）", fs.Arg(0)))
	}
	o.dir = filepath.Clean(o.dir)
	o.socket = ipc.SocketFor(o.dir, cli.DefaultClientDir, o.socket)
	if o.staleAfter <= 0 {
		o.staleAfter = 3 * o.syncEvery
	}
	if o.certOverlap <= 0 || o.certWarn <= 0 {
		cli.Die(program, cli.ExitUsage, errors.New("--cert-overlap 与 --cert-warn-before 须大于 0"))
	}
	if o.probeEvery < time.Second || o.retryMax < time.Second || o.promoteCool < time.Second || o.promoteMax < time.Second {
		cli.Die(program, cli.ExitUsage, errors.New("--probe-interval、--retry-interval-max、--promote-cooldown、--promote-interval-max 都不能少于 1 秒"))
	}
	// 探测间隔也是“会话出示的证书不是登记的那张”被发现并拆除的最长间隔，所以有上限。
	if o.probeEvery > time.Minute {
		cli.Die(program, cli.ExitUsage, errors.New("--probe-interval 不能超过 1 分钟"))
	}
	if o.relayResetSlow < 8*o.relayResetAfter {
		cli.Die(program, cli.ExitUsage, errors.New("--relay-reset-slow 不能小于 --relay-reset-after 的 8 倍"))
	}
	if o.relayResetAfter != 0 && o.relayResetAfter < 5*time.Second {
		cli.Die(program, cli.ExitUsage, errors.New("--relay-reset-after 须为 0（关闭）或不少于 5 秒"))
	}
	if o.guardEvery < time.Second || o.guardEvery > time.Minute {
		cli.Die(program, cli.ExitUsage, errors.New("--guard-interval 须在 1 秒～1 分钟之间"))
	}
	if o.syncEvery < time.Second {
		cli.Die(program, cli.ExitUsage, errors.New("--sync-interval 不能少于 1 秒"))
	}
	if o.alertAfter <= 0 || o.auditKeep <= 0 || o.checkEvery <= 0 {
		cli.Die(program, cli.ExitUsage, errors.New("--alert-after、--audit-keep、--check-interval 须大于 0"))
	}
	if o.linksMax <= 0 || o.maxPending < 0 || o.auditMax < 0 {
		cli.Die(program, cli.ExitUsage, errors.New("--connections-max 须大于 0；--max-pending-per-peer 与 --audit-max-bytes 不能为负（0 = 不限）"))
	}
	if o.tunBuf < 0 || o.tunBuf > tunnel.MaxSocketBuffer {
		cli.Die(program, cli.ExitUsage, fmt.Errorf("--tunnel-buffer 须在 0～%d 之间", tunnel.MaxSocketBuffer))
	}
	if o.tunBuf == 0 {
		o.tunBuf = -1 // 不设，用系统默认
	}
	if o.historyKeep != 0 && o.historyKeep < grants.MinHistoryKeep {
		cli.Die(program, cli.ExitUsage, fmt.Errorf("--history-keep 须为 0（不删）或不少于 %s（现为 %s）", grants.MinHistoryKeep, o.historyKeep))
	}
	if o.requestTTL < grants.MinPendingTTL || o.requestTTL > grants.MaxPendingTTL {
		cli.Die(program, cli.ExitUsage, fmt.Errorf("--request-ttl 须在 %s～%s 之间（现为 %s）", grants.MinPendingTTL, grants.MaxPendingTTL, o.requestTTL))
	}
	if o.otp.Skew < 0 || o.otp.Skew > 1 || o.otp.PeerFails < 1 || o.otp.TotalFails < 1 || o.otp.PeerLock < time.Minute || o.otp.PeerLockMax < o.otp.PeerLock || o.otp.TotalWindow < time.Minute || o.otpMax < 0 {
		cli.Die(program, cli.ExitUsage, errors.New("--otp-skew 须为 0 或 1；--otp-peer-fails、--otp-total-fails 须不小于 1；--otp-peer-lock、--otp-total-window 须不少于 1 分钟；--otp-peer-lock-max 不能小于 --otp-peer-lock；--otp-max-duration 不能为负"))
	}
	o.otp.SkewSet, o.otp.MaxSeconds = true, uint64(o.otpMax/time.Second)
	if err := run(o); err != nil {
		cli.Die(program, cli.ExitFailed, err)
	}
}

func run(o options) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// 收到第一个信号后恢复默认处理：收尾卡住时第二个信号能直接终止进程（出站保护不随进程退出而移除）。
	go func() { <-ctx.Done(); stop() }()
	// 本机接口或对端控制端口意外停止服务时整个进程退出，由 systemd 重启：继续跑下去，
	// 操作者发不出撤回，或者收不到对端的拒绝与撤回通知，而状态里看不出来。
	ctx, fail := context.WithCancelCause(ctx)
	defer fail(nil)

	// 状态目录的格式标记（ADR 0028“限度”）：被更新的版本写过、本程序读不对的目录，在读任何状态文件之前就拒绝。
	if _, err := os.Stat(o.dir); err == nil {
		if _, err := store.CheckFormat(o.dir, endpoint.StateFormat, endpoint.StateFormatMinReader); err != nil {
			return err
		}
	}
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
	if o.controlPort < 1 || o.controlPort > 65535 {
		return fmt.Errorf("--control-port 须在 1～65535")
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
	// 日志签名密钥只用来签审计批次（AUD-01）：与授权密钥、隧道密钥互不替代。
	auditKey, err := keystore.Load(filepath.Join(o.dir, "audit.key"), secret, core.PurposeDeviceAudit)
	if err != nil {
		return err
	}
	// 凭动态码批准的种子（勘误 D4）：文件不存在即未启用。读不出来时不启用（默认拒绝），服务照常启动。
	var otpSeed []byte
	otpPath := filepath.Join(o.dir, keystore.OTPFileName)
	if _, serr := os.Lstat(otpPath); serr == nil {
		if otpSeed, err = keystore.LoadSecret(otpPath, secret, keystore.PurposeEndpointOTP); err != nil {
			log.Error("动态码种子读不出来，凭动态码批准不启用；人工批准不受影响", "error", err)
			otpSeed = nil
		}
	}
	clear(secret)        // 三把密钥都已解封：解锁秘密不再需要
	debug.FreeOSMemory() // 解锁时口令派生用掉的内存立即归还系统，不留到下一次垃圾回收
	gw, err := control.NewClient(boot.GatewayURL, boot.GatewayPin)
	if err != nil {
		return err
	}
	gw.Version = version.Version // 同步时上报，网站设备页显示（L152）
	nets, err := preflight.LocalNets()
	if err != nil {
		return err
	}
	if cs := preflight.FindConflicts(overlay, nets, o.tun); len(cs) > 0 {
		return fmt.Errorf("拒绝启动：%s", cs[0])
	}

	guard := hostnet.GuardConfig{TunName: o.tun, Overlay: overlay}
	// ApplyGuard 装入后自己从内核读回核验，不符即失败。
	if err := hostnet.ApplyGuard(ctx, hostnet.ExecNft, guard); err != nil {
		return fmt.Errorf("装入出站保护失败或读回不符，不建立隧道接口：%w", err)
	}
	// 同一份规则写成开机加载的文件：重启后 qiaod 启动之前由 qiao-guard.service 装入（L140）。
	if err := hostnet.PersistGuard(filepath.Join(o.dir, hostnet.GuardFileName), guard); err != nil {
		return fmt.Errorf("写开机加载的出站保护规则失败，不建立隧道接口：%w", err)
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
		TunName: o.tun, Tun: f, MTU: o.mtu, ControlPort: uint16(o.controlPort), Logger: log,
		Tuning: tunnel.Tuning{PromoteCooldown: o.promoteCool, PromoteIntervalMax: o.promoteMax, PromoteInterval: min(tunnel.DefaultPromoteInterval, o.promoteMax), SocketBuffer: o.tunBuf}})
	if err != nil {
		f.Close()
		return err
	}
	defer tn.Stop()
	log.Info("端点已就绪", "device", en.Binding.DeviceID, "name", en.State.Name, "addr", ip.String(), "overlay", overlay.String(), "tun", o.tun)

	book, err := grants.Open(ctx, filepath.Join(o.dir, "grants.db"), authKey, time.Now)
	if err != nil {
		return err
	}
	defer book.Close()
	book.SetAuditLimit(o.auditMax)
	book.SetPendingLimit(o.maxPending)
	book.SetPendingTTL(o.requestTTL)
	book.SetHistoryKeep(o.historyKeep)
	book.SetOTP(otpSeed, o.otp)
	clear(otpSeed) // Book 里已有自己的一份
	if book.OTPEnabled() {
		log.Info("已启用凭动态码批准访问申请（只限具体端口；人工批准照常可用）")
	}
	bootID := make([]byte, 8)
	if _, err := rand.Read(bootID); err != nil {
		return err
	}
	ln, err := hostnet.ListenTCPOnDevice(ctx, o.tun, netip.AddrPortFrom(ip, uint16(o.controlPort)))
	if err != nil {
		return fmt.Errorf("监听对端控制端口失败：%w", err)
	}
	d := &daemon{o: o, log: log, en: en, auth: authKey, audit: auditKey, bootID: hex.EncodeToString(bootID), gw: gw, tn: tn, book: book, self: ip,
		st:    &ipc.Status{Gateway: "unreachable", Peers: []ipc.Peer{}},
		since: map[string]ipc.Peer{}, retry: map[string]*retryState{}, links: map[string]string{}, checks: map[string]ipc.Service{}, otpOnce: map[string]otpOnce{}, names: map[string]string{}, alerts: map[string]bool{}, alertSeen: map[string]bool{}, idBad: map[string]time.Time{}, calls: make(chan func()),
		peerCert: map[string]certSeen{}, overlap: map[string]certSeen{}, overlay: overlay, netKey: netsKey(nets), localNets: preflight.LocalNets, guard: guard, nft: hostnet.ExecNft, guardAt: time.Now(),
		msgs: make(chan peerMsg), synced: make(chan error, 1), sent: make(chan []sendResult, 1), poke: make(chan struct{}, 1)}
	// 本机受限接口：Unix 套接字，按内核凭据鉴权（CL-03、OPS-02）。不监听任何网络端口。
	os.Remove(filepath.Join(o.dir, "status.json")) // M1-C 及更早版本留下的全员可读状态文件
	sock, err := hostnet.ListenUnix(o.socket)
	if err != nil {
		return fmt.Errorf("建立本机接口失败：%w", err)
	}
	defer os.Remove(o.socket)
	local := &ipc.Server{Backend: d, Log: log, Auth: &ipc.Authorizer{ReadGroup: o.readGroup, OperatorGroup: o.opGroup, SelfUID: uint32(os.Geteuid())}}
	go func() {
		if err := local.Serve(ctx, sock); ctx.Err() == nil {
			fail(fmt.Errorf("本机接口意外停止服务：%v", err))
		}
	}()
	go func() {
		if err := peerctl.Serve(ctx, ln, d.onPeerConn); ctx.Err() == nil {
			fail(fmt.Errorf("对端控制端口意外停止服务：%v", err))
		}
	}()
	if err := d.loop(ctx); err != nil {
		return err
	}
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause // 以非零码退出，单元的 Restart=on-failure 把服务拉起来
	}
	return nil
}

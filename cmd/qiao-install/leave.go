package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mumusds/qiao/desktop"
	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/desktopui"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/gateway/conf"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/release"
)

// 退网与卸载（CL-06、L343、L140；ADR 0028）。
//
// leave：先撤销，再删除本机密钥与服务（CL-06、L343）。先停 qiaod（出站保护留着，不会明文外发）。撤销只能由签发端做，
// 所以本机经控制通路告诉网关
// “本机要退网”（设备签名的请求，网关记为待撤销），再反复同步，直到本机已验签的状态显示本机已被撤销；
// 之后才撤出站保护、擦除密钥、删状态目录。连不上网关（或 --no-wait）时按离线卸载处理：照样清理，写明“待远端撤销”。
// uninstall：只删程序与单元；状态与身份保留时明确提示。

// guardUnit 是开机装入出站保护的单元（随客户端包分发）。
const guardUnit = "qiao-guard.service"

// 默认值（dev/10）：与网关每次通信等应答的最长时间；通知网关后等管理员撤销的最长时间；等撤销时同步的间隔。
const (
	defaultLeaveTimeout = 15 * time.Second
	defaultWaitRevoke   = 10 * time.Minute
	revokePoll          = 3 * time.Second
)

func leave(args []string) (int, error) {
	fs := cli.NewFlagSet(program, "leave", "[--dir 状态目录] [--unlock-file 文件] [--wait-revoke 时长 | --no-wait] [--yes]")
	root := fs.String("root", "/", "安装根；实验网指向暂存目录")
	dir := fs.String("dir", "", "客户端状态目录；默认取安装时 --state-dir 记下的目录，没有则 /var/lib/qiao/client（在安装根下）")
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件（与 qiaod 的相同）；用 --unlock-local 安装的不用给")
	systemctl := fs.String("systemctl", hostnet.DefaultSystemctl, "systemctl 的路径")
	yes := fs.Bool("yes", false, "不再询问（非交互时必须给出）")
	timeout := fs.Duration("notify-timeout", defaultLeaveTimeout, "与网关每次通信等应答的最长时间；连不上网关按离线卸载处理")
	waitRevoke := fs.Duration("wait-revoke", defaultWaitRevoke, "通知网关后等管理员撤销的最长时间；确认撤销后才擦除密钥（CL-06）")
	noWait := fs.Bool("no-wait", false, "不等撤销，立即清理（按离线卸载处理，留下待远端撤销的提示）；读不出本机身份或授权密钥时只有加它才清理")
	cli.ParseFlags(fs, args, 0)
	if *timeout <= 0 || *waitRevoke <= 0 {
		return cli.ExitUsage, errors.New("--notify-timeout 与 --wait-revoke 须为正的时长，如 15s、10m")
	}
	d, err := stateDirOr(*dir, *root, "qiao-client", cli.DefaultClientDir)
	if err != nil {
		return cli.ExitFailed, err
	}
	// 先认清目录：退网要擦除并删掉整个目录，给错了（例如网关的状态目录）不能照删。
	if err := checkClientDir(d); err != nil {
		return cli.ExitFailed, err
	}
	if err := cli.LockDir(d); err != nil {
		return cli.ExitFailed, err
	}
	// 也锁住安装器：退网要擦除升级快照，不能与升级同时进行
	ld, err := release.EnsureLockDir(*root)
	if err != nil {
		return cli.ExitFailed, err
	}
	if err := cli.LockDir(ld); err != nil {
		return cli.ExitFailed, err
	}
	if j, err := release.LoadJournal(*root, "qiao-client"); err != nil {
		return cli.ExitFailed, err
	} else if j != nil {
		return cli.ExitFailed, fmt.Errorf("qiao-client 有一次没做完的升级（%s → %s）：先运行 qiao-install upgrade 让它回退，再退网", j.From, j.To)
	}
	ctx := context.Background()
	now := time.Now()

	// 本机身份：读不出时照样退网，只是不能通知网关（身份文件损坏或证书过期都不该把人困在组网里）。
	en, idErr := endpoint.LoadEnrolled(d, now)
	var who, devID string
	if idErr == nil {
		devID = en.Binding.DeviceID
		who = fmt.Sprintf("%s（设备编号 %s，组网地址 %s）", en.State.Name, devID, en.Binding.VirtualIP)
		fmt.Printf("本机：%s\n网关：%s\n", who, en.Bootstrap.GatewayURL)
	} else {
		fmt.Printf("读不出本机身份（%v）：不能通知网关，退网后请管理员按名称或地址找到这台设备撤销。\n", idErr)
	}
	overlay := "组网网段"
	if idErr == nil {
		overlay = en.Bootstrap.Trust.Prefix().String()
	}
	fmt.Println("退网先撤销，再删除本机密钥与服务（CL-06）：")
	fmt.Println("  1. 停止 qiaod，取消 qiaod 与 qiao-guard 的开机启动：本机的组网流量全部停止，出站保护仍在")
	fmt.Println("  2. 告诉网关本机要退网，网关记为待撤销；撤销只能由管理员在签发端执行")
	fmt.Printf("  3. 等管理员撤销本机，直到本机收到签名的撤销状态（最多等 %s）\n", control.DurationText(*waitRevoke))
	fmt.Printf("  4. 撤掉出站保护：之后发往 %s 的包按系统路由发出，可能从物理网卡明文发出（L140）\n", overlay)
	fmt.Printf("  5. 擦除本机密钥，删除状态目录 %s 与升级留下的状态快照；本机不能再以这个身份入网\n", d)
	fmt.Println("连不上网关或加了 --no-wait 时不等第 3 步，照样清理，并留下待远端撤销的提示（离线卸载）。")
	// 通知网关要用本机授权密钥签名：在改动任何东西之前确认拿得到。拿不到时不悄悄按离线卸载处理——
	// 多半只是忘了给 --unlock-file，那样会在没通知网关的情况下把密钥擦掉；确实拿不到的，加 --no-wait 明确选择离线卸载。
	var auth *keystore.Key
	var keyErr error
	if idErr == nil {
		if auth, keyErr = loadAuth(d, *unlockFile); keyErr == nil {
			defer auth.Destroy()
		}
	}
	if err := leaveBlocked(idErr, keyErr, *noWait); err != nil {
		return cli.ExitFailed, err
	}
	if !*yes {
		if !cli.IsTTY(os.Stdin) {
			return cli.ExitUsage, errors.New("非交互运行须加 --yes")
		}
		fmt.Print("确认退网请输入 yes：")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			fmt.Println("没有退网，什么都没改。")
			return cli.ExitFailed, nil
		}
	}

	// 1. 停服务。停不下来就到此为止：qiaod 还在运行时撤保护、删密钥都不安全；修好后再运行一次。
	// 先停也让状态目录之后只有本命令在写（下面要同步）。
	svc := hostnet.Services{Systemctl: *systemctl}
	if err := svc.Stop(ctx, "qiaod.service"); err != nil {
		return cli.ExitFailed, fmt.Errorf("停止 qiaod 失败，没有撤保护、没有删密钥（修好后再运行一次 qiao-install leave）：%w", err)
	}
	for _, u := range []string{"qiaod.service", guardUnit} {
		if err := svc.Disable(ctx, u); err != nil {
			fmt.Printf("注意：取消 %s 的开机启动失败：%v\n", u, err)
		}
	}
	fmt.Println("✓ qiaod 已停止，已取消 qiaod 与 qiao-guard 的开机启动")

	// 2. 通知网关
	notified, confirmed, why := false, false, ""
	if idErr != nil {
		why = "读不出本机身份"
	} else if keyErr != nil {
		why = "读不出本机授权密钥：" + keyErr.Error()
	} else {
		err := notifyLeave(ctx, auth, en, now, *timeout)
		var ae *control.APIError
		switch {
		case err == nil:
			notified = true
			fmt.Println("✓ 网关已记下退网申请")
		case errors.As(err, &ae) && ae.Code == control.CodeDeviceAuth:
			// 网关拒绝本机凭据：可能已经撤销了（上次 leave 没等到，管理员之后才撤销）。同步一次，以签名的状态为准。
			why = err.Error()
			if ok, _ := checkRevoked(ctx, d, en, auth, *timeout); ok {
				confirmed = true
				fmt.Println("✓ 本机已被撤销：本机收到了签名的撤销状态")
			}
		default:
			why = err.Error()
		}
	}
	if !notified && !confirmed {
		fmt.Printf("✗ 没能通知网关：%s\n", why)
	}

	// 3. 等撤销：只认本机已验签的状态，不认网关的一面之词
	if notified && !*noWait {
		fmt.Printf("等管理员在签发端运行 qiao-admin revoke --device %s（最多 %s）……\n", devID, control.DurationText(*waitRevoke))
		var last string
		if confirmed, last = waitRevoked(ctx, d, en, auth, *waitRevoke, *timeout); !confirmed {
			fmt.Printf("✗ %s 内没有确认撤销：%s\n", control.DurationText(*waitRevoke), last)
			fmt.Println("本机保持：qiaod 已停止、不再开机启动，出站保护仍在，密钥与状态目录保留。")
			fmt.Println("管理员撤销后再运行 qiao-install leave 完成清理；不能等的话加 --no-wait，按离线卸载处理。")
			return cli.ExitPending, nil
		}
		fmt.Println("✓ 已确认撤销：本机收到了签名的撤销状态")
	}

	// 4. 撤出站保护
	if err := hostnet.RemoveGuard(ctx, hostnet.ExecNft); err != nil {
		return cli.ExitFailed, fmt.Errorf("撤出站保护失败，没有删密钥（修好后再运行一次 qiao-install leave）：%w", err)
	}
	fmt.Printf("✓ 出站保护已撤（nft 表 %s）\n", hostnet.GuardTable)

	// 5. 擦除密钥，删状态目录（开机加载的规则文件 guard.nft 在里面，一并删掉）；升级快照是状态目录的副本，同样处理
	if err := eraseState(d); err != nil {
		return cli.ExitFailed, err
	}
	n, err := eraseSnapshots(*root, "qiao-client")
	if err != nil {
		return cli.ExitFailed, fmt.Errorf("状态目录已删，擦除升级快照失败（修好后删掉 /%s 下的 qiao-client-*）：%w", release.SnapshotsDir, err)
	}
	fmt.Printf("✓ 本机密钥已擦除，状态目录 %s 已删除", d)
	if n > 0 {
		fmt.Printf("，升级留下的 %d 份状态快照一并擦除", n)
	}
	fmt.Println()

	note, err := writeLeaveNote(*root, devID, who, notified, confirmed, why, now)
	if err != nil {
		return cli.ExitFailed, err
	}
	if *unlockFile != "" {
		fmt.Printf("解锁秘密文件 %s 没有删：它是部署时放的，不再需要就删掉。\n", *unlockFile)
	}
	// 托盘是 qiao-install client 在默认安装位置装的；别的状态目录（测试、同机多实例）没装过，不动系统目录。
	if d == filepath.Join(*root, cli.DefaultClientDir) {
		removeTray(*root)
	}
	fmt.Println("程序还在：要删程序运行 qiao-install uninstall --component qiao-client。")
	if !confirmed {
		fmt.Printf("待远端撤销：请管理员在签发端运行 qiao-admin revoke --device %s。说明已写在 %s\n", orUnknown(devID), filepath.Join(*root, note))
		return cli.ExitPending, nil
	}
	fmt.Printf("说明已写在 %s\n", filepath.Join(*root, note))
	return cli.ExitOK, nil
}

// checkClientDir 核对 dir 是客户端状态目录：有入网状态文件，且不是网关的状态目录。
func checkClientDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return fmt.Errorf("没有客户端状态目录 %s：本机没有入网，或已经退网", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, conf.FileConfig)); err == nil {
		return fmt.Errorf("%s 是网关的状态目录，不是客户端的：没有改动。退网只用于入网的设备，--dir 给客户端状态目录（默认 %s）", dir, cli.DefaultClientDir)
	}
	if _, err := os.Stat(filepath.Join(dir, clientStateFile)); err != nil {
		return fmt.Errorf("%s 不是客户端状态目录（里面没有 %s）：没有改动。--dir 给 qiao-install client 用的那个目录（默认 %s）", dir, clientStateFile, cli.DefaultClientDir)
	}
	return nil
}

// clientStateFile 是客户端状态目录里的入网状态文件（internal/endpoint 从申请入网起就写它）。
const clientStateFile = "state.json"

// leaveBlocked 决定读不出本机身份或授权密钥时是否停下：没加 --no-wait 就停，什么都不改。
func leaveBlocked(idErr, keyErr error, noWait bool) error {
	switch {
	case noWait || (idErr == nil && keyErr == nil):
		return nil
	case idErr != nil:
		return fmt.Errorf("读不出本机身份，不能通知网关：没有改动。确实要在不通知网关的情况下清理，加 --no-wait（按离线卸载处理，之后请管理员撤销这台设备）")
	}
	return fmt.Errorf("读不出本机授权密钥（%v），不能通知网关：没有改动。用解锁秘密文件安装的请给 --unlock-file（与 qiaod 用的相同）；确实拿不到，加 --no-wait 按离线卸载处理", keyErr)
}

// removeTray 移除 qiao-install client 装的桌面托盘；失败只提示，不影响退网或卸载的结果。
func removeTray(root string) {
	r, err := desktopui.Apply(desktop.Files, desktopui.Options{Mode: desktopui.ModeCLI, Root: root})
	switch {
	case err != nil:
		fmt.Printf("注意：移除桌面托盘失败：%v\n", err)
	case r.Removed:
		fmt.Println("桌面托盘 qiao-tray 已移除（已登录的图形会话里它会在下次登录时消失）。")
	}
}

// loadAuth 解锁并读出本机授权密钥。
func loadAuth(dir, unlockFile string) (*keystore.Key, error) {
	secret, _, err := cli.Unlock(dir, unlockFile, false)
	if err != nil {
		return nil, err
	}
	return keystore.Load(filepath.Join(dir, "auth.key"), secret, core.PurposeDeviceAuth)
}

// notifyLeave 用本机授权密钥签一份退网申请交给网关。
func notifyLeave(ctx context.Context, auth *keystore.Key, en *endpoint.Enrolled, now time.Time, timeout time.Duration) error {
	raw, err := endpoint.SignLeave(auth, en.Binding.NetworkID, en.Binding.DeviceID, now)
	if err != nil {
		return err
	}
	gw, err := control.NewClient(en.Bootstrap.GatewayURL, en.Bootstrap.GatewayPin)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return gw.Leave(cctx, raw)
}

// waitRevoked 反复向网关同步，逐项验签后落盘，直到本机已验签的状态显示本机已被撤销（在撤销名单上，或证明可用而
// 本机不在成员名单里）。网关不受信：它说撤销了不算，签名的状态说了才算。返回是否确认，没确认时附最近一次的情况。
// 调用前 qiaod 已停，状态目录只有这里在写。
func waitRevoked(ctx context.Context, dir string, en *endpoint.Enrolled, auth *keystore.Key, limit, timeout time.Duration) (bool, string) {
	gw, err := control.NewClient(en.Bootstrap.GatewayURL, en.Bootstrap.GatewayPin)
	if err != nil {
		return false, err.Error()
	}
	deadline := time.Now().Add(limit)
	for {
		ok, last := checkGW(ctx, dir, en, auth, gw, timeout)
		if ok {
			return true, ""
		}
		if time.Now().Add(revokePoll).After(deadline) {
			return false, last
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err().Error()
		case <-time.After(revokePoll):
		}
	}
}

// checkRevoked 同步一次，看本机已验签的状态是否显示本机已被撤销。
func checkRevoked(ctx context.Context, dir string, en *endpoint.Enrolled, auth *keystore.Key, timeout time.Duration) (bool, string) {
	gw, err := control.NewClient(en.Bootstrap.GatewayURL, en.Bootstrap.GatewayPin)
	if err != nil {
		return false, err.Error()
	}
	return checkGW(ctx, dir, en, auth, gw, timeout)
}

func checkGW(ctx context.Context, dir string, en *endpoint.Enrolled, auth *keystore.Key, gw endpoint.Syncer, timeout time.Duration) (bool, string) {
	now := time.Now()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	err := endpoint.Sync(cctx, dir, en, auth, gw, nil, now)
	cancel()
	if err != nil {
		return false, "同步失败：" + err.Error()
	}
	l, err := endpoint.LoadWorld(dir, en, now)
	if err != nil {
		return false, err.Error()
	}
	if l.World.SelfRevoked {
		return true, ""
	}
	return false, "管理员还没有撤销"
}

// eraseState 擦除状态目录（含子目录）里的密钥文件与本地解锁秘密，再删除整个目录。
func eraseState(dir string) error {
	// 连子目录一起找：换世代时归档的旧状态（archive/gen-*/）里也有旧密钥。不进符号链接指向的目录。
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if n := e.Name(); !e.IsDir() && (strings.HasSuffix(n, ".key") || n == cli.LocalUnlockFile) {
			if err := keystore.Erase(p); err != nil {
				rel, _ := filepath.Rel(dir, p)
				return fmt.Errorf("擦除 %s 失败：%w", rel, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// eraseSnapshots 擦除组件的全部升级快照（含没写完的）：快照是状态目录的副本，里面有加密保存的密钥。
func eraseSnapshots(root, component string) (int, error) {
	dir := filepath.Join(root, release.SnapshotsDir)
	es, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range es {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), component+"-") {
			continue
		}
		if err := eraseState(filepath.Join(dir, e.Name())); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func orUnknown(id string) string {
	if id == "" {
		return "设备编号（本机读不出，按名称或地址在 qiao-admin devices 里找）"
	}
	return id
}

// writeLeaveNote 在本机留一份退网说明（/var/lib/qiao/installed/left-<设备编号>.txt），离线退网时写明待远端撤销。
func writeLeaveNote(root, devID, who string, notified, confirmed bool, why string, now time.Time) (string, error) {
	d, err := release.EnsureTrustDir(root)
	if err != nil {
		return "", err
	}
	name := "left-" + devID + ".txt"
	if devID == "" {
		name = "left-" + now.UTC().Format("20060102T150405Z") + ".txt"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "qiao 退网说明\n时间：%s\n", now.UTC().Format(time.RFC3339))
	if who != "" {
		fmt.Fprintf(&b, "设备：%s\n", who)
	}
	switch {
	case confirmed:
		b.WriteString("网关：已记下退网申请。撤销已确认：本机收到了签名的撤销状态，之后才清理。\n")
	case notified:
		b.WriteString("网关：已记下退网申请；没有等撤销（--no-wait）。\n")
	default:
		fmt.Fprintf(&b, "网关：没能通知（%s）。\n", why)
	}
	if !confirmed {
		fmt.Fprintf(&b, "待远端撤销：这台设备的身份在签发端撤销之前仍然有效。请管理员在签发端运行\n  qiao-admin revoke --device %s\n", orUnknown(devID))
	}
	b.WriteString("本机已停止组网流量、撤掉出站保护、擦除密钥并删除状态目录与升级快照；程序没有删（qiao-install uninstall）。\n")
	p := filepath.Join(d, name)
	return filepath.Join("/", release.TrustDir, name), os.WriteFile(p, []byte(b.String()), 0o600)
}

func uninstall(args []string) (int, error) {
	fs := cli.NewFlagSet(program, "uninstall", "--component 组件 [--yes]")
	root := fs.String("root", "/", "安装根；实验网指向暂存目录")
	component := fs.String("component", "", "要卸载的组件："+strings.Join(release.Components, "、"))
	stateDir := fs.String("dir", "", "组件的状态目录（只用来提示是否保留）；默认取安装时 --state-dir 记下的目录，没有则按组件取 /var/lib/qiao/{client,gateway,admin}")
	fs.StringVar(stateDir, "state-dir", "", "同 --dir（旧名）")
	systemctl := fs.String("systemctl", hostnet.DefaultSystemctl, "systemctl 的路径")
	yes := fs.Bool("yes", false, "不再询问（非交互时必须给出）")
	cli.ParseFlags(fs, args, 0)
	info, err := componentOf(*component)
	if err != nil {
		return cli.ExitUsage, err
	}
	sd, err := stateDirOr(*stateDir, *root, *component, info.stateDir)
	if err != nil {
		return cli.ExitFailed, err
	}
	// 没装就到此为止，不在安装根下新建任何东西。
	cur := release.CurrentVersion(*root, *component)
	if cur == "" {
		return cli.ExitFailed, fmt.Errorf("没有装 %s（安装根 %s）", *component, *root)
	}
	if !*yes {
		fmt.Printf("将卸载 %s %s：停止并取消它的服务，删除 /%s/%s、/%s 里指向它的程序与它的服务单元。状态目录 %s 与本机信任不动。\n",
			*component, cur, release.OptDir, *component, release.BinDir, sd)
		if !cli.IsTTY(os.Stdin) {
			return cli.ExitUsage, errors.New("非交互运行须加 --yes")
		}
		fmt.Print("确认卸载请输入 yes：")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			fmt.Println("没有卸载，什么都没改。")
			return cli.ExitFailed, nil
		}
	}
	ld, err := release.EnsureLockDir(*root)
	if err != nil {
		return cli.ExitFailed, err
	}
	if err := cli.LockDir(ld); err != nil {
		return cli.ExitFailed, err
	}
	if j, err := release.LoadJournal(*root, *component); err != nil {
		return cli.ExitFailed, err
	} else if j != nil {
		return cli.ExitFailed, fmt.Errorf("%s 有一次没做完的升级（%s → %s）：先运行 qiao-install upgrade 让它回退，再卸载", *component, j.From, j.To)
	}
	ctx := context.Background()
	svc := hostnet.Services{Systemctl: *systemctl}
	_, stateErr := os.Stat(sd)
	kept := stateErr == nil
	// 客户端的状态还在时，开机保护照旧：设备仍是成员，发往组网的包不能因为卸了程序就从物理网卡发出（L140）。
	var keep []string
	if *component == "qiao-client" {
		if _, err := os.Stat(filepath.Join(sd, hostnet.GuardFileName)); err == nil {
			keep = append(keep, guardUnit)
		}
	}
	shipped, err := release.ShippedUnits(*root, *component)
	if err != nil {
		return cli.ExitFailed, err
	}
	for _, u := range slices.Sorted(maps.Keys(shipped)) {
		if slices.Contains(keep, u) {
			continue
		}
		if err := svc.Stop(ctx, u); err != nil {
			return cli.ExitFailed, fmt.Errorf("停止 %s 失败，没有删任何东西：%w", u, err)
		}
		if err := svc.Disable(ctx, u); err != nil {
			fmt.Printf("注意：取消 %s 的开机启动失败：%v\n", u, err)
		}
	}
	res, err := release.Uninstall(*root, *component, keep)
	if err != nil {
		return cli.ExitFailed, err
	}
	if err := svc.DaemonReload(ctx); err != nil {
		fmt.Printf("注意：%v\n", err)
	}
	fmt.Printf("已卸载 %s %s：删除了 /%s/%s", res.Component, res.Version, release.OptDir, res.Component)
	if len(res.Links) > 0 {
		fmt.Printf("、%s", strings.Join(res.Links, "、"))
	}
	if len(res.Units) > 0 {
		fmt.Printf("、%s", strings.Join(res.Units, "、"))
	}
	fmt.Println()
	for _, u := range res.KeptUnits {
		if strings.HasSuffix(u, "/"+guardUnit) && slices.Contains(keep, guardUnit) {
			fmt.Printf("留下了 %s：本机状态还在，开机时照旧装入出站保护\n", u)
		} else {
			fmt.Printf("留下了 %s：与包里的不同（改过），请自行处理\n", u)
		}
	}
	if *component == "qiao-client" {
		removeTray(*root)
	}
	fmt.Printf("本机信任（发布根与高水位）保留在 /%s：以后重装不会接受更旧的发行\n", release.TrustDir)
	if kept {
		what := map[string]string{
			"qiao-client":  "这台设备仍是组网成员，身份与密钥都还在。要退网请运行 qiao-install leave（用发行包里的 qiao-install）",
			"qiao-gateway": "网关的库、证书与密钥都还在",
			"qiao-admin":   "签发端的登记簿与签名密钥都还在",
		}[*component]
		fmt.Printf("注意：状态目录 %s 保留：%s。\n", sd, what)
	}
	return cli.ExitOK, nil
}

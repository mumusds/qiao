package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/conf"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/release"
)

// 升级与失败回退（L341、T13；ADR 0028）：核对 → 解开 → 自检 → 停服务、快照状态 → 切换 → 启动 → 健康检查；
// 健康检查不过或中途出错时停服务、切回旧版本、再启动。旧版本先在当前状态上起；起不来（新版本改过的状态它用不了）
// 才恢复快照：快照之后本机的变化（本机拒绝、收到的更新状态）不随回退丢掉（T13）。
// 进程被杀时下次运行先看升级日志：新版本在运行且健康就继续完成，否则回退。
// 出站保护是开机规则，不随 qiaod 停止而撤（L140），升级全程不动它。

// componentInfo 是每个组件的主程序、服务单元与默认状态目录。
type componentInfo struct {
	main, unit, stateDir string
}

var components = map[string]componentInfo{
	"qiao-client":  {"qiaod", "qiaod.service", cli.DefaultClientDir},
	"qiao-gateway": {"qiao-gateway", "qiao-gateway.service", cli.DefaultGatewayDir},
	"qiao-admin":   {"qiao-admin", "qiao-signer.service", cli.DefaultAdminDir},
}

// componentOf 认出组件名；空或不认识时说明可选的名字。
func componentOf(name string) (componentInfo, error) {
	info, ok := components[name]
	switch {
	case name == "":
		return info, fmt.Errorf("需要 --component：%s 之一", strings.Join(release.Components, "、"))
	case !ok:
		return info, fmt.Errorf("--component 不认识 %q：须为 %s 之一", name, strings.Join(release.Components, "、"))
	}
	return info, nil
}

// 默认值（dev/10）：健康检查最长等待、每个组件保留的快照份数、签名器连续运行多久算健康。
const (
	defaultHealthTimeout = 60 * time.Second
	defaultKeepSnapshots = 3
	signerStableFor      = 3 * time.Second
)

type upgrader struct {
	root, stateDir, socket string
	fp                     func(*release.Trust) error // 核对 --release-root-fingerprint；nil 不核对
	healthURL              string                     // 网关健康检查访问的地址；空则用引导文件里的端点访问地址
	component              string
	info                   componentInfo
	svc                    hostnet.Services
	healthTimeout          time.Duration
	stableFor              time.Duration // 签名器连续在运行多久算健康
	keep                   int           // 每个组件保留的快照份数
}

func upgradeRelease(args []string) (int, error) {
	r := newReleaseFlags("upgrade", "发行目录 --component 组件 [--health-timeout 时长] [--keep-snapshots 份数]")
	component := r.fs.String("component", "", "要升级的组件："+strings.Join(release.Components, "、"))
	platform := r.fs.String("platform", "linux-"+runtime.GOARCH, "平台")
	stateDir := r.fs.String("dir", "", "组件的状态目录（快照与恢复的对象）；默认取安装时 --state-dir 记下的目录，没有则按组件取 /var/lib/qiao/{client,gateway,admin}")
	r.fs.StringVar(stateDir, "state-dir", "", "同 --dir（旧名）")
	healthURL := r.fs.String("health-url", "", "qiao-gateway：健康检查访问控制接口用的地址（https://主机:端口），证书仍按引导文件里的指纹核对；默认用引导文件里端点访问网关的地址，网关主机自己到不了那个地址时改用本机地址")
	socket := r.fs.String("socket", "", "qiao-client：qiaod 本机接口的套接字（健康检查用）；默认按状态目录推定")
	systemctl := r.fs.String("systemctl", hostnet.DefaultSystemctl, "systemctl 的路径")
	timeout := r.fs.Duration("health-timeout", defaultHealthTimeout, "启动后等待健康检查通过的最长时间")
	keep := r.fs.Int("keep-snapshots", defaultKeepSnapshots, "每个组件保留最近几份状态快照（至少 1）")
	pos := cli.ParseFlags(r.fs, args, 1)
	info, err := componentOf(*component)
	switch {
	case err != nil:
		return cli.ExitUsage, err
	case len(pos) != 1:
		return cli.ExitUsage, errors.New("需要一个发行目录：qiao-install upgrade 发行目录 --component 组件")
	case *timeout <= 0:
		return cli.ExitUsage, errors.New("--health-timeout 须为正的时长，如 60s")
	case *keep < 1:
		return cli.ExitUsage, errors.New("--keep-snapshots 至少为 1")
	case *healthURL != "" && *component != "qiao-gateway":
		return cli.ExitUsage, errors.New("--health-url 只用于 qiao-gateway")
	}
	u := &upgrader{root: *r.root, socket: *socket, component: *component, info: info, svc: hostnet.Services{Systemctl: *systemctl},
		healthTimeout: *timeout, stableFor: signerStableFor, keep: *keep, fp: r.checkFP, healthURL: *healthURL}
	if u.stateDir, err = stateDirOr(*stateDir, u.root, *component, info.stateDir); err != nil {
		return cli.ExitFailed, err
	}
	if err := r.lock(); err != nil {
		return cli.ExitFailed, err
	}
	return u.run(context.Background(), pos[0], *platform)
}

// run 执行一次升级（调用方已锁住本机信任目录）。
func (u *upgrader) run(ctx context.Context, dir, platform string) (int, error) {
	if err := u.recoverPending(ctx); err != nil {
		return cli.ExitFailed, err
	}
	t, err := release.LoadTrust(u.root)
	if err != nil {
		return cli.ExitFailed, err
	}
	if t == nil {
		return cli.ExitFailed, errors.New("本机还没有从发行包装过；首次请用 qiao-install install")
	}
	if u.fp != nil {
		if err := u.fp(t); err != nil {
			return cli.ExitFailed, err
		}
	}
	v, err := t.OpenWith(dir, time.Now())
	if err != nil {
		return cli.ExitFailed, err
	}
	printVerified(v, false, t.Fingerprint)
	res, err := release.Prepare(v, u.component, platform, u.root)
	if err != nil {
		return cli.ExitFailed, err
	}
	from, to := res.Previous, res.Version
	if from == "" {
		return cli.ExitFailed, fmt.Errorf("%s 还没有装过；首次请用 qiao-install install", u.component)
	}
	if from == to {
		if err := release.Activate(u.root, res); err != nil {
			return cli.ExitFailed, err
		}
		if err := t.Accept(v).Save(u.root); err != nil {
			return cli.ExitFailed, err
		}
		printKept(u.root, res.KeptUnits)
		fmt.Printf("%s 已是 %s，没有改动。\n", u.component, to)
		return cli.ExitOK, nil
	}
	if release.CompareVersions(to, from) < 0 {
		fmt.Printf("注意：这是回退（%s → %s），由发布者签的序号更高的清单授权，版本不低于最低安全版本 %s。\n", from, to, v.Manifest.MinSecure)
	}
	// 自检：新程序能在本机运行，报出的版本就是清单里的版本。不过就不停服务。
	if err := selfCheck(filepath.Join(u.root, res.Dir, "bin", u.info.main), to); err != nil {
		// 这次才解开的目录收回：留着它，同一版本的正确的包（例如另一个平台的）会因内容不同装不上。
		if !res.Reused {
			os.RemoveAll(filepath.Join(u.root, res.Dir))
		}
		return cli.ExitFailed, fmt.Errorf("新版本自检不过，没有停服务，什么都没改：%w", err)
	}
	fmt.Printf("自检通过：%s %s\n", u.info.main, to)
	// 新版本新增的单元（例如 qiao-guard.service）设为开机启动，与首次安装后的做法一致；回退时取消。
	prev, err := release.Describe(u.root, u.component, from)
	if err != nil {
		return cli.ExitFailed, err
	}
	var added []string
	for _, unit := range res.Units {
		if !slices.Contains(prev.Units, unit) {
			added = append(added, unit)
		}
	}
	wasActive, err := u.svc.Active(ctx, u.info.unit)
	if err != nil {
		return cli.ExitFailed, err
	}
	stopped := time.Now()
	if err := u.svc.Stop(ctx, u.info.unit); err != nil {
		// 停到一半失败时服务可能已经不在跑：原来在跑的就拉回来，不把机器留在“没升级、也没服务”的状态。
		return cli.ExitFailed, fmt.Errorf("停止服务失败，%s：%w", u.restart(ctx, wasActive), err)
	}
	snap, err := release.Snapshot(u.root, u.stateDir, u.component, from, stopped)
	if err != nil {
		return cli.ExitFailed, fmt.Errorf("状态快照失败，%s：%w", u.restart(ctx, wasActive), err)
	}
	j := &release.Journal{Component: u.component, From: from, To: to, Unit: u.info.unit, WasActive: wasActive,
		StateDir: u.stateDir, Snapshot: snap, Phase: release.PhaseSwitched, Started: stopped.Unix(), Enabled: added}
	// 先记下“可能已切换”再切换：进程在两步之间被杀，下次也按已切换回退，不会漏恢复。
	if err := j.Save(u.root); err != nil {
		return cli.ExitFailed, fmt.Errorf("写升级日志失败，%s：%w", u.restart(ctx, wasActive), err)
	}
	fail := func(cause error) (int, error) {
		fmt.Printf("升级失败：%v\n正在回退到 %s……\n", cause, from)
		if err := u.rollback(ctx, j); err != nil {
			return cli.ExitFailed, fmt.Errorf("升级失败（%v），回退也失败：%w；升级日志留在 %s，修好之后重新运行 qiao-install upgrade 会再次回退",
				cause, err, filepath.Join(u.root, release.TrustDir))
		}
		return cli.ExitFailed, fmt.Errorf("升级失败，已回退到 %s：%w", from, cause)
	}
	if err := release.Activate(u.root, res); err != nil {
		return fail(err)
	}
	printKept(u.root, res.KeptUnits)
	if err := u.svc.DaemonReload(ctx); err != nil {
		return fail(err)
	}
	for _, unit := range added {
		if err := u.svc.Enable(ctx, unit); err != nil {
			return fail(err)
		}
		fmt.Printf("新增的单元 %s 已设为开机启动\n", unit)
	}
	if wasActive {
		if err := u.svc.Start(ctx, u.info.unit); err != nil {
			return fail(err)
		}
		// 回退到旧版本时（签名授权的合法回退），旧程序可能早于版本上报，答不出版本也算通过。
		if err := u.health(ctx, to, release.CompareVersions(to, from) < 0); err != nil {
			return fail(err)
		}
	}
	healthy := time.Now()
	if err := t.Accept(v).Save(u.root); err != nil {
		return fail(fmt.Errorf("保存本机信任：%w", err))
	}
	if err := j.Done(u.root); err != nil {
		return cli.ExitFailed, err
	}
	if err := release.PruneSnapshots(u.root, u.component, u.keep); err != nil {
		fmt.Printf("注意：清理旧快照失败：%v\n", err)
	}
	fmt.Printf("已升级：%s %s → %s；旧版本留在 /%s，状态快照在 /%s\n", u.component, from, to, filepath.Dir(res.Dir), snap)
	if wasActive {
		fmt.Printf("服务 %s 从停止到健康检查通过用了 %.1f 秒\n", u.info.unit, healthy.Sub(stopped).Seconds())
	} else {
		fmt.Printf("服务 %s 升级前没有在运行，没有启动它。\n", u.info.unit)
	}
	return cli.ExitOK, nil
}

// restart 在升级还没切换就失败时把服务恢复成升级前的样子：原来在运行才重新启动，原来停着的不启动。
// 返回一句说明，接在错误信息里。
func (u *upgrader) restart(ctx context.Context, wasActive bool) string {
	if !wasActive {
		return "没有切换版本；服务升级前就没有在运行，没有启动它"
	}
	if err := u.svc.Start(ctx, u.info.unit); err != nil {
		return fmt.Sprintf("没有切换版本；重新启动原版本也失败（%v），请手工 systemctl start %s", err, u.info.unit)
	}
	return "没有切换版本，已重新启动原版本"
}

// selfCheck 运行新程序的 version，核对报出的版本。
func selfCheck(bin, want string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	if err != nil {
		return fmt.Errorf("%s version：%w", filepath.Base(bin), err)
	}
	if f := strings.Fields(string(out)); len(f) < 2 || f[1] != want {
		return fmt.Errorf("%s 报出的版本是 %q，不是 %s", filepath.Base(bin), strings.TrimSpace(string(out)), want)
	}
	return nil
}

// health 等新程序就绪：qiaod 的本机接口答出新版本；网关的主进程运行的是这个版本的程序，控制接口能答；
// 签名器连续 stableFor 在运行。网关的版本不在无认证的 /v1/health 上报出（不向任何人暴露版本细节），所以看主进程。
// unreported 为真时（回退到旧版本），qiaod 的本机接口能答、但答不出版本也算通过：早于版本上报的程序没有这个字段。
func (u *upgrader) health(ctx context.Context, want string, unreported bool) error {
	deadline := time.Now().Add(u.healthTimeout)
	var last error
	activeSince := time.Time{}
	for time.Now().Before(deadline) {
		last = u.healthOnce(ctx, want, unreported)
		if u.component == "qiao-admin" {
			if last == nil && activeSince.IsZero() {
				activeSince = time.Now()
			} else if last != nil {
				activeSince = time.Time{}
			}
			if !activeSince.IsZero() && time.Since(activeSince) >= u.stableFor {
				return nil
			}
		} else if last == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	if last == nil {
		last = errors.New("没有在限定时间内稳定运行")
	}
	return fmt.Errorf("健康检查 %s 内没有通过：%w", control.DurationText(u.healthTimeout), last)
}

func (u *upgrader) healthOnce(ctx context.Context, want string, unreported bool) error {
	if ok, err := u.svc.Active(ctx, u.info.unit); err != nil || !ok {
		return fmt.Errorf("%s 没有在运行", u.info.unit)
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var got string
	switch u.component {
	case "qiao-client":
		st, err := ipc.NewClient(ipc.SocketFor(u.stateDir, cli.DefaultClientDir, u.socket)).Status(cctx)
		if err != nil {
			return fmt.Errorf("qiaod 本机接口：%w", err)
		}
		got = st.Version
	case "qiao-gateway":
		exe, err := u.svc.MainExe(cctx, u.info.unit)
		if err != nil {
			return err
		}
		dir, err := filepath.EvalSymlinks(filepath.Join(u.root, release.OptDir, u.component, "releases", want))
		if err != nil {
			return err
		}
		if !strings.HasPrefix(exe, dir+string(filepath.Separator)) {
			return fmt.Errorf("在运行的程序是 %q，不在 %s 里", exe, dir)
		}
		raw, err := os.ReadFile(filepath.Join(u.stateDir, conf.FileBootstrap))
		if err != nil {
			return err
		}
		b, err := core.ParseBootstrap(raw)
		if err != nil {
			return err
		}
		addr := b.GatewayURL
		if u.healthURL != "" {
			addr = u.healthURL
		}
		c, err := control.NewClient(addr, b.GatewayPin)
		if err != nil {
			return err
		}
		if _, err := c.Health(cctx); err != nil {
			return fmt.Errorf("网关控制接口：%w", err)
		}
		return nil
	default:
		return nil
	}
	if got != want && !(unreported && got == "") {
		return fmt.Errorf("在运行的是 %q，不是 %s", got, want)
	}
	return nil
}

// rollback 回到升级前：停服务，取消这次新增单元的开机启动，current 切回旧版本，再启动（升级前在运行的话）。
// 旧版本先在当前状态上起：能通过健康检查就不动状态目录，新版本运行期间本机的变化（本机拒绝、收到的更新状态）都保留，
// 不会因为回退而丢失或倒退（T13）。起不来——新版本改过的状态旧程序用不了，例如库迁移到了更新的模式——才用快照换回
// 状态目录，并说明快照之后的变化已丢失。升级前没在运行的，新版本没有启动过，状态没动过，不恢复。
func (u *upgrader) rollback(ctx context.Context, j *release.Journal) error {
	if err := u.svc.Stop(ctx, j.Unit); err != nil {
		return err
	}
	for _, unit := range j.Enabled {
		if err := u.svc.Disable(ctx, unit); err != nil {
			fmt.Printf("注意：取消 %s 的开机启动失败：%v\n", unit, err)
		}
	}
	old, err := release.Describe(u.root, j.Component, j.From)
	if err != nil {
		return err
	}
	if err := release.Activate(u.root, old); err != nil {
		return err
	}
	printKept(u.root, old.KeptUnits)
	if err := u.svc.DaemonReload(ctx); err != nil {
		return err
	}
	if !j.WasActive {
		fmt.Printf("已切回 %s；%s 升级前没有在运行，新版本没有启动过，状态目录没动。\n", j.From, j.Unit)
		return j.Done(u.root)
	}
	if err := u.svc.Start(ctx, j.Unit); err != nil {
		return err
	}
	herr := u.health(ctx, j.From, true)
	if herr == nil {
		fmt.Printf("已回到 %s：升级前的版本在当前状态上运行正常，状态目录没有换回快照（新版本运行期间本机的变化都保留）。\n", j.From)
		return j.Done(u.root)
	}
	if j.Phase != release.PhaseSwitched {
		fmt.Printf("注意：回退后的 %s 健康检查没通过：%v\n", j.From, herr)
		return j.Done(u.root)
	}
	fmt.Printf("升级前的版本 %s 在当前状态上没通过健康检查（%v），可能是新版本改过的状态它用不了：用快照换回状态目录再试……\n", j.From, herr)
	if err := u.svc.Stop(ctx, j.Unit); err != nil {
		return err
	}
	if err := release.RestoreSnapshot(u.root, j.Snapshot, j.StateDir); err != nil {
		return err
	}
	if err := u.svc.Start(ctx, j.Unit); err != nil {
		return err
	}
	if err := u.health(ctx, j.From, true); err != nil {
		fmt.Printf("注意：恢复快照后 %s 的健康检查也没通过：%v\n", j.From, err)
	}
	fmt.Printf("已回到 %s，状态目录已从快照 /%s 恢复：快照之后本机的变化（%s 开始升级以来）已丢失，请核对本机的授权与拒绝。\n",
		j.From, j.Snapshot, time.Unix(j.Started, 0).Format(time.RFC3339))
	return j.Done(u.root)
}

// recoverPending 处理上次被打断的升级。新版本已经在运行且健康时继续完成，不回退：它可能已经运行了很久，
// 回退会丢掉这段时间本机的变化（T13）。否则按升级日志回退。本机高水位不在这里前进，由这次核对过的清单决定。
func (u *upgrader) recoverPending(ctx context.Context) error {
	j, err := release.LoadJournal(u.root, u.component)
	if err != nil || j == nil {
		return err
	}
	fmt.Printf("发现上次没有完成的升级（%s → %s，%s 开始，进行到 %s）\n",
		j.From, j.To, time.Unix(j.Started, 0).Format(time.RFC3339), j.Phase)
	if j.WasActive && j.Phase == release.PhaseSwitched && release.CurrentVersion(u.root, j.Component) == j.To {
		if ok, err := u.svc.Active(ctx, j.Unit); err == nil && ok {
			if err := u.health(ctx, j.To, release.CompareVersions(j.To, j.From) < 0); err == nil {
				for _, unit := range j.Enabled {
					if err := u.svc.Enable(ctx, unit); err != nil {
						return fmt.Errorf("继续上次的升级：%w", err)
					}
				}
				if err := j.Done(u.root); err != nil {
					return err
				}
				if err := release.PruneSnapshots(u.root, u.component, u.keep); err != nil {
					fmt.Printf("注意：清理旧快照失败：%v\n", err)
				}
				fmt.Printf("新版本 %s 在运行且通过健康检查：继续完成这次升级，没有回退，状态目录没动。\n", j.To)
				return nil
			}
		}
	}
	fmt.Printf("新版本没有在正常运行，先回到 %s……\n", j.From)
	if err := u.rollback(ctx, j); err != nil {
		return fmt.Errorf("回退上次中断的升级：%w", err)
	}
	return nil
}

// stateDirOr 定出组件的状态目录：命令行给了就用；否则取安装时 --state-dir 记在单元覆盖文件里的目录
// （release.InstalledStateDir）；再否则取默认目录 def。后两种都在安装根 root 之下。
func stateDirOr(given, root, component, def string) (string, error) {
	if given != "" {
		return given, nil
	}
	d, err := release.InstalledStateDir(root, component)
	if err != nil {
		return "", err
	}
	if d == "" {
		d = def
	}
	return filepath.Join(root, d), nil
}

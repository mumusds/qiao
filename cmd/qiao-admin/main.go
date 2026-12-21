// qiao-admin：可信管理端。建网、核对指纹后签发设备身份、维护签发登记簿（ID-01、ID-02）。
//
// 它持有签发、策略、新鲜度三把角色密钥，必须运行在网关以外的主机上。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiao-admin"

const usage = `用法：qiao-admin <命令> [选项]

  init      建立一个新网络：生成角色密钥、根证书与信任根文件
            init --next-generation --from 旧目录 --dir 新目录：同一网络的下一个信任世代，密钥全部重新生成
  pending   列出网关上等待批准的入网申请
  approve   核对设备指纹后签发，并把结果交给网关
  reject    拒绝一条入网申请
  devices   列出签发登记簿（第 6 列是证书到期时间，换机换上的设备第 7 列是“替换自”）；
            --history 设备编号 查看它的续证与改名历史
  renew     换发隧道证书：--device 设备编号，或 --due 240h 续所有 10 天内到期的；身份与地址不变，授权照旧
  rename    改名：--device 设备编号 --name 新名称；旧名留在历史里
  replace   换机：--old 旧设备编号 --id 新申请编号 --fingerprint 新机指纹；批准新机、撤销旧机，
            新机沿用旧名字；授权不继承，需要重新申请
  revoke    撤销一台设备：登记簿与签名的撤销状态同时更新，由状态签名器随下一份证明发布
  backup    写一份加密备份：--out 文件 [--secret-file 文件]（默认用解锁秘密加密）
  restore   从备份恢复到空目录：--from 文件 --dir 目录；恢复后处于恢复模式，什么都不签
  reconcile 恢复后按证据核对并解除恢复模式：从网关取当前状态，[--evidence 文件]... [--margin 100]
  redeliver 把网关缺少或落后的设备登记与名称重新交给它（网关从备份恢复后，或换机后名称没交上时；只交已签的对象）
  gateway-cert  为网关的隧道公钥签发证书（--pub 文件 --out 文件）
  policy        签署并发布策略（--file 规则文件）；不带 --file 时显示当前策略
                policy drafts [--all]      列出网站提交的策略草稿
                policy show --id N         查看一份草稿及其与当前策略的差异
                policy sign --id N [--yes] 核对差异后签署并发布（基线版本须与当前一致）
                policy reject --id N [--reason 原因]
  signer        状态签名器（常驻）：周期性为当前“策略 + 成员 + 撤销”签发短期证明并交给网关。
                它停止后，全网业务访问在最近一份证明的截止时间停止。
                --lifetime 证明寿命（默认 15m，上限 15m）  --interval 签发间隔（默认寿命的三分之一）
  release       发布者工具（离线）：release init|sign|rotate-root|fingerprint，见 qiao-admin release

公共选项：--dir 状态目录  --unlock-file 解锁秘密文件  --unlock-local 把秘密存在状态目录内
`

type common struct {
	dir, unlockFile, bootstrap *string
	unlockLocal                *bool
}

func commonFlags(fs *flag.FlagSet) common {
	return common{
		dir:         fs.String("dir", cli.DefaultAdminDir, "管理端状态目录"),
		unlockFile:  fs.String("unlock-file", "", "解锁秘密文件（仅属主可读）"),
		unlockLocal: fs.Bool("unlock-local", false, "把随机解锁秘密存在状态目录内（保护弱）"),
		bootstrap:   fs.String("bootstrap", "", "网关安装时生成的引导文件；首次使用后会记住"),
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	ctx := context.Background()
	cmd, args := os.Args[1], os.Args[2:]
	if cli.IsHelp(cmd) { // 显式求助：写到标准输出，退出码 0
		fmt.Print(usage)
		return
	}
	fs := cli.NewFlagSet(program, cmd, "")
	c := commonFlags(fs)
	var err error
	switch cmd {
	case "--version", "version":
		fmt.Println(version.String(program))
	case "release":
		err = runRelease(args, time.Now)
	case "init":
		overlay := fs.String("overlay", preflight.DefaultOverlay, "组网 IPv4 网段")
		defPol := fs.String("default-policy", "open", "从未签过策略时的默认规则：open（设备之间都可以申请，由目的设备所有者决定）或 closed（没有规则，全部拒绝）")
		next := fs.Bool("next-generation", false, "为 --from 里的网络建立下一个信任世代（信任根泄露或不可信时；见 docs/dev/13）")
		from := fs.String("from", "", "--next-generation：旧世代的管理端目录（只读，不改动）")
		cli.ParseFlags(fs, args, 0)
		if *next {
			err = cmdInitNext(ctx, c, *from)
		} else {
			err = cmdInit(ctx, c, *overlay, *defPol)
		}
	case "pending":
		cli.ParseFlags(fs, args, 0)
		err = cmdPending(ctx, c)
	case "approve":
		id := fs.String("id", "", "入网申请编号")
		fp := fs.String("fingerprint", "", "设备屏幕上显示的完整指纹")
		life := fs.Duration("cert-lifetime", admin.DefaultCertLifetime, "设备证书的有效期（不超过 90 天）")
		cli.ParseFlags(fs, args, 0)
		err = cmdApprove(ctx, c, *id, *fp, *life)
	case "reject":
		id := fs.String("id", "", "入网申请编号")
		reason := fs.String("reason", "", "原因（会显示给申请设备）")
		cli.ParseFlags(fs, args, 0)
		if *id == "" {
			err = cli.Usagef("需要 --id 入网申请编号")
			break
		}
		err = withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
			if err := gw.Reject(ctx, a, control.RejectPayload{EnrollmentID: *id, Reason: *reason}); err != nil {
				return err
			}
			fmt.Printf("已拒绝入网申请 %s。申请设备下次查询时会看到结果；它要入网须重新申请。\n", cleanLine(*id))
			return nil
		})
	case "devices":
		history := fs.String("history", "", "设备编号：列出它的续证与改名历史")
		cli.ParseFlags(fs, args, 0)
		err = cmdDevices(ctx, c, *history)
	case "renew":
		err = cmdRenew(ctx, c, fs, args)
	case "rename":
		err = cmdRename(ctx, c, fs, args)
	case "replace":
		err = cmdReplace(ctx, c, fs, args)
	case "revoke":
		dev := fs.String("device", "", "设备编号")
		cli.ParseFlags(fs, args, 0)
		err = cmdRevoke(ctx, c, *dev)
	case "backup":
		out := fs.String("out", "", "写入加密备份的新文件（仅属主可读）")
		secretFile := fs.String("secret-file", "", "备份秘密文件；不给时用 --unlock-file 的解锁秘密")
		cli.ParseFlags(fs, args, 0)
		err = cmdBackup(ctx, c, *out, *secretFile)
	case "restore":
		from := fs.String("from", "", "加密备份文件；--dir 须是空目录")
		secretFile := fs.String("secret-file", "", "制作备份时用的秘密文件；不给时用 --unlock-file")
		cli.ParseFlags(fs, args, 0)
		err = cmdRestore(ctx, c, *from, *secretFile)
	case "reconcile":
		var files evidenceFlag
		fs.Var(&files, "evidence", "证据文件：独立检查点、qiaoctl export-state 的导出；可重复")
		margin := fs.Uint64("margin", admin.DefaultReconcileMargin, "新的一版在证据最高版本之上跳过的余量")
		noGateway := fs.Bool("no-gateway", false, "不向网关取证据（网关也丢了时）")
		cli.ParseFlags(fs, args, 0)
		err = cmdReconcile(ctx, c, files, *margin, *noGateway)
	case "redeliver":
		cli.ParseFlags(fs, args, 0)
		err = cmdRedeliver(ctx, c)
	case "gateway-cert":
		pub := fs.String("pub", "", "网关安装时导出的隧道公钥文件")
		out := fs.String("out", "", "写入证书的文件")
		replace := fs.Bool("replace", false, "网关已登记另一把公钥时仍然更换")
		yes := fs.Bool("yes", false, "--replace：不再询问（非交互时必须给出）")
		cli.ParseFlags(fs, args, 0)
		err = cmdGatewayCert(ctx, c, *pub, *out, *replace, *yes)
	case "policy":
		if len(args) > 0 && (args[0] == "drafts" || args[0] == "show" || args[0] == "sign" || args[0] == "reject") {
			err = cmdDrafts(ctx, c, fs, args[0], args[1:])
			break
		}
		file := fs.String("file", "", "规则文件（JSON）")
		cli.ParseFlags(fs, args, 0)
		if *file == "" {
			err = withAdmin(ctx, c, func(a *admin.Admin) error { return showPolicy(ctx, a) })
			break
		}
		err = withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
			data, err := os.ReadFile(*file)
			if err != nil {
				return err
			}
			pf, err := admin.ParsePolicyFile(data)
			if err != nil {
				return err
			}
			raw, ver, err := a.SignPolicy(ctx, pf)
			if err != nil {
				return err
			}
			if err := gw.PublishPolicy(ctx, a, raw); err != nil {
				return fmt.Errorf("策略第 %d 版已签署并保存在本地，但交给网关失败（可原样重试）：%w", ver, err)
			}
			fmt.Printf("策略第 %d 版已签署并交给网关，共 %d 条规则。\n状态签名器（qiao-admin signer）为它签发证明后设备才会采用；之后由来源设备申请、目的设备批准，访问才生效。\n", ver, len(pf.Rules))
			return nil
		})
	case "signer":
		life := fs.Duration("lifetime", freshness.DefaultMaxProofLifetime, "每份证明的寿命（POL-05；不超过 15 分钟）")
		every := fs.Duration("interval", 0, "签发间隔；0 表示寿命的三分之一")
		poll := fs.Duration("poll", defaultSignerPoll, "查看登记簿的间隔：状态变了（新策略、撤销）就立刻签发，不等签发间隔（NFR-03）")
		once := fs.Bool("once", false, "签发并推送一次后退出")
		cpDir := fs.String("checkpoint-dir", "", "独立检查点与最新提交记录（latest.json）的存放目录，宜在另一块盘或另一台设备上；默认是管理端目录下的 checkpoints")
		cpEvery := fs.Duration("checkpoint-every", checkpoint.DefaultEvery, "写检查点的周期（AUD-03：每日至少一次）；0 表示不写")
		cpKeep := fs.Int("checkpoint-keep", checkpoint.DefaultKeep, "检查点保留份数")
		cli.ParseFlags(fs, args, 0)
		if *cpDir == "" {
			*cpDir = filepath.Join(*c.dir, "checkpoints")
		}
		err = cmdSigner(ctx, c, *life, *every, *poll, *once, checkpointOpts{*cpDir, *cpEvery, *cpKeep})
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	// 状态目录归签名服务的专用账户时，把这次以 root 新建的文件交还给它（deploy/systemd/qiao-signer.service）。
	if herr := cli.HandBack(*c.dir); herr != nil {
		fmt.Fprintf(os.Stderr, "%s：没能把状态目录里的新文件交还给目录属主（%v）：签名服务可能读写不了，请手工 chown -R\n", program, herr)
	}
	if err != nil {
		// 错误信息里可能带着网关给的文字：过滤终端控制字符后再打印。参数错误的退出码是 ExitUsage。
		code := cli.ExitFailed
		var ue *cli.UsageError
		if errors.As(err, &ue) {
			code = cli.ExitUsage
		}
		cli.Die(program, code, errors.New(cleanText(err.Error())))
	}
}

func cmdInit(ctx context.Context, c common, overlayIn, defPol string) error {
	overlay, err := preflight.ParseOverlay(overlayIn)
	if err != nil {
		return err
	}
	secret, local, err := cli.Unlock(*c.dir, *c.unlockFile, *c.unlockLocal)
	if err != nil {
		return err
	}
	trust, err := admin.Init(ctx, *c.dir, overlay, secret, keystore.DefaultKDF, time.Now)
	if err != nil {
		return err
	}
	// 默认策略只在首次初始化时记下；重复执行 init 不改它。
	if !admin.HasDefaultPolicy(*c.dir) {
		if err := admin.SetDefaultPolicy(*c.dir, defPol); err != nil {
			return err
		}
	}
	fmt.Printf("网络标识：%s\n组网网段：%s（网关 %s，可容纳 %d 台设备）\n", trust.NetworkID, trust.Overlay, preflight.GatewayAddr(overlay), preflight.UsableDevices(overlay))
	fmt.Printf("信任根文件：%s\n信任根指纹：%s\n", filepath.Join(*c.dir, "trust.json"), trust.Fingerprint())
	fmt.Println("把信任根文件拷到网关主机用于 qiao-install gateway；指纹要经另一条途径（当面、电话）交给每个安装设备的人核对。")
	if local {
		fmt.Println("注意：解锁秘密存放在状态目录内，角色密钥的保护只相当于文件权限。生产环境请改用 --unlock-file 指向受保护的位置。")
	}
	return nil
}

// cmdInitNext 建立下一个信任世代（ADR 0022 第 2 条）。旧世代的一切（设备、授权、策略、状态）都不带过去，
// 只带默认策略；新信任根的指纹与首次建网一样要带外交给网关与每台设备的安装者。
func cmdInitNext(ctx context.Context, c common, from string) error {
	if from == "" {
		return errors.New("--next-generation 需要 --from 旧世代的管理端目录，--dir 给一个新的空目录")
	}
	secret, local, err := cli.Unlock(*c.dir, *c.unlockFile, *c.unlockLocal)
	if err != nil {
		return err
	}
	prev, next, err := admin.InitNext(ctx, from, *c.dir, secret, keystore.DefaultKDF, time.Now)
	if err != nil {
		return err
	}
	fmt.Printf("网络标识：%s（不变）\n组网网段：%s（不变）\n信任世代：第 %d 世代 → 第 %d 世代\n", next.NetworkID, next.Overlay, prev.Generation, next.Generation)
	fmt.Printf("新信任根文件：%s\n新信任根指纹：%s\n", filepath.Join(*c.dir, "trust.json"), next.Fingerprint())
	fmt.Printf("旧目录 %s 没有改动；旧的状态签名器须已停止。\n", from)
	fmt.Println("下一步：网关 qiao-install gateway --rotate，各设备 qiao-install client --rejoin，再逐台批准、发布策略、重新申请授权（docs/dev/13-信任世代轮换.md）。")
	fmt.Println("新指纹要经另一条途径（当面、电话）交给网关与每台设备的安装者核对。")
	if local {
		fmt.Println("注意：解锁秘密存放在状态目录内，角色密钥的保护只相当于文件权限。生产环境请改用 --unlock-file 指向受保护的位置。")
	}
	return nil
}

func withAdmin(ctx context.Context, c common, fn func(*admin.Admin) error) error {
	secret, _, err := cli.Unlock(*c.dir, *c.unlockFile, false)
	if err != nil {
		return err
	}
	a, err := admin.Open(ctx, *c.dir, secret, time.Now)
	if err != nil {
		return err
	}
	defer a.Close()
	if err := fn(a); err != nil {
		return err
	}
	if u, err := a.Usage(ctx); err == nil {
		for _, w := range usageWarnings(u) {
			fmt.Fprintln(os.Stderr, w)
		}
	}
	return nil
}

// usageWarnings 在成员快照或撤销状态用到签名对象上限（64 KiB）的八成时提醒管理员，按现有条目大小估算还剩多少。
func usageWarnings(u admin.Usage) []string {
	var out []string
	if pct, more, near := headroom(u.MembershipBytes, u.Members); near {
		out = append(out, fmt.Sprintf("注意：成员快照已用 %d%%（%d 台在网设备），按现在的条目大小还能再加约 %d 台。到上限后不能再批准新设备。", pct, u.Members, more))
	}
	if pct, more, near := headroom(u.RevocationBytes, u.Revoked); near {
		out = append(out, fmt.Sprintf("注意：撤销状态已用 %d%%（本信任世代已撤销 %d 台），还能再撤销约 %d 台。到上限后不能再撤销，须做信任世代轮换（docs/dev/13），请提前安排。", pct, u.Revoked, more))
	}
	return out
}

// headroom 返回已用百分比、按平均条目大小估算的剩余条数，以及是否已过八成。
func headroom(size, n int) (pct, more int, near bool) {
	if size <= 0 || n <= 0 {
		return 0, 0, false
	}
	pct = size * 100 / core.MaxObjectSize
	more = max(0, core.MaxObjectSize-size) * n / size
	return pct, more, size*5 >= core.MaxObjectSize*4
}

// 网关地址与 TLS 公钥指纹取自引导文件。引导文件里的信任根必须就是本管理端的信任根。
// 管理端不因此信任网关：网关转来的申请一律按设备签名与带外指纹核对。
func withGateway(ctx context.Context, c common, fn func(*admin.Admin, *control.Client) error) error {
	return withAdmin(ctx, c, func(a *admin.Admin) error {
		saved := filepath.Join(*c.dir, "gateway.json")
		src := saved
		if *c.bootstrap != "" {
			src = *c.bootstrap
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("需要网关引导文件（--bootstrap）：%w", err)
		}
		boot, err := core.ParseBootstrap(data)
		if err != nil {
			return err
		}
		if boot.Trust.Fingerprint() != a.Trust.Fingerprint() {
			return errors.New("引导文件属于另一个网络（信任根指纹不同）")
		}
		if src != saved {
			if err := os.WriteFile(saved, data, 0o600); err != nil {
				return err
			}
		}
		gw, err := control.NewClient(boot.GatewayURL, boot.GatewayPin)
		if err != nil {
			return err
		}
		return fn(a, gw)
	})
}

func cmdPending(ctx context.Context, c common) error {
	return withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
		items, err := gw.Pending(ctx, a)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			fmt.Println("没有等待批准的申请。")
		}
		for _, it := range items {
			rv, err := a.Inspect(it.Request, it.CandidateIP)
			if err != nil {
				fmt.Printf("%s\t（申请无效，建议拒绝：%s）\n", cleanLine(it.EnrollmentID), cleanLine(err.Error()))
				continue
			}
			fmt.Printf("编号 %s\n  名称 %s\n  候选地址 %s\n  指纹 %s\n", cleanLine(it.EnrollmentID), cleanLine(rv.Name), cleanLine(rv.CandidateIP), rv.Fingerprint)
		}
		if len(items) > 0 {
			fmt.Println("批准前，请与设备屏幕上显示的指纹逐位核对；指纹以设备一侧为准。")
		}
		// 设备在本机执行了退网（CL-06）：网关只记下了申请，身份仍然有效，直到这里撤销。
		leaves, err := gw.Leaves(ctx, a)
		if err != nil {
			return err
		}
		if len(leaves) == 0 {
			return nil
		}
		ds, err := a.Devices(ctx)
		if err != nil {
			return err
		}
		names := map[string]admin.Device{}
		for _, d := range ds {
			names[d.DeviceID] = d
		}
		fmt.Println("申请退网、等待撤销的设备：")
		for _, l := range leaves {
			d := names[l.DeviceID]
			fmt.Printf("  %s\t%s\t%s\t申请于 %s\n", d.Name, cleanLine(l.DeviceID), d.Fingerprint, time.Unix(l.RequestedAt, 0).Format("2006-01-02 15:04"))
		}
		fmt.Println("核对后撤销：qiao-admin revoke --device 设备编号。撤销后这台设备的身份失效，不能撤回；它要回来须重新入网。")
		return nil
	})
}

func cmdApprove(ctx context.Context, c common, id, fp string, life time.Duration) error {
	if id == "" || fp == "" {
		return cli.Usagef("需要 --id 与 --fingerprint（从设备屏幕带外读到的完整指纹）")
	}
	if err := checkLifetime(life); err != nil {
		return err
	}
	return withGateway(ctx, c, func(a *admin.Admin, gw *control.Client) error {
		a.CertLifetime = life
		items, err := gw.Pending(ctx, a)
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.EnrollmentID != id {
				continue
			}
			iss, err := a.Approve(ctx, it.Request, it.CandidateIP, fp)
			if err != nil {
				return err
			}
			if err := gw.Issue(ctx, a, control.IssuePayload{EnrollmentID: id, Binding: iss.Binding, CertPEM: string(iss.CertPEM), Name: iss.Name}); err != nil {
				return fmt.Errorf("已在登记簿登记，但交给网关失败（可原样重试）：%w", err)
			}
			out, _ := json.Marshal(map[string]string{"device_id": iss.DeviceID, "enrollment_id": id})
			fmt.Println(string(out))
			return nil
		}
		return fmt.Errorf("网关上没有编号为 %s 的待批申请", id)
	})
}

func showPolicy(ctx context.Context, a *admin.Admin) error {
	raw, err := a.CurrentPolicy(ctx)
	if err != nil {
		return err
	}
	if raw == nil {
		fmt.Println("还没有发布过策略：设备之间互相发现不了，也互相访问不了。")
		return nil
	}
	var p core.PolicySnapshot
	if err := core.Verify(raw, a.Trust.NetworkID, a.Trust.Resolver(), &p); err != nil {
		return err
	}
	fmt.Printf("策略第 %d 版，%d 条规则：\n", p.Version, len(p.Rules))
	for _, r := range p.Rules {
		fmt.Printf("  %s  %s → %s  %s  上限 %s  授权世代 %d\n", r.RuleID, control.DeviceText(r.SrcDeviceID), control.DeviceText(r.DstDeviceID), control.ScopeText(r.Proto, r.DstPort, true), maxText(r.MaxSeconds), r.GrantGeneration)
	}
	return nil
}

func maxText(sec uint64) string {
	if sec == 0 {
		return "永久"
	}
	return (time.Duration(sec) * time.Second).String()
}

// cmdSigner 是状态签名器的常驻模式（POL-05）。它只加载 freshness 密钥，不加载签发与策略密钥；
// 每一轮从登记簿读出当前三份对象、重新验签、提交并签发一份全网证明，交给网关转发。
// 网关不需要信任它的上传：每份对象自带签名，网关与设备各自验证。
// 读不到权威状态时不签——这就是“停止续租”，设备会在上一份证明的截止时间停止业务访问。
// errDiverged：网关拒收了签名器的状态，因为它见过序号更高的、或同一序号内容不同的一份（ADR 0020）。
var errDiverged = errors.New("网关已见过更新的或不同的状态（签发端可能从旧备份恢复）：运行 qiao-admin reconcile 核对")

// checkpointOpts 是签名器写独立检查点的设置。
type checkpointOpts struct {
	dir   string
	every time.Duration
	keep  int
}

// defaultSignerPoll 是签名器查看登记簿的默认间隔。中央撤销从受理到端点执行 P95 ≤5 秒（NFR-03），
// 这一段是其中等签名器发现变化的部分；查看只读三份对象算摘要，开销见 M3-A 第十二批交接。
// signerRetry 是一轮没有成功（网关不可达、库写不进、读不到登记簿）之后再试的间隔：每一轮都提交新序号、
// 重写最新提交记录，不随查看间隔加快。
const (
	defaultSignerPoll = 250 * time.Millisecond
	signerRetry       = 2 * time.Second
)

func cmdSigner(ctx context.Context, c common, life, every, pollEvery time.Duration, once bool, cp checkpointOpts) error {
	if cp.every < 0 || cp.keep <= 0 {
		return cli.Usagef("--checkpoint-every 不能为负，--checkpoint-keep 须大于 0")
	}
	if life <= 0 || life > freshness.DefaultMaxProofLifetime {
		return cli.Usagef("--lifetime 须在 0 与 %s 之间", freshness.DefaultMaxProofLifetime)
	}
	if every <= 0 {
		every = life / 3
	}
	if every >= life {
		return cli.Usagef("--interval 须小于 --lifetime，否则证明会在续签之前到期")
	}
	if pollEvery <= 0 || pollEvery > every {
		return cli.Usagef("--poll 须大于 0、不大于 --interval")
	}
	// 签名器不得与网关同机：网关被控时不应同时拿到签发新鲜度证明的能力（部署参数“状态签名器承载点”）。
	if _, err := os.Stat(filepath.Join(cli.DefaultGatewayDir, "gateway.json")); err == nil {
		return errors.New("本机装有网关（" + cli.DefaultGatewayDir + "）：状态签名器必须运行在网关以外的主机上")
	}
	secret, _, err := cli.Unlock(*c.dir, *c.unlockFile, false)
	if err != nil {
		return err
	}
	sg, err := admin.OpenSigner(ctx, *c.dir, secret, time.Now, freshness.DefaultMaxProofLifetime)
	if err != nil {
		return err
	}
	defer sg.Close()
	saved := filepath.Join(*c.dir, "gateway.json")
	src := saved
	if *c.bootstrap != "" {
		src = *c.bootstrap
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("需要网关引导文件（--bootstrap）：%w", err)
	}
	boot, err := core.ParseBootstrap(data)
	if err != nil {
		return err
	}
	if boot.Trust.Fingerprint() != sg.Trust.Fingerprint() {
		return errors.New("引导文件属于另一个网络（信任根指纹不同）")
	}
	gw, err := control.NewClient(boot.GatewayURL, boot.GatewayPin)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	lastCP := checkpoint.Latest(cp.dir)
	var latestSeq uint64
	var roundSeq uint64         // 最近一轮成功送达的证明序号
	var roundTook time.Duration // 最近一轮从开始签发到网关收下的用时
	round := func() error {
		start := time.Now()
		b, err := sg.Issue(ctx, life)
		if err != nil {
			return fmt.Errorf("未签发：%w", err)
		}
		if len(b.Missing) > 0 {
			// 这些设备当前策略版本没有视图：不给它们签证明，它们按已接受的状态执行到截止。
			// 登记簿下一次变化（批准、撤销、续证、签署策略）时管理端补签。
			log.Warn("有设备缺少策略视图，这一轮没有给它们签证明", "devices", strings.Join(b.Missing, ","))
		}
		// 每提交一组新状态，先把它写进独立盘上的最新提交记录，再发布：签发端从备份恢复后，
		// 它是证明“没有更新的状态”的最新确认记录（ADR 0020）。写不进就不发布。
		var p core.FreshnessProof
		if err := core.Verify(b.Proof, sg.Trust.NetworkID, sg.Trust.Resolver(), &p); err != nil {
			return fmt.Errorf("未发布：刚签的证明验不过：%w", err)
		}
		if p.Sequence != latestSeq {
			bad, err := checkpoint.CheckLatest(cp.dir, sg.Trust, p)
			if errors.Is(err, checkpoint.ErrAhead) {
				if herr := sg.Halt(ctx); herr != nil {
					log.Error("置恢复模式失败", "error", herr)
				}
				return fmt.Errorf("%w：%v", errDiverged, err)
			}
			if err != nil {
				// 记录在而读不出：不知道它是不是比本机新，这一轮不覆盖、不发布，修好独立盘后自动继续。
				return fmt.Errorf("未发布：%w", err)
			}
			if bad != "" {
				log.Warn("独立盘上原有的最新提交记录验不过（损坏，或属于别的网络、上一个信任世代），已改名留存，另写新的", "file", bad)
			}
			bindings, certs, names, err := sg.Devices(ctx)
			if err != nil {
				return fmt.Errorf("未发布：读不到设备绑定，最新提交记录没有写：%w", err)
			}
			f := checkpoint.File{Version: 1, Kind: checkpoint.KindLatest, NetworkID: sg.Trust.NetworkID, Generation: sg.Trust.Generation, CreatedAt: time.Now().Unix(),
				Proof: b.Proof, Policy: b.Policy, Membership: b.Membership, Revocation: b.Revocation, Bindings: bindings, Certs: certs, Names: names}
			if _, err := checkpoint.WriteLatest(cp.dir, &f); err != nil {
				return fmt.Errorf("未发布：最新提交记录写不进 %s：%w", cp.dir, err)
			}
			latestSeq = p.Sequence
		}
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		wantCP := cp.every > 0 && time.Since(lastCP) >= cp.every
		views := make([]control.StateView, 0, len(b.Views))
		for _, v := range b.Views {
			views = append(views, control.StateView{DeviceID: v.DeviceID, Proof: v.Proof, Policy: v.Policy})
		}
		res, err := gw.PushState(pctx, control.StateBundle{Proof: b.Proof, Policy: b.Policy, Membership: b.Membership, Revocation: b.Revocation, Views: views, AuditHeads: wantCP})
		if err != nil {
			var ae *control.APIError
			if errors.As(err, &ae) && (ae.Code == control.CodeRollback || ae.Code == control.CodeFork) {
				// 置恢复模式：批准、撤销、发布与签发同时停下，等 qiao-admin reconcile。
				if herr := sg.Halt(ctx); herr != nil {
					log.Error("置恢复模式失败", "error", herr)
				}
				return fmt.Errorf("%w：%s", errDiverged, ae.Message)
			}
			return fmt.Errorf("已签发，但交给网关失败：%w", err)
		}
		if wantCP && res.AuditHeads != nil {
			bindings, certs, names, err := sg.Devices(ctx)
			if err != nil {
				return fmt.Errorf("证明已送达，但读不到设备绑定，检查点没有写：%w", err)
			}
			f := checkpoint.File{Version: 1, NetworkID: sg.Trust.NetworkID, Generation: sg.Trust.Generation, CreatedAt: time.Now().Unix(),
				Proof: b.Proof, Policy: b.Policy, Membership: b.Membership, Revocation: b.Revocation, Bindings: bindings, AuditHeads: res.AuditHeads, Certs: certs, Names: names}
			p, err := checkpoint.Write(cp.dir, &f, cp.keep)
			if err != nil {
				return fmt.Errorf("证明已送达，但检查点没有写成：%w", err)
			}
			lastCP = time.Unix(f.CreatedAt, 0)
			log.Info("已写独立检查点", "file", p, "chains", len(res.AuditHeads))
		}
		roundSeq, roundTook = p.Sequence, time.Since(start)
		return nil
	}
	if once {
		return round()
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("状态签名器已启动", "network", sg.Trust.NetworkID, "lifetime", life.String(), "interval", every.String(), "poll", pollEvery.String())
	// 按周期续签；另外每隔 pollEvery 看一眼登记簿，状态变了（新策略、撤销）就立刻签发，不等周期。
	// 一轮没成功时，signerRetry 之内不再试，状态又变了也一样。
	poll := time.NewTicker(pollEvery)
	defer poll.Stop()
	sched := signerSchedule{every: every, retry: signerRetry}
	storageSick := false // 已记过“库写不进”：每两秒重试，只在开始与恢复时各记一行
	// step 看一眼登记簿，需要时签发一轮。只在应当停止签发时返回错误。
	step := func() error {
		if sched.waiting(time.Now()) {
			return nil
		}
		key, kerr := sg.StateKey(ctx)
		if kerr != nil {
			log.Warn("读不到登记簿：不签发", "error", kerr)
			sched.failed(time.Now())
			return nil
		}
		if !sched.due(time.Now(), key) {
			return nil
		}
		if err := round(); err != nil {
			if errors.Is(err, errDiverged) || errors.Is(err, admin.ErrRecovering) || errors.Is(err, admin.ErrSignerStale) {
				// 网关见过更新的或不同的状态：本机的权威状态可能是从旧备份恢复的。再签只会造出分叉，
				// 置恢复模式（批准、撤销、发布同时停下），停下等人核对。
				log.Error("停止签发", "error", err)
				return err
			}
			switch {
			case ctx.Err() != nil:
			case store.IsStorage(err):
				// 登记簿写不进（磁盘满、只读、读写出错）：提交序号落不了盘就不签，每两秒重试，恢复后自动继续。
				// 状态没变时续签不用写库（写入的内容与库里相同），所以只在状态变了而落不了盘时才到这里。
				if !storageSick {
					log.Error("签名器的库写不进：停止签发新证明，设备将在最近一份证明的截止时间停止业务；腾出空间或修复磁盘后自动继续", "error", err)
					storageSick = true
				}
			default:
				log.Warn("本轮证明没有送达", "error", err)
			}
			sched.failed(time.Now())
			if errors.Is(err, admin.ErrNoState) {
				// 还没有权威状态（新部署、尚未首次推送）：登记簿变化之前不必每个重试周期再签一轮、再告警一次。
				sched.lastOK = time.Now()
				sched.lastKey = key
			}
			return nil
		}
		if storageSick {
			log.Info("签名器的库已恢复：继续签发")
			storageSick = false
		}
		if key != sched.lastKey {
			log.Info("已为新的权威状态签发证明", "sequence", roundSeq, "took_ms", roundTook.Milliseconds())
		}
		sched.done(time.Now(), key)
		return nil
	}
	for {
		if err := step(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			log.Info("状态签名器停止：设备将在最近一份证明的截止时间停止业务访问")
			return nil
		case <-poll.C:
		}
	}
}

// signerSchedule 决定签名器这一次查看登记簿时要不要签发一轮：状态变了（摘要不同）或到了续签间隔就签；
// 一轮没成功之后 retry 之内不签。没成功时 lastOK 不变，所以到了重试时刻状态没变也会再签。
type signerSchedule struct {
	every, retry    time.Duration
	lastKey         string // 最近一轮成功签发时登记簿的摘要
	lastOK, retryAt time.Time
}

func (s *signerSchedule) waiting(now time.Time) bool { return now.Before(s.retryAt) }

func (s *signerSchedule) due(now time.Time, key string) bool {
	return key != s.lastKey || now.Sub(s.lastOK) >= s.every
}

func (s *signerSchedule) done(now time.Time, key string) { s.lastKey, s.lastOK = key, now }

func (s *signerSchedule) failed(now time.Time) { s.retryAt = now.Add(s.retry) }

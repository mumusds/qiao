// qiaoctl：端点命令行（OPS-02）。状态、自检，以及端口授权的申请、批准、拒绝与立即阻断（POL-02、POL-04）。
//
// 退出码稳定：0 正常；1 有检查未通过或操作失败；2 参数错误；3 入网等待批准；
// 5 当前 OS 账户无权限；6 申请已变化；7 本机服务未运行。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/doctor"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiaoctl"

const usage = `用法：qiaoctl <命令> [--dir 目录] [--socket 路径] [--json] [--non-interactive]

  status   显示本机入网状态与指纹
  peers    显示对端（名称、组网地址、指纹）与当前数据路径（直连 / 经自有网关中继 / 无可用路径）
  out      出口策略 · 我可访问谁：[--filter all|pending|allowed|ended]
  in       入口策略 · 谁可访问我：[--filter all|pending|allowed|ended]
  show     显示一条申请的卡片（双方名称、地址、完整指纹、方向、端口、时长、修订与摘要）：--id 编号
  request  申请访问另一台设备的端口
             --to 设备编号、组网地址或名称 --port 端口 [--proto tcp|udp] [--for 1h|8h|24h|permanent] [--draft]
             [--note 说明] 写给对方的一句话（至多 200 个字符），显示在对方的批准卡片上
             --port "*" 申请对方的全部 TCP 与 UDP 端口（须加引号；中央规则可以不允许）
             --submit 编号 提交草稿；--edit 编号 [--port --proto --for] 修改；--cancel 编号 取消
             --otp 附上目的设备的六位动态码（隐藏输入；--otp-file 从受限文件读）：对方启用了凭动态码批准时
             不必等人点接受，只限具体端口。主动断开用 --cancel，对方随即去掉这条规则
  approve  批准一条入站申请：--id 编号 [--for 1h|8h|24h|permanent]
             交互时先显示卡片并要求输入 yes；非交互须给 --expect 修订号:摘要
             --from-file 文件 从权限受限的文件导入事先批准的精确范围
  deny     拒绝一条待处理的入站申请：--id 编号 [--delete]
  withdraw 立即阻断一条已批准的入站访问：--id 编号 [--delete]（新旧连接立即停止，不依赖网关或对端）
  shorten  缩短一条已批准的入站访问：--id 编号 --for 1h|8h|24h（从现在起再放行多久；只能比现在的截止更早，
             到点新旧连接一起停止；要延长须由对方重新申请）
  delete   从列表删除一条已结束的记录：--id 编号 --direction in|out
  check    对一条已允许的出口做连接检查（区分服务未监听、无响应、路径不通）：--id 编号
  events   本机事件（新申请、异常、越权尝试）：[--follow]
  connections 本机连接日志（与各设备的隧道何时建立、何时断开；只在本机，不上传）：[--peer 对端] [--limit 条数]
  rules    显示与本机有关的规则、此刻是否放行及理由
  simulate 判定一次访问此刻能否通过：--direction out|in --peer 对端 --port 端口|"*" [--proto tcp|udp]
  doctor   自检：入网、密钥文件权限、隧道接口、出站保护、路由、网段冲突、网关可达、对外暴露
  audit    本机授权日志（申请、批准、拒绝、撤回、到期；含已签名上传的）：
             [--since 时间] [--until 时间] [--peer 对端] [--kind 种类] [--limit 条数]
             时间可写 2026-12-10、"2026-12-10 15:04" 或多久以前（30m、2h、7d）；种类如 grant.withdrawn，或 grant. 表示一类
           audit export --out 文件   签名导出（只含签名原文与公开材料）；连接日志不导出
           audit verify 文件 --trust-fingerprint 指纹（或 --bootstrap 引导文件）   离线验证导出文件，不需要本机服务
  diag     诊断包：先预览，抹去并扫描秘密，确认后写到你给的目录：[--out 目录] [--yes] [--log 日志文件] [--lines 行数]
  export-state 导出本机持有的签名状态，供签发端从备份恢复后核对：--out 文件（只含签名对象，不含密钥）

授权相关命令经本机服务 qiaod 的受限接口执行：查看需属于 qiao 组，操作需属于 qiao-operator 组或为 root。
退出码：0 成功；1 失败；2 参数错误；3 入网待批准；5 当前账户无权限；6 申请已变化，请重新查看；7 本机服务未运行。
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(program+" "+cmd, flag.ExitOnError)
	dir := fs.String("dir", cli.DefaultClientDir, "端点状态目录")
	tun := fs.String("tun", cli.DefaultTun, "隧道接口名")
	asJSON := fs.Bool("json", false, "输出 JSON")
	socket := fs.String("socket", "", "qiaod 本机接口的套接字路径")
	client := func() *ipc.Client { return ipc.NewClient(ipc.SocketFor(*dir, cli.DefaultClientDir, *socket)) }
	switch cmd {
	case "--version", "version":
		fmt.Println(version.String(program))
	case "status":
		fs.Parse(os.Args[2:])
		st, err := endpoint.LoadState(*dir)
		if err != nil {
			cli.Die(program, cli.ExitFailed, fmt.Errorf("本机尚未入网：%w", err))
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(st)
		} else {
			fmt.Printf("阶段：%s\n名称：%s\n组网地址：%s\n设备编号：%s\n本机指纹：%s\n", phaseText(st.Phase), st.Name, dash(st.VirtualIP), dash(st.DeviceID), st.Fingerprint)
		}
		if st.Phase == endpoint.PhasePending {
			os.Exit(cli.ExitPending)
		}
		if st.Phase != endpoint.PhaseEnrolled {
			os.Exit(cli.ExitFailed)
		}
	case "doctor":
		meshOnly := fs.String("mesh-only", "", "声明仅组网可达的本机 TCP 端口，逗号分隔；它们在其他接口也可达时自检不通过")
		warn := fs.Duration("cert-warn-before", doctor.DefaultCertWarnBefore, "隧道证书剩余有效期不足这么久时提示续证")
		fs.Parse(os.Args[2:])
		var ports []uint16
		for _, f := range strings.Split(*meshOnly, ",") {
			if f = strings.TrimSpace(f); f == "" {
				continue
			}
			p, err := strconv.ParseUint(f, 10, 16)
			if err != nil || p == 0 {
				cli.Die(program, cli.ExitUsage, fmt.Errorf("--mesh-only 须为逗号分隔的端口号：%q", f))
			}
			ports = append(ports, uint16(p))
		}
		r := doctor.Run(context.Background(), doctor.Options{Dir: *dir, Socket: *socket, Tun: *tun, Now: time.Now(), MeshOnly: ports, CertWarnBefore: *warn})
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(r)
		} else if sty := cli.StyleFor(os.Stdout); sty.On {
			doctorTTY(os.Stdout, sty, r)
		} else {
			mark := map[doctor.Status]string{doctor.Pass: "通过", doctor.Fail: "未通过", doctor.Skip: "未检查"}
			for _, c := range r.Checks {
				fmt.Printf("[%s] %s：%s\n", mark[c.Status], c.ID, c.Detail)
				if c.Fix != "" && c.Status != doctor.Pass {
					fmt.Printf("        处理：%s\n", c.Fix)
				}
			}
		}
		if !r.OK {
			os.Exit(cli.ExitFailed)
		}
	case "peers":
		fs.Parse(os.Args[2:])
		st, err := client().Status(context.Background())
		if err != nil {
			cli.Die(program, exitFor(err), err)
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		if sty := cli.StyleFor(os.Stdout); sty.On {
			peersTTY(os.Stdout, sty, st, time.Now())
			return
		}
		fmt.Printf("本机：%s　指纹 %s\n", nameOf(st.Self.Name, st.Self.IP, st.Self.DeviceID), core.ShortFingerprint(st.Self.Fingerprint))
		fmt.Printf("网关隧道：%s（本机观察）　策略版本：%d\n", map[string]string{"connected": "已连接", "unreachable": "不通"}[st.Gateway], st.PolicyVersion)
		for _, p := range st.Peers {
			line := fmt.Sprintf("%s\t%s\t指纹 %s", nameOf(p.Name, p.IP, p.DeviceID), p.DeviceID, core.ShortFingerprint(p.Fingerprint))
			if p.Related {
				line += fmt.Sprintf("\t%s（%s）", pathText[p.Path], pathSince(p))
				if p.Path == "none" && p.Reason != "" {
					line += "：" + p.Reason
					if r := ipc.RetryText(p); r != "" {
						line += "，" + r
					}
				}
			} else {
				line += "\t（成员目录；与本机之间没有中央规则）"
			}
			if p.Online != "" {
				line += fmt.Sprintf("\t%s（网关上报于 %s）", map[string]string{"online": "在线", "stale": "状态陈旧", "unknown": "未知"}[p.Online], time.Unix(p.OnlineAt, 0).Local().Format("15:04:05"))
			}
			fmt.Println(line)
		}
		if len(st.Peers) == 0 {
			fmt.Println("没有对端：策略里没有涉及本机的规则。")
		}
		if st.ProofValidUntil == 0 || st.ProofProblem != "" {
			fmt.Printf("中央状态证明不可用：%s。业务访问全部暂停。\n", dash(st.ProofProblem))
		}
		now := time.Now()
		if st.Control == ipc.ControlOffline {
			line := "控制面离线（本机观察，最后同步 " + time.Unix(st.LastSyncOK, 0).Local().Format("15:04:05") + "）"
			if st.LastSyncOK == 0 {
				line = "控制面离线（本机观察，从未同步）"
			}
			if t := ipc.SafeDeadline(st, now); t != "" {
				line += "。" + t
			}
			fmt.Println(line + "。")
		}
		if st.Signer == ipc.SignerLate {
			fmt.Println(ipc.SignerLateText(st, now) + "。")
		}
		if st.Relay == ipc.RelayOff {
			fmt.Println("网关没有开启中继：直连不通的对端没有可用数据路径。")
		}
		if st.NoDataPath {
			fmt.Printf("%s。处理：%s\n", ipc.NoDataPathText, ipc.NoDataPathFix)
		}
		switch st.Storage {
		case ipc.StorageGateway:
			line := ipc.StorageGatewayText
			if t := ipc.SafeDeadline(st, now); t != "" {
				line += "。" + t
			}
			fmt.Printf("%s。处理：%s\n", line, ipc.StorageGatewayFix)
		case ipc.StorageLocal:
			fmt.Printf("%s。处理：%s\n", ipc.StorageLocalText, ipc.StorageLocalFix)
		}
		if text, fix := ipc.AuditText(st); text != "" {
			fmt.Printf("%s。处理：%s\n", text, fix)
		}
		if st.Halt != "" {
			fmt.Printf("业务访问全部暂停：%s。\n", st.Halt)
		}
		if st.Conflict != "" {
			fmt.Printf("组网网段冲突：%s。%s。处理：%s\n", st.Conflict, ipc.ConflictText, ipc.ConflictFix)
		}
		if st.PendingIn > 0 {
			fmt.Printf("有 %d 条访问申请待本机处理（qiaoctl in --filter pending）\n", st.PendingIn)
		}
	case "request", "out", "inbox", "in", "show", "approve", "deny", "withdraw", "shorten", "delete", "check", "events", "connections", "rules", "simulate":
		if err := grantCmd(cmd, fs, client, asJSON); err != nil {
			cli.Die(program, exitFor(err), err)
		}
	case "audit":
		if err := auditCmd(fs, client, asJSON); err != nil {
			cli.Die(program, exitFor(err), err)
		}
	case "diag":
		if err := diagCmd(fs, dir, socket, tun, client); err != nil {
			cli.Die(program, exitFor(err), err)
		}
	case "export-state":
		out := fs.String("out", "", "写入的新文件")
		fs.Parse(os.Args[2:])
		if err := exportState(*dir, *out); err != nil {
			code := cli.ExitFailed
			if errors.Is(err, os.ErrPermission) {
				code = cli.ExitForbidden
			}
			cli.Die(program, code, err)
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
}

// exportState 写出本机持有的签名状态（T10、ADR 0020）。状态目录仅 root 可读，所以须以 root 运行。
func exportState(dir, out string) error {
	if out == "" {
		return errors.New("需要 --out")
	}
	boot, err := endpoint.LoadBootstrap(dir)
	if err != nil {
		return fmt.Errorf("本机尚未入网：%w", err)
	}
	f, err := endpoint.ExportState(dir, &boot.Trust, time.Now())
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	w, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		w.Close()
		os.Remove(out)
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	fmt.Printf("已导出到 %s\n", out)
	if b, err := checkpoint.VerifyBundle(&boot.Trust, f.Proof, f.Policy, f.Membership, f.Revocation); err == nil {
		fmt.Printf("  状态序号  %d（签发于 %s）\n", b.Proof.Sequence, time.Unix(b.Proof.IssuedAt, 0).Format("2006-01-02 15:04:05"))
		fmt.Printf("  版本      策略 %d　成员 %d　撤销 %d\n", b.Policy.Version, b.Membership.Version, b.Revocation.Version)
	} else {
		fmt.Println("  状态      本机没有可用的状态证明，只导出了设备绑定")
	}
	fmt.Printf("  设备绑定  %d 份\n", len(f.Bindings))
	fmt.Println("文件只含签名对象，不含密钥。交给签发端：qiao-admin reconcile --evidence 文件")
	return nil
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func phaseText(p endpoint.Phase) string {
	switch p {
	case endpoint.PhasePending:
		return "已提交申请，等待签发端批准"
	case endpoint.PhaseEnrolled:
		return "已注册待激活"
	case endpoint.PhaseRejected:
		return "申请被拒绝"
	}
	return "尚未入网"
}

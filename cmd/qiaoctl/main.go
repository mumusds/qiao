// qiaoctl：端点命令行（OPS-02）。状态、自检，以及端口授权的申请、批准、拒绝与立即阻断（POL-02、POL-04）。
//
// 退出码稳定：0 正常；1 有检查未通过或操作失败；2 参数错误；3 入网等待批准。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/doctor"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiaoctl"

const usage = `用法：qiaoctl <命令> [--dir 目录] [--tun 接口] [--json]

  status   显示本机入网状态与指纹
  peers    显示有规则的对端与当前数据路径（直连 / 经自有网关中继 / 无可用路径）
  request  出口：申请访问另一台设备的端口
             --to 设备编号或组网地址 --port 端口 [--proto tcp|udp] [--for 1h|8h|24h|permanent] [--draft]
             --submit 编号 提交草稿；--edit 编号 [--port --proto --for] 修改；--cancel 编号 取消；不带参数时列出
  inbox    入口：列出别的设备对本机的访问申请与现状
  approve  批准一条入站申请：--id 编号 [--for 1h|8h|24h|permanent]（实际时长取申请、所选、中央上限中最短的）
  deny     拒绝一条待处理的入站申请：--id 编号
  withdraw 立即阻断一条已批准的入站访问：--id 编号（新旧连接立即停止，不依赖网关或对端）
  rules    显示与本机有关的规则、此刻是否放行及理由
  simulate 判定一次访问此刻能否通过：--direction out|in --peer 设备编号或组网地址 --port 端口 [--proto tcp|udp]
  doctor   自检：入网、密钥文件权限、隧道接口、出站保护、路由、网段冲突、网关可达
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
		fs.Parse(os.Args[2:])
		r := doctor.Run(context.Background(), doctor.Options{Dir: *dir, Tun: *tun, Now: time.Now()})
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(r)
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
		st, err := endpoint.LoadStatus(*dir)
		if err != nil {
			cli.Die(program, cli.ExitFailed, fmt.Errorf("读不到 qiaod 的状态（服务未运行？）：%w", err))
		}
		stale := time.Since(time.Unix(st.UpdatedAt, 0)) > endpoint.StatusFreshFor
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(st)
		} else {
			pathText := map[string]string{"direct": "直连", "relay": "经自有网关中继", "none": "没有可用数据路径"}
			fmt.Printf("网关隧道：%s　策略版本：%d\n", map[string]string{"connected": "已连接", "unreachable": "不通"}[st.Gateway], st.PolicyVersion)
			for _, p := range st.Peers {
				fmt.Printf("%s\t%s\t%s\n", p.IP, p.DeviceID, pathText[p.Path])
			}
			if len(st.Peers) == 0 {
				fmt.Println("没有对端：策略里没有涉及本机的规则。")
			}
			if st.ProofValidUntil == 0 || st.ProofProblem != "" {
				fmt.Printf("中央状态证明不可用：%s。业务访问全部暂停。\n", dash(st.ProofProblem))
			}
			for _, r := range st.Inbound {
				if r.State == "pending" {
					fmt.Printf("待本机处理：%s 申请访问本机 %s/%d（qiaoctl inbox）\n", r.PeerName, r.Proto, r.Port)
				}
			}
			if stale {
				fmt.Println("注意：以上状态已超过 30 秒未更新，qiaod 可能没有运行。")
			}
		}
		if stale {
			os.Exit(cli.ExitFailed)
		}
	case "request", "inbox", "approve", "deny", "withdraw", "rules", "simulate":
		if err := grantCmd(cmd, fs, dir, asJSON); err != nil {
			cli.Die(program, cli.ExitFailed, err)
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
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

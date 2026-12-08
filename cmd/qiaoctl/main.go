// qiaoctl：端点命令行（OPS-02）。本里程碑提供 status 与 doctor。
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

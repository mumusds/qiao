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
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
  allow    在本机同意一条入站访问：--from 设备编号 --proto tcp|udp --port 端口；
           --remove 撤回；不带参数时列出。中央策略允许且本机同意，入站才生效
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
			for _, r := range st.Pending {
				fmt.Printf("待本机同意：%s 访问本机 %s/%d（qiaoctl allow）\n", r.Peer, r.Proto, r.Port)
			}
			if stale {
				fmt.Println("注意：以上状态已超过 30 秒未更新，qiaod 可能没有运行。")
			}
		}
		if stale {
			os.Exit(cli.ExitFailed)
		}
	case "allow":
		from := fs.String("from", "", "对端设备编号")
		proto := fs.String("proto", "tcp", "tcp 或 udp")
		port := fs.Int("port", 0, "本机端口")
		remove := fs.Bool("remove", false, "撤回这条同意")
		fs.Parse(os.Args[2:])
		if err := allow(*dir, *from, *proto, *port, *remove); err != nil {
			cli.Die(program, cli.ExitFailed, err)
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
}

// allow 维护本机允许清单，并通知 qiaod 立即重算规则。需要对状态目录有写权限（root）。
func allow(dir, from, proto string, port int, remove bool) error {
	a, err := endpoint.LoadLocalAllow(dir)
	if err != nil {
		return err
	}
	if from == "" {
		for _, e := range a.Allow {
			fmt.Printf("%s\t%s/%d\n", e.From, e.Proto, e.Port)
		}
		return nil
	}
	if (proto != "tcp" && proto != "udp") || port < 1 || port > 65535 {
		return fmt.Errorf("协议须为 tcp 或 udp，端口须在 1～65535")
	}
	entry := endpoint.LocalAllowEntry{From: from, Proto: proto, Port: uint16(port)}
	kept := a.Allow[:0]
	for _, e := range a.Allow {
		if e != entry {
			kept = append(kept, e)
		}
	}
	a.Allow = kept
	if !remove {
		a.Allow = append(a.Allow, entry)
	}
	if err := endpoint.SaveLocalAllow(dir, a); err != nil {
		return err
	}
	if data, err := os.ReadFile(filepath.Join(dir, "qiaod.pid")); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 1 {
			syscall.Kill(pid, syscall.SIGHUP)
		}
	}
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

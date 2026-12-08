package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/grants"
)

// 授权相关的命令不持有密钥：读状态用 qiaod 写出的状态文件；改状态时把操作写进授权库的意图表，
// 通知 qiaod，由它用本机授权密钥执行并写回结果。写得进状态目录（root）即本机管理员。
// M1-D 的本机受限接口到位后，这条通路由它取代。

var durations = map[string]uint64{"1h": 3600, "8h": 8 * 3600, "24h": 24 * 3600, "permanent": 0}

func parseFor(s string) (uint64, error) {
	v, ok := durations[s]
	if !ok {
		return 0, errors.New("--for 须为 1h、8h、24h 或 permanent")
	}
	return v, nil
}

func forText(sec uint64) string {
	for k, v := range durations {
		if v == sec {
			return k
		}
	}
	return fmt.Sprintf("%ds", sec)
}

var stateText = map[string]string{
	grants.StDraft: "草稿", grants.StRequested: "已申请，等对端批准", grants.StAllowed: "已允许",
	grants.StPending: "待本机处理", grants.StApproved: "已批准", grants.StDenied: "已拒绝",
	grants.StWithdrawn: "已撤回", grants.StCancelled: "已取消", grants.StExpired: "已过期",
}

// submit 提交一个本机操作并等 qiaod 的执行结果。
func submit(dir, kind string, args map[string]any) (string, error) {
	ctx := context.Background()
	pidData, err := os.ReadFile(filepath.Join(dir, "qiaod.pid"))
	if err != nil {
		return "", errors.New("qiaod 没有运行：授权操作需要它来签名和执行")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidData)))
	if err != nil || pid <= 1 {
		return "", errors.New("qiaod 的进程号文件不对")
	}
	book, err := grants.Open(ctx, filepath.Join(dir, "grants.db"), nil, time.Now)
	if err != nil {
		return "", fmt.Errorf("打不开授权库（需要 root）：%w", err)
	}
	defer book.Close()
	enc, _ := json.Marshal(args)
	id, err := book.AddIntent(ctx, kind, string(enc))
	if err != nil {
		return "", err
	}
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
		return "", fmt.Errorf("通知 qiaod 失败：%w", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		it, err := book.IntentResult(ctx, id)
		if err != nil {
			return "", err
		}
		switch it.Status {
		case "done":
			return it.Result, nil
		case "failed":
			return "", errors.New(it.Result)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return "", errors.New("qiaod 在 15 秒内没有给出结果；操作仍在队列里，请用 qiaoctl rules 查看实际状态")
}

func loadFresh(dir string) (*endpoint.Status, error) {
	st, err := endpoint.LoadStatus(dir)
	if err != nil {
		return nil, fmt.Errorf("读不到 qiaod 的状态（服务未运行？）：%w", err)
	}
	if time.Since(time.Unix(st.UpdatedAt, 0)) > endpoint.StatusFreshFor {
		return nil, errors.New("qiaod 的状态已超过 30 秒未更新：服务可能没有运行，此时本机不放行任何访问")
	}
	return st, nil
}

func until(r endpoint.GrantRow) string {
	switch {
	case r.NotBefore == 0:
		return "—"
	case r.NotAfter == 0:
		return "永久（仍受证书与中央状态截止约束）"
	}
	return time.Unix(r.NotAfter, 0).Format(time.RFC3339)
}

func printRows(title string, rows []endpoint.GrantRow, arrow string) {
	fmt.Println(title)
	if len(rows) == 0 {
		fmt.Println("  （无）")
	}
	for _, r := range rows {
		mark := "✗"
		if r.Effective {
			mark = "✓"
		}
		fmt.Printf("  %s %s  %s %s %s/%d  %s  申请时长 %s  截止 %s", mark, r.RequestID, arrow, dashStr(r.PeerName, r.Peer), r.Proto, r.Port, stateText[r.State], forText(r.Seconds), until(r))
		if !r.Effective && r.Reason != "" {
			fmt.Printf("  ← %s", r.Reason)
		}
		fmt.Println()
	}
}

func dashStr(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

func grantCmd(cmd string, fs *flag.FlagSet, dir *string, asJSON *bool) error {
	id := fs.String("id", "", "申请编号")
	dur := fs.String("for", "", "时长：1h、8h、24h 或 permanent")
	proto := fs.String("proto", "tcp", "tcp 或 udp")
	port := fs.Int("port", 0, "端口")
	var to, subm, edit, cancel, direction, peer *string
	var draft *bool
	switch cmd {
	case "request":
		to = fs.String("to", "", "目的设备编号或组网地址")
		draft = fs.Bool("draft", false, "只建草稿，不发出")
		subm = fs.String("submit", "", "提交这条草稿")
		edit = fs.String("edit", "", "修改这条申请（已发出的会作为新修订重新提交，原批准作废）")
		cancel = fs.String("cancel", "", "取消这条申请")
	case "simulate":
		direction = fs.String("direction", "out", "out：本机访问对端；in：对端访问本机")
		peer = fs.String("peer", "", "对端设备编号或组网地址")
	}
	fs.Parse(os.Args[2:])
	seconds := uint64(grants.DefaultSeconds)
	if *dur != "" {
		var err error
		if seconds, err = parseFor(*dur); err != nil {
			return err
		}
	}
	done := func(res string, err error) error {
		if err != nil {
			return err
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(map[string]string{"request_id": res})
		} else {
			fmt.Printf("已完成：%s\n", res)
		}
		return nil
	}
	switch cmd {
	case "request":
		switch {
		case *subm != "":
			return done(submit(*dir, "submit", map[string]any{"id": *subm}))
		case *cancel != "":
			return done(submit(*dir, "cancel", map[string]any{"id": *cancel}))
		case *edit != "":
			return done(submit(*dir, "edit", map[string]any{"id": *edit, "proto": *proto, "port": *port, "seconds": seconds}))
		case *to != "":
			kind := "request"
			if *draft {
				kind = "draft"
			}
			return done(submit(*dir, kind, map[string]any{"peer": *to, "proto": *proto, "port": *port, "seconds": seconds}))
		}
		st, err := loadFresh(*dir)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(st.Outbound)
		}
		printRows("出口（本机访问别人）：", st.Outbound, "→")
	case "inbox":
		st, err := loadFresh(*dir)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(st.Inbound)
		}
		printRows("入口（别人访问本机）：", st.Inbound, "←")
	case "approve":
		if *id == "" {
			return errors.New("需要 --id")
		}
		if *dur == "" {
			seconds = 3600 // 批准默认取最短的一档；要更长须明确选择
		}
		return done(submit(*dir, "approve", map[string]any{"id": *id, "seconds": seconds}))
	case "deny", "withdraw":
		if *id == "" {
			return errors.New("需要 --id")
		}
		return done(submit(*dir, cmd, map[string]any{"id": *id}))
	case "rules":
		st, err := loadFresh(*dir)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"policy_version": st.PolicyVersion, "proof_valid_until": st.ProofValidUntil,
				"proof_problem": st.ProofProblem, "unfinished": st.Unfinished, "outbound": st.Outbound, "inbound": st.Inbound})
		}
		fmt.Printf("策略版本 %d；", st.PolicyVersion)
		if st.ProofValidUntil == 0 || st.ProofProblem != "" {
			fmt.Printf("中央状态证明不可用（%s）：业务访问全部暂停。\n", st.ProofProblem)
		} else {
			fmt.Printf("中央状态证明有效至 %s。\n", time.Unix(st.ProofValidUntil, 0).Format(time.RFC3339))
		}
		if st.Unfinished != "" {
			fmt.Printf("未完成：%s（相关范围保持阻断）\n", st.Unfinished)
		}
		printRows("出口（本机访问别人）：", st.Outbound, "→")
		printRows("入口（别人访问本机）：", st.Inbound, "←")
		fmt.Println("✓ 表示此刻放行。只显示与本机有关的规则；实际能否连通还取决于对端一侧。")
	case "simulate":
		// 与真实判定用的是同一份结果：qiaod 对每一行调用同一个判定函数并写进状态文件（X05）。
		st, err := loadFresh(*dir)
		if err != nil {
			return err
		}
		rows := st.Outbound
		if *direction == "in" {
			rows = st.Inbound
		} else if *direction != "out" {
			return errors.New("--direction 须为 out 或 in")
		}
		res := map[string]any{"allowed": false, "reason": "没有对应的申请记录（先由来源端 qiaoctl request）"}
		for _, r := range rows {
			if (r.Peer == *peer || r.PeerName == *peer) && r.Proto == *proto && int(r.Port) == *port {
				res = map[string]any{"allowed": r.Effective, "reason": r.Reason, "request_id": r.RequestID, "state": r.State}
				if r.Effective {
					break
				}
			}
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(res)
		} else if res["allowed"] == true {
			fmt.Println("放行（本机一侧）。")
		} else {
			fmt.Printf("不放行：%s\n", res["reason"])
		}
		if res["allowed"] != true {
			os.Exit(1)
		}
	}
	return nil
}

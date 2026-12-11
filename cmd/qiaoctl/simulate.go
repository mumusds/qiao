package main

import (
	"fmt"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/ipc"
)

// simResult 是 qiaoctl simulate 的结果（X05、POL-06）。放行与否、理由取自 qiaod 用真实判定函数（JudgeIn、JudgeOut）
// 算出的那一行；另标明判定时刻、所依据的策略版本与状态证明，以及本机看不到、不在判定里的对端状态。
type simResult struct {
	Allowed         bool     `json:"allowed"`
	Reason          string   `json:"reason"`
	RequestID       string   `json:"request_id,omitempty"`
	State           string   `json:"state,omitempty"`
	Stage           string   `json:"stage,omitempty"`
	JudgedAt        int64    `json:"judged_at"`
	PolicyVersion   uint64   `json:"policy_version"`
	ProofSequence   uint64   `json:"proof_sequence"`
	ProofValidUntil int64    `json:"proof_valid_until"`
	ProofProblem    string   `json:"proof_problem,omitempty"`
	Unknown         []string `json:"unknown"`
}

// 本机看不到的对端状态。模拟只说本机这一侧；访问能否真的走通还取决于这些。
var simUnknown = map[string][]string{
	"out": {
		"对端此刻是否在线、能否连通（本机只有观察，见 qiaoctl peers）",
		"对端本机的授权表：对端可能已经撤回，通知还没送到本机",
		"对端的状态证明与设备证书此刻是否有效",
		"对端的服务是否在运行（见 qiaoctl check）",
	},
	"in": {
		"对端此刻是否在线、能否连通（本机只有观察，见 qiaoctl peers）",
		"对端本机的出口一侧：对端是否已取消申请、是否已收到本机的批准回执",
		"对端的状态证明与设备证书此刻是否有效",
	},
}

// simulate 在 qiaod 给出的状态里找对应的那一行。同一对端、同一范围有多行时，有一行放行就算放行。
func simulate(st *ipc.Status, direction, peer, proto string, port int) (simResult, error) {
	rows := st.Outbound
	switch direction {
	case "out":
	case "in":
		rows = st.Inbound
	default:
		return simResult{}, usageErr("--direction 须为 out 或 in")
	}
	res := simResult{Reason: "没有对应的申请记录（先由来源端 qiaoctl request）"}
	if direction == "in" {
		res.Reason = "没有对应的申请记录（待对端 qiaoctl request）"
	}
	for _, r := range rows {
		if (r.Peer == peer || r.PeerIP == peer || (r.PeerName != "" && r.PeerName == peer)) && r.Proto == proto && int(r.Port) == port {
			res.Allowed, res.Reason, res.RequestID, res.State, res.Stage = r.Effective, r.Reason, r.RequestID, r.State, r.Stage
			if r.Effective {
				break
			}
		}
	}
	res.JudgedAt, res.PolicyVersion = st.UpdatedAt, st.PolicyVersion
	res.ProofSequence, res.ProofValidUntil, res.ProofProblem = st.ProofSequence, st.ProofValidUntil, st.ProofProblem
	res.Unknown = simUnknown[direction]
	return res, nil
}

func printSim(res simResult) {
	if res.Allowed {
		fmt.Println("放行（本机一侧）。")
	} else {
		fmt.Printf("不放行：%s\n", res.Reason)
	}
	when := func(t int64) string { return time.Unix(t, 0).Local().Format("2006-01-02 15:04:05 MST") }
	fmt.Printf("判定时刻 %s（本机时钟）；依据策略第 %d 版；", when(res.JudgedAt), res.PolicyVersion)
	if res.ProofValidUntil == 0 || res.ProofProblem != "" {
		fmt.Printf("中央状态证明不可用（%s）。\n", res.ProofProblem)
	} else {
		fmt.Printf("中央状态证明序号 %d，有效至 %s。\n", res.ProofSequence, when(res.ProofValidUntil))
	}
	fmt.Println("本机看不到、不在这次判定里的：")
	for _, u := range res.Unknown {
		fmt.Printf("  · %s\n", u)
	}
}

// printCentralRules 列出本机策略视图里的中央规则（POL-06）。设备用本机已知的名称与地址显示。
func printCentralRules(st *ipc.Status) {
	fmt.Printf("中央策略 · 与本机有关的规则（第 %d 版，%d 条；可以申请、可以批准什么，放行还要两端同意）\n", st.PolicyVersion, len(st.CentralRules))
	if len(st.CentralRules) == 0 {
		fmt.Println("  （无）")
		return
	}
	who := func(id string) string {
		switch id {
		case core.AnyDevice:
			return control.DeviceText(id)
		case st.Self.DeviceID:
			return "本机"
		}
		for _, p := range st.Peers {
			if p.DeviceID == id {
				return nameOf(p.Name, p.IP, id)
			}
		}
		return id
	}
	for _, r := range st.CentralRules {
		limit := "可永久"
		if r.MaxSeconds != 0 {
			limit = "单次至多 " + control.DurationText(time.Duration(r.MaxSeconds)*time.Second)
		}
		fmt.Printf("  %s  %s → %s  %s  %s\n", r.RuleID, who(r.Src), who(r.Dst), control.ScopeText(r.Proto, r.Port, true), limit)
	}
}

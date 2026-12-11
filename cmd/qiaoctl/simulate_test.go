package main

import (
	"errors"
	"reflect"
	"testing"

	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/ipc"
)

// TestSimulate：模拟结果取自 qiaod 用真实判定函数算好的那一行，并标明时刻、版本、证明与本机看不到的对端状态（X05）。
func TestSimulate(t *testing.T) {
	row := func(id, peer, ip, name string, port uint16, ok bool, why string) ipc.Row {
		return ipc.Row{Row: grants.Row{RequestID: id, Peer: peer, Proto: "tcp", Port: port, State: grants.StAllowed},
			PeerIP: ip, PeerName: name, Effective: ok, Reason: why, Stage: ipc.StageAllowed}
	}
	st := &ipc.Status{UpdatedAt: 1_800_000_000, PolicyVersion: 7, ProofSequence: 42, ProofValidUntil: 1_800_000_900,
		Outbound: []ipc.Row{
			row("q-1", "dev-b", "10.77.0.3", "乙", 22, false, "尚未与对端核对最新决定"),
			row("q-2", "dev-b", "10.77.0.3", "乙", 22, true, ""),
			row("q-3", "dev-b", "10.77.0.3", "乙", 80, false, "批准已到期"),
		},
		Inbound: []ipc.Row{row("q-4", "dev-c", "10.77.0.4", "", 443, false, "等待本机批准")},
	}
	cases := []struct {
		name, dir, peer string
		port            int
		allowed         bool
		id, reason      string
	}{
		{"同一范围有一行放行就放行（按名称）", "out", "乙", 22, true, "q-2", ""},
		{"按组网地址", "out", "10.77.0.3", 80, false, "q-3", "批准已到期"},
		{"按设备编号、入口", "in", "dev-c", 443, false, "q-4", "等待本机批准"},
		{"没有记录的出口", "out", "乙", 23, false, "", "没有对应的申请记录（先由来源端 qiaoctl request）"},
		{"没有记录的入口", "in", "乙", 22, false, "", "没有对应的申请记录（待对端 qiaoctl request）"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := simulate(st, c.dir, c.peer, "tcp", c.port)
			if err != nil {
				t.Fatal(err)
			}
			if res.Allowed != c.allowed || res.RequestID != c.id || res.Reason != c.reason {
				t.Fatalf("得到 %+v", res)
			}
			if res.JudgedAt != st.UpdatedAt || res.PolicyVersion != 7 || res.ProofSequence != 42 || res.ProofValidUntil != st.ProofValidUntil {
				t.Errorf("没有标明判定时刻、版本与证明: %+v", res)
			}
			if !reflect.DeepEqual(res.Unknown, simUnknown[c.dir]) || len(res.Unknown) == 0 {
				t.Errorf("没有列出本机看不到的对端状态: %v", res.Unknown)
			}
		})
	}
	if _, err := simulate(st, "sideways", "乙", "tcp", 22); !errors.As(err, new(usageError)) {
		t.Errorf("错误的方向: %v", err)
	}
}

package grants

import (
	"fmt"
	"strings"
	"testing"
)

// 规格“本次设计复核的验证范围”（L448）的离散模型，直接驱动两本账（dev/08 第 1 节“模型穷举”）。
//
// 初态：A 已提交单条申请并送达 B。七个事件：
//
//	allow    B 允许（批准并生效，回执签出、还在路上）
//	withdraw B 撤回
//	rcpt     首份允许回执到 A
//	dup      重复允许回执到 A（同一份原文再到一次）
//	notice   撤回回执（B 的撤回决定）到 A
//	cancel   A 取消（取消送往 B 的那一程不在模型里，B 不知道）
//	restart  A 从持久状态重启
//
// 约束：B 先允许再撤回；回执在对应的决定之后到达；重复件排在首件之后；其余顺序任意。
// 共 252 种顺序、1,764 个事件后的状态。每一步核对：
//   - 正常放行条件：B 的入口放行 ⇔ 已允许且未撤回；A 的出口放行 ⇔ 已收到允许回执、还不知道撤回、没有取消，
//     且本次运行里已与 B 核对过（重启清空核对标记，未经请求的重复回执不算核对，POL-04：重新连上后先同步对端的最新决定）；
//   - A 的绿勾 ⇔ 出口行是“已允许”（已收到允许回执、还不知道撤回、没有取消），重启不改变；
//   - A 取消或 B 撤回之后，两端同时放行（交付条件）不成立；
//   - A 已知撤回之后，旧回执（首件或重复件）不能再点亮绿勾（出口行不是“已允许”）；
//   - 重启前后同样成立（状态从库里恢复）。
// 模型里也会出现“B 已撤回、A 尚未获知”的状态（A 仍显示已允许），这对应 UX-04 的“最近确认”，单独计数。
// 不模拟时钟、丢包、磁盘故障与主机失陷；签名都有效。

var modelEvents = []string{"allow", "withdraw", "rcpt", "dup", "notice", "cancel", "restart"}

// modelBefore[x] 是必须排在 x 之前的事件。
var modelBefore = map[string][]string{
	"withdraw": {"allow"},
	"rcpt":     {"allow"},
	"dup":      {"rcpt"},
	"notice":   {"withdraw"},
}

func modelOrders() [][]string {
	var out [][]string
	var walk func(done map[string]bool, seq []string)
	walk = func(done map[string]bool, seq []string) {
		if len(seq) == len(modelEvents) {
			out = append(out, append([]string(nil), seq...))
			return
		}
		for _, e := range modelEvents {
			if done[e] {
				continue
			}
			ready := true
			for _, p := range modelBefore[e] {
				ready = ready && done[p]
			}
			if !ready {
				continue
			}
			done[e] = true
			walk(done, append(seq, e))
			delete(done, e)
		}
	}
	walk(map[string]bool{}, nil)
	return out
}

func TestModelEventOrders(t *testing.T) {
	orders := modelOrders()
	if len(orders) != 252 {
		t.Fatalf("允许的顺序 %d 种，规格是 252 种", len(orders))
	}
	states, unseen := 0, 0
	for _, order := range orders {
		s, u := runModelOrder(t, order)
		states += s
		unseen += u
	}
	if states != 1764 {
		t.Fatalf("事件后的状态 %d 个，规格是 1,764 个", states)
	}
	if unseen == 0 {
		t.Fatal("没有出现“B 已撤回、A 尚未获知”的状态")
	}
	t.Logf("252 种顺序、%d 个事件后的状态全部符合；其中 %d 个是“B 已撤回、A 仍显示已允许”（UX-04 最近确认）", states, unseen)
}

func runModelOrder(t *testing.T, order []string) (states, unseen int) {
	t.Helper()
	l := newLab(t)
	a, b := l.a, l.b
	id := l.request(a, b, "tcp", 22, h8)
	var rc []byte
	done := map[string]bool{}
	synced := false // A 本次运行里是否已与 B 核对过这条出口行
	where := func(step int) string { return strings.Join(order[:step+1], "→") }
	for i, e := range order {
		switch e {
		case "allow":
			rc = l.grant(b, id, h1)
		case "withdraw":
			noErr(t, b.book.Refuse(bg, b.w, id, 0))
		case "rcpt", "dup":
			// 已取消或已知撤回时会被拒（ErrState、ErrStale）；拒绝本身就是要核对的结果，看下面的状态。
			_, _ = a.recv(b, KindReceipt, rc)
			if e == "rcpt" && !done["notice"] && !done["cancel"] {
				synced = true // 首份回执被采用，算一次核对；重复件逐字节相同且未经请求，不算
			}
		case "notice":
			// B 待发给 A 的只剩撤回决定（批准的回执已被它替换）。A 已取消时可能报错，同样只看状态。
			if p := b.pending(a.id); len(p) != 1 || p[0].Kind != KindDecision {
				t.Fatalf("%s：B 的待发队列 %+v", where(i), p)
			}
			l.deliverErrs(b, a)
		case "cancel":
			noErr(t, a.book.Cancel(bg, a.w, id))
		case "restart":
			a.reopen()
			synced = false
		}
		done[e] = true
		states++

		bIn, aOut := has(b.evalIn(), id), has(a.evalOut(), id)
		green := a.out(id).State == StAllowed
		wantB := done["allow"] && !done["withdraw"]
		wantGreen := done["rcpt"] && !done["notice"] && !done["cancel"]
		wantA := wantGreen && synced
		msg := fmt.Sprintf("%s：B 入口放行 %v（应 %v），A 出口放行 %v（应 %v），A 显示已允许 %v（应 %v）", where(i), bIn, wantB, aOut, wantA, green, wantGreen)
		if bIn != wantB || aOut != wantA || green != wantGreen {
			t.Fatal(msg)
		}
		if (done["cancel"] || done["withdraw"]) && bIn && aOut {
			t.Fatal("取消或撤回之后两端仍同时放行：" + msg)
		}
		if done["notice"] && green {
			t.Fatal("A 已知撤回之后旧回执点亮了绿勾：" + msg)
		}
		if done["withdraw"] && !done["notice"] && green {
			unseen++
		}
	}
	return states, unseen
}

package grants

import (
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/core"
)

// TestT22WhoActs：T22 的六种情形。每种都核对两端的记录状态、不放行的理由里写明了由谁处理（或已无须处理），
// 以及两端都没有多放行。界面的阶段文字（“待送达对端”“待本机处理”等）由 ipc.Classify 按这里的状态给出，
// 见 internal/ipc 的 TestClassifyWhoActs。
func TestT22WhoActs(t *testing.T) {
	// none 核对 a→b 的这条申请在两端都不放行；理由须含 wantA、wantB（空串表示那一端没有这一行）。
	none := func(t *testing.T, l *lab, id, wantA, wantB string) {
		t.Helper()
		a, b := l.a, l.b
		if has(a.evalOut(), id) || has(a.evalKeepOut(), id) || has(b.evalIn(), id) || has(b.evalKeepIn(), id) {
			t.Fatal("多放行了")
		}
		if wantA != "" {
			if ok, why := a.book.JudgeOut(a.w, a.out(id), l.clk.Now()); ok || !strings.Contains(why, wantA) {
				t.Errorf("A 的理由 %q，预期含 %q", why, wantA)
			}
		}
		if wantB != "" {
			if ok, why := b.book.JudgeIn(b.w, b.in(id), l.clk.Now()); ok || !strings.Contains(why, wantB) {
				t.Errorf("B 的理由 %q，预期含 %q", why, wantB)
			}
		}
	}

	t.Run("中央策略未覆盖：待管理员", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id, err := a.book.Draft(bg, b.id, "tcp", 7777, h8)
		noErr(t, err)
		err = a.book.Submit(bg, a.w, id)
		wantErr(t, err, ErrNoRule, "提交中央策略没有覆盖的申请")
		if !strings.Contains(err.Error(), "待管理员") {
			t.Errorf("错误没写明由谁处理: %v", err)
		}
		if len(a.pending(b.id)) != 0 {
			t.Fatal("被拒的申请进了待发队列")
		}
		// 已经允许的授权，管理员删掉规则之后：两端都停，理由写明待管理员。
		id2, _ := l.establish(a, b, "tcp", 22, h8, h8)
		for _, d := range []*dev{a, b} {
			p := *d.w.Policy
			p.Rules = nil
			for _, r := range defaultRules() {
				if r.RuleID != "r-ab-22" {
					p.Rules = append(p.Rules, r)
				}
			}
			p.Version++
			d.w.Policy = &p
		}
		none(t, l, id2, "待管理员", "待管理员")
	})

	t.Run("目的端离线：待送达对端", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
		noErr(t, err)
		noErr(t, a.book.Submit(bg, a.w, id))
		// 不投递：B 不在线。申请在 A 的待发队列里，A 的行是已申请。
		if p := a.pending(b.id); len(p) != 1 || p[0].Kind != KindRequest || a.out(id).State != StRequested {
			t.Fatalf("待发队列 %+v，状态 %q", p, a.out(id).State)
		}
		if rows, _ := b.book.Inbound(bg); len(rows) != 0 {
			t.Fatal("B 不在线却有了这条申请")
		}
		none(t, l, id, "等待对端批准", "")
		// B 上线后收到，变成待 B 处理。
		l.deliver(a, b)
		none(t, l, id, "等待对端批准", "等待本机批准")
	})

	t.Run("申请已取消", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id := l.request(a, b, "tcp", 22, h8)
		noErr(t, a.book.Cancel(bg, a.w, id))
		l.deliver(a, b)
		if a.out(id).State != StCancelled || b.in(id).State != StCancelled {
			t.Fatalf("A=%q B=%q", a.out(id).State, b.in(id).State)
		}
		none(t, l, id, "本机已取消", "对端已取消")
		wantErr(t, b.book.Approve(bg, b.w, id, h1), ErrState, "批准已取消的申请")
		none(t, l, id, "本机已取消", "对端已取消")
	})

	t.Run("申请已过期", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id := l.request(a, b, "tcp", 22, h8)
		l.clk.Advance(DefaultPendingTTL)
		noErr(t, a.book.Sweep(bg))
		noErr(t, b.book.Sweep(bg))
		if a.out(id).State != StExpired || b.in(id).State != StExpired {
			t.Fatalf("A=%q B=%q", a.out(id).State, b.in(id).State)
		}
		none(t, l, id, "由本机重新申请", "由对端重新申请")
		wantErr(t, b.book.Approve(bg, b.w, id, h1), ErrState, "批准已过期的申请")
	})

	t.Run("两处同时处理：后到的一方失败", func(t *testing.T) {
		// CLI 与托盘看着同一张卡片。CLI 先拒绝，托盘随后批准：批准失败，两端都不放行。
		// （卡片的修订号与摘要核对在 qiaod 里，见 cmd/qiaod 的 TestExpectStaleCard。）
		l := newLab(t)
		a, b := l.a, l.b
		id := l.request(a, b, "tcp", 22, h8)
		noErr(t, b.book.Refuse(bg, b.w, id, 0))
		wantErr(t, b.book.Approve(bg, b.w, id, h1), ErrState, "拒绝之后的批准")
		l.deliver(b, a)
		if a.out(id).State != StDenied || b.in(id).State != StDenied {
			t.Fatalf("A=%q B=%q", a.out(id).State, b.in(id).State)
		}
		none(t, l, id, "由本机重新申请", "本机已拒绝")

		// 操作者看着第 1 修订，来源端此时改了申请（第 2 修订到达）：按第 1 修订的拒绝失败，不替操作者否决他没看到的新修订。
		id2 := l.request(a, b, "tcp", 22, h1)
		noErr(t, a.book.Edit(bg, id2, "tcp", 22, h8))
		noErr(t, a.book.Submit(bg, a.w, id2))
		l.deliver(a, b)
		if b.in(id2).Revision != 2 {
			t.Fatalf("B 的修订 %d", b.in(id2).Revision)
		}
		wantErr(t, b.book.Refuse(bg, b.w, id2, 1), ErrStale, "按旧修订拒绝")
		none(t, l, id2, "等待对端批准", "等待本机批准")
	})

	t.Run("成功批准：两端依据同一条规则与同一版策略", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id := l.request(a, b, "tcp", 22, h8)
		rcRaw := l.grant(b, id, h8)
		l.deliver(b, a)
		var rc core.Receipt
		noErr(t, core.Verify(rcRaw, tNet, a.w.peerKeys(b.id), &rc))
		ra, rb := a.out(id), b.in(id)
		if ra.State != StAllowed || rb.State != StApproved || !rb.Applied {
			t.Fatalf("A=%q B=%q", ra.State, rb.State)
		}
		if rc.PolicyVersion != a.w.Policy.Version || rc.PolicyVersion != b.w.Policy.Version ||
			rc.RuleID != ra.RuleID || rc.RuleID != rb.RuleID || rc.GrantGeneration != ra.GrantGen || rc.GrantGeneration != rb.GrantGen {
			t.Fatalf("回执 %+v，A 的行 %s/%d，B 的行 %s/%d", rc, ra.RuleID, ra.GrantGen, rb.RuleID, rb.GrantGen)
		}
		if !has(a.evalOut(), id) || !has(b.evalIn(), id) {
			t.Fatal("批准生效后应两端放行")
		}
		// 放行的只是这一个端口。
		for _, e := range a.evalOut() {
			if e.Proto != "tcp" || e.Port != 22 {
				t.Fatalf("多放行了 %+v", e)
			}
		}
	})
}

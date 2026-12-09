package grants

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

// failWrites 让某张表此后的 UPDATE 一律失败（模拟磁盘写满）；返回撤销它的函数。
func failWrites(t *testing.T, d *dev, table string) (restore func()) {
	t.Helper()
	noErr(t, d.book.db.Update(bg, func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TRIGGER qfail BEFORE UPDATE ON ` + table + ` BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
		return err
	}))
	return func() {
		noErr(t, d.book.db.Update(bg, func(tx *sql.Tx) error {
			_, err := tx.Exec(`DROP TRIGGER qfail`)
			return err
		}))
	}
}

// 规格 L279：撤回写不进库时维持阻断并提示“未完成”，可写后自动写入；不按库里的旧状态重新放行。
func TestRefuseHeldUntilWritten(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, h8, h1)
	rev := b.in(id).Revision
	restore := failWrites(t, b, "inbound")

	err := b.book.Refuse(bg, b.w, id, rev)
	if err == nil || !Unwritten(err) {
		t.Fatalf("写库失败时 Refuse = %v，预期“未写入”的错误", err)
	}
	if r := b.in(id); r.State != StApproved {
		t.Fatalf("写库失败后库里的状态 %q，预期仍是 approved", r.State)
	}
	if len(b.evalIn()) != 0 || !b.book.IsHeld(false, id) || b.book.Held() != 1 {
		t.Fatal("写库失败后仍放行，或没记为 held")
	}
	if ok, why := b.book.JudgeIn(b.w, b.in(id), l.clk.Now()); ok || !strings.Contains(why, "未完成") {
		t.Fatalf("JudgeIn = %v %q", ok, why)
	}
	if n, err := b.book.RetryHeld(bg, b.w); n != 0 || err == nil {
		t.Fatalf("仍写不进时 RetryHeld = %d, %v", n, err)
	}
	if len(b.evalIn()) != 0 {
		t.Fatal("重试失败后放行了")
	}

	restore()
	if n, err := b.book.RetryHeld(bg, b.w); n != 1 || err != nil {
		t.Fatalf("可写后 RetryHeld = %d, %v", n, err)
	}
	if r := b.in(id); r.State != StWithdrawn || b.book.Held() != 0 || len(b.evalIn()) != 0 {
		t.Fatalf("写入后 %+v held=%d", r, b.book.Held())
	}
	if p := b.pending(a.id); len(p) != 1 || p[0].Kind != KindDecision {
		t.Fatalf("写入后待发队列 %+v", p)
	}
}

// held 只在内存：服务重启后库里仍是原状态（调用方须如实告诉操作者要再操作一次）。重新批准作废 held。
func TestRefuseHeldMemoryOnlyAndClearedByApprove(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id := l.request(a, b, "tcp", 22, h8)
	restore := failWrites(t, b, "inbound")
	if err := b.book.Refuse(bg, b.w, id, 0); !Unwritten(err) {
		t.Fatalf("Refuse = %v", err)
	}
	restore()
	noErr(t, b.book.Approve(bg, b.w, id, h1))
	noErr(t, b.book.MarkApplied(bg, b.w, id))
	if b.book.Held() != 0 || len(b.evalIn()) != 1 {
		t.Fatal("重新批准后应放行，held 应作废")
	}
	if n, _ := b.book.RetryHeld(bg, b.w); n != 0 || b.in(id).State != StApproved {
		t.Fatal("作废的 held 不应再把批准改成拒绝")
	}

	restore = failWrites(t, b, "inbound")
	if err := b.book.Refuse(bg, b.w, id, 0); !Unwritten(err) {
		t.Fatalf("Refuse = %v", err)
	}
	restore()
	b.reopen()
	if b.book.Held() != 0 || len(b.evalIn()) != 1 {
		t.Fatal("重启后 held 应已丢失、库里仍是批准（这是须告诉操作者的限度）")
	}
}

// 修订已变时不替操作者否决他没看到的新修订；终态错误不记 held。
func TestRefuseRevisionCheck(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id := l.request(a, b, "tcp", 22, h8)
	rev := b.in(id).Revision
	err := b.book.Refuse(bg, b.w, id, rev+1)
	wantErr(t, err, ErrStale, "修订号不符")
	if Unwritten(err) || b.book.Held() != 0 || b.in(id).State != StPending {
		t.Fatal("修订号不符时不应改库，也不应记 held")
	}
	if Unwritten(nil) {
		t.Fatal("Unwritten(nil)")
	}
	noErr(t, b.book.Refuse(bg, b.w, id, rev))
}

// A 撤回自己的出站许可同样先在本机执行（POL-04）：取消写不进库时维持停用，可写后自动写入。
// Rebind 不重签取消没写成的申请；之后改动这条记录作废 held。
func TestCancelHeldUntilWritten(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, h8, h1)
	restore := failWrites(t, a, "outbound")
	if err := a.book.Cancel(bg, a.w, id); !Unwritten(err) {
		t.Fatalf("Cancel = %v", err)
	}
	if a.out(id).State != StAllowed || len(a.evalOut()) != 0 || !a.book.IsHeld(true, id) {
		t.Fatal("取消写不进库后仍放行，或没记为 held")
	}
	if ok, why := a.book.JudgeOut(a.w, a.out(id), l.clk.Now()); ok || !strings.Contains(why, "未完成") {
		t.Fatalf("JudgeOut = %v %q", ok, why)
	}
	restore()
	if n, err := a.book.RetryHeld(bg, a.w); n != 1 || err != nil {
		t.Fatalf("RetryHeld = %d, %v", n, err)
	}
	if a.out(id).State != StCancelled || a.book.Held() != 0 {
		t.Fatal("可写后没写成取消")
	}

	// 已发出、待批准的申请：中央规则换了也不重签 held 的那条。
	id2 := l.request(a, b, "tcp", 443, h1)
	restore = failWrites(t, a, "outbound")
	if err := a.book.Cancel(bg, a.w, id2); !Unwritten(err) {
		t.Fatalf("Cancel = %v", err)
	}
	restore()
	for i := range a.w.Policy.Rules {
		if a.w.Policy.Rules[i].RuleID == "r-ab-443" {
			a.w.Policy.Rules[i].RuleID, a.w.Policy.Rules[i].GrantGeneration = "r-ab-443b", 2
		}
	}
	if n, err := a.book.Rebind(bg, a.w); n != 0 || err != nil {
		t.Fatalf("Rebind 重签了取消没写成的申请: %d, %v", n, err)
	}
	noErr(t, a.book.Edit(bg, id2, "tcp", 443, h1))
	if a.book.Held() != 0 {
		t.Fatal("改动之后 held 应作废")
	}
}

// 通知进度（规格 L277）：拒绝或撤回的通知被对端收下后记下时刻；重新拒绝清零。
func TestNoticeDelivered(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, h8, h1)
	noErr(t, b.book.Refuse(bg, b.w, id, 0))
	if b.in(id).NoticeAt != 0 {
		t.Fatal("还没送达就有送达时刻")
	}
	l.clk.Advance(time.Minute)
	l.deliver(b, a)
	if got := b.in(id).NoticeAt; got != l.clk.Now().Unix() {
		t.Fatalf("送达后 NoticeAt = %d，预期 %d", got, l.clk.Now().Unix())
	}
	if a.out(id).State != StWithdrawn {
		t.Fatalf("A 收到撤回后状态 %q", a.out(id).State)
	}
	// 出口行没有这个字段的意义：始终为 0。
	if a.out(id).NoticeAt != 0 {
		t.Fatal("出口行不应有通知进度")
	}
}

// 高水位只升不降；reset 时按此刻重写（POL-05、T07）。
func TestWallHigh(t *testing.T) {
	l := newLab(t)
	b := l.b
	if v, err := b.book.WallHigh(bg); v != 0 || err != nil {
		t.Fatalf("初始高水位 %d %v", v, err)
	}
	t0 := l.clk.Now().Unix()
	noErr(t, b.book.ProbeWrite(bg, false))
	l.clk.Advance(-time.Hour)
	noErr(t, b.book.ProbeWrite(bg, false))
	if v, _ := b.book.WallHigh(bg); v != t0 {
		t.Fatalf("时钟往回拨后高水位 %d，预期保持 %d", v, t0)
	}
	noErr(t, b.book.ProbeWrite(bg, true))
	if v, _ := b.book.WallHigh(bg); v != t0-3600 {
		t.Fatalf("reset 后高水位 %d，预期 %d", v, t0-3600)
	}
	b.reopen()
	if v, _ := b.book.WallHigh(bg); v != t0-3600 {
		t.Fatal("高水位没有跨重启保留")
	}
}

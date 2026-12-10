package grants

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/core"
)

// 缩短已批准的时长（规格 UX-07 L210、L243、L366）。

// shortenedKinds 数一台设备在某个方向上记下的 grant.shortened 事件。
func shortenedKinds(t *testing.T, d *dev, dir string) int {
	t.Helper()
	var n int
	noErr(t, d.book.db.View(bg, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM audit_events WHERE kind = ? AND dir = ?`, core.AuditGrantShortened, dir).Scan(&n)
	}))
	return n
}

func until(effs []Effective, id string) int64 {
	for _, e := range effs {
		if e.RequestID == id {
			return e.Until
		}
	}
	return -1
}

func TestShortenAppliedGrant(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, oldRc := l.establish(a, b, "tcp", 22, 0, 0) // 永久
	before := *b.in(id)
	l.clk.Advance(10 * time.Minute)
	want := l.clk.Now().Unix() + int64(h8)

	noErr(t, b.book.Shorten(bg, b.w, id, before.Revision, h8))
	r := b.in(id)
	if r.NotAfter != want || r.NotBefore != before.NotBefore || r.Seq <= before.Seq || r.State != StApproved || !r.Applied {
		t.Fatalf("缩短后 B 的入口行 %+v（前 %+v）", r, before)
	}
	if u := until(b.evalIn(), id); u != want {
		t.Fatalf("B 的入站规则截止 %d，预期 %d", u, want)
	}
	p := b.pending(a.id)
	if len(p) != 1 || p[0].Kind != KindReceipt {
		t.Fatalf("B 的待发队列 %+v，预期一份新回执", p)
	}
	newRc := append([]byte(nil), p[0].Raw...)

	if ch, _ := l.deliver(b, a); !ch {
		t.Fatal("更新的回执送达 A 应报告 changed")
	}
	ar := a.out(id)
	if ar.State != StAllowed || ar.NotAfter != want || ar.NotBefore != before.NotBefore || ar.Seq != r.Seq {
		t.Fatalf("A 的出口行 %+v", ar)
	}
	if u := until(a.evalOut(), id); u != want {
		t.Fatalf("A 的出站规则截止 %d，预期 %d", u, want)
	}
	if shortenedKinds(t, b, "in") != 1 || shortenedKinds(t, a, "out") != 1 {
		t.Fatal("两端各应记一条 grant.shortened")
	}

	// 迟到或重放的旧回执（永久）不能把时长恢复回去；同一份新回执重复送达无害。
	_, err := a.recv(b, KindReceipt, oldRc)
	wantErr(t, err, ErrStale, "缩短之后重放原回执")
	if ch, err := a.recv(b, KindReceipt, newRc); err != nil || ch {
		t.Fatalf("重复的新回执：changed=%v err=%v", ch, err)
	}
	if a.out(id).NotAfter != want {
		t.Fatal("重放改动了截止")
	}

	// 到点两端一起停止。
	l.clk.Advance(time.Duration(want-l.clk.Now().Unix()-1) * time.Second)
	if !has(a.evalOut(), id) || !has(b.evalIn(), id) {
		t.Fatal("新截止之前应当仍放行")
	}
	l.clk.Advance(time.Second)
	if has(a.evalOut(), id) || has(b.evalIn(), id) {
		t.Fatal("新截止到了仍放行")
	}
}

func TestShortenChecks(t *testing.T) {
	l := newLab(t)
	a, b, c := l.a, l.b, l.c
	id, _ := l.establish(a, b, "tcp", 22, 0, 0)
	rev := b.in(id).Revision
	// 这些错误什么都没生效，不能算作“已在本机生效、没写进库”：qiaod 据 Unwritten 决定提示与退出码。
	final := func(err, want error, what string) {
		t.Helper()
		wantErr(t, err, want, what)
		if Unwritten(err) {
			t.Fatalf("%s：%v 被当成了“已生效、没写进库”", what, err)
		}
	}

	final(b.book.Shorten(bg, b.w, id, rev, 0), ErrDuration, "缩短到永久")
	final(b.book.Shorten(bg, b.w, id, rev, 2*h1), ErrDuration, "不在选项里的时长")
	final(b.book.Shorten(bg, b.w, id, rev+1, h8), ErrStale, "修订号不符")
	final(b.book.Shorten(bg, b.w, "req-none", 0, h8), ErrNotFound, "不存在的申请")
	noErr(t, b.book.Shorten(bg, b.w, id, rev, h24))
	final(b.book.Shorten(bg, b.w, id, rev, h24), ErrNotShorter, "同样长")
	l.clk.Advance(time.Minute)
	final(b.book.Shorten(bg, b.w, id, rev, h24), ErrNotShorter, "一分钟后再选 24 小时（截止更晚）")
	noErr(t, b.book.Shorten(bg, b.w, id, 0, h1))
	if b.book.Held() != 0 {
		t.Fatal("写成之后不应留下未完成的缩短")
	}

	// 待处理、已撤回的不能缩短；出口一侧没有这个操作（Shorten 只认入口行）。
	pend := l.request(c, b, "tcp", 22, h8)
	wantErr(t, b.book.Shorten(bg, b.w, pend, 0, h1), ErrState, "待处理的申请")
	noErr(t, b.book.Refuse(bg, b.w, id, 0))
	wantErr(t, b.book.Shorten(bg, b.w, id, 0, h1), ErrState, "已撤回的申请")
	wantErr(t, a.book.Shorten(bg, a.w, id, 0, h1), ErrNotFound, "来源端的出口行")

	ro, err := Open(bg, b.path, nil, l.clk.Now)
	noErr(t, err)
	defer ro.Close()
	wantErr(t, ro.Shorten(bg, b.w, pend, 0, h1), ErrState, "只读打开")
}

// 来源端只采用“序号更高、起点相同、截止不晚于原截止”的更新回执：目的端（或冒充它的人）不能借它延长。
func TestShortenReceiptCannotExtend(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, h8, h8)
	row := *a.out(id)
	base := l.rcObj(a, b, &row)
	base.NotBefore = row.NotBefore

	for _, tc := range []struct {
		name string
		mut  func(*core.Receipt)
	}{
		{"截止推后", func(rc *core.Receipt) { rc.NotAfter = row.NotAfter + 60 }},
		{"改成永久", func(rc *core.Receipt) { rc.NotAfter = 0 }},
		{"起点不同", func(rc *core.Receipt) { rc.NotBefore = row.NotBefore + 1; rc.NotAfter = row.NotAfter - 60 }},
		{"来源地址不符", func(rc *core.Receipt) { rc.NotAfter = row.NotAfter - 60; rc.SrcIP = l.c.ip }},
		{"规则不同", func(rc *core.Receipt) { rc.NotAfter = row.NotAfter - 60; rc.RuleID = "r-other" }},
	} {
		rc := base
		tc.mut(&rc)
		_, err := a.recv(b, KindReceipt, sign(t, b.key, rc))
		wantErr(t, err, ErrMismatch, tc.name)
		if r := a.out(id); r.NotAfter != row.NotAfter || r.Seq != row.Seq {
			t.Fatalf("%s：出口行被改动 %+v", tc.name, r)
		}
	}
	// 别的设备签的缩短回执不被采用（签名者须是目的端）。
	rc := base
	rc.NotAfter = row.NotAfter - 60
	_, err := a.recv(b, KindReceipt, sign(t, l.c.key, rc))
	wantErr(t, err, nil, "C 签的回执")

	// 已经过了的截止也采用：这是收紧。
	l.clk.Advance(2 * time.Hour)
	rc = base
	rc.NotAfter = l.clk.Now().Unix() - 10
	ch, err := a.recv(b, KindReceipt, sign(t, b.key, rc))
	if err != nil || !ch {
		t.Fatalf("截止已过的缩短回执：changed=%v err=%v", ch, err)
	}
	if has(a.evalOut(), id) {
		t.Fatal("采用已过截止的回执后仍放行")
	}
}

// 缩短与撤回交错：无论哪一份先到，最后都是撤回；被替换的回执迟到也不恢复。
func TestShortenAndWithdrawInterleaved(t *testing.T) {
	for _, shortFirst := range []bool{true, false} {
		l := newLab(t)
		a, b := l.a, l.b
		id, _ := l.establish(a, b, "tcp", 22, 0, 0)
		noErr(t, b.book.Shorten(bg, b.w, id, 0, h8))
		short := append([]byte(nil), b.pending(a.id)[0].Raw...)
		if shortFirst {
			l.deliver(b, a)
		}
		noErr(t, b.book.Refuse(bg, b.w, id, 0))
		if p := b.pending(a.id); len(p) != 1 || p[0].Kind != KindDecision {
			t.Fatalf("撤回之后待发队列 %+v：缩短回执应被撤回替换", p)
		}
		l.deliver(b, a)
		_, err := a.recv(b, KindReceipt, short)
		wantErr(t, err, ErrStale, "撤回之后迟到的缩短回执")
		if r := a.out(id); r.State != StWithdrawn || has(a.evalOut(), id) {
			t.Fatalf("shortFirst=%v：A 的出口行 %+v", shortFirst, r)
		}
		wantErr(t, b.book.Shorten(bg, b.w, id, 0, h1), ErrState, "撤回之后再缩短")
	}
}

// 规则还没生效（没签回执）时缩短：只改截止，之后签的回执就用新截止。
func TestShortenBeforeApplied(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id := l.request(a, b, "tcp", 22, 0)
	noErr(t, b.book.Approve(bg, b.w, id, 0))
	noErr(t, b.book.Shorten(bg, b.w, id, 0, h1))
	want := l.clk.Now().Unix() + int64(h1)
	if r := b.in(id); r.NotAfter != want || r.Applied {
		t.Fatalf("B 的入口行 %+v", r)
	}
	if len(b.pending(a.id)) != 0 {
		t.Fatal("没签过回执时缩短不应发任何东西")
	}
	noErr(t, b.book.MarkApplied(bg, b.w, id))
	l.deliver(b, a)
	if r := a.out(id); r.State != StAllowed || r.NotAfter != want {
		t.Fatalf("A 的出口行 %+v", r)
	}
}

// 缩短跨重启保持；A 错过了更新的回执时，重连后的核对把它带过去。
func TestShortenRestartAndResync(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, 0, 0)
	noErr(t, b.book.Shorten(bg, b.w, id, 0, h8))
	want := b.in(id).NotAfter
	for _, o := range b.pending(a.id) { // 更新的回执在路上丢了
		noErr(t, b.book.Delivered(bg, o))
	}
	b.reopen()
	if u := until(b.evalIn(), id); u != want {
		t.Fatalf("重启后 B 的截止 %d，预期 %d", u, want)
	}

	a.reopen()
	noErr(t, a.book.Resync(bg, b.id))
	l.deliver(a, b) // 重送申请，B 在同一条连接上回以最新回执
	if r := a.out(id); r.NotAfter != want || !has(a.evalOut(), id) {
		t.Fatalf("核对之后 A 的出口行 %+v", r)
	}
}

// 规格 L279：缩短写不进库时新截止照样生效并提示“未完成”，可写后按同一截止补写。
func TestShortenHeldUntilWritten(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, 0, 0)
	restore := failWrites(t, b, "inbound")
	want := l.clk.Now().Unix() + int64(h1)

	err := b.book.Shorten(bg, b.w, id, 0, h1)
	if err == nil || !Unwritten(err) {
		t.Fatalf("写库失败时 Shorten = %v，预期“未写入”的错误", err)
	}
	if b.in(id).NotAfter != 0 {
		t.Fatal("写库失败后库里的截止变了")
	}
	if u, ok := b.book.Cut(id); !ok || u != want || b.book.Held() != 1 {
		t.Fatalf("Cut = %d %v，Held = %d", u, ok, b.book.Held())
	}
	if u := until(b.evalIn(), id); u != want {
		t.Fatalf("写库失败后判定用的截止 %d，预期 %d", u, want)
	}
	wantErr(t, b.book.Shorten(bg, b.w, id, 0, h24), ErrNotShorter, "比没写成的那次更长")

	l.clk.Advance(30 * time.Minute)
	if n, err := b.book.RetryHeld(bg, b.w); n != 0 || err == nil {
		t.Fatalf("仍写不进时 RetryHeld = %d, %v", n, err)
	}
	restore()
	if n, err := b.book.RetryHeld(bg, b.w); n != 1 || err != nil {
		t.Fatalf("可写后 RetryHeld = %d, %v", n, err)
	}
	if r := b.in(id); r.NotAfter != want || b.book.Held() != 0 {
		t.Fatalf("补写后 %+v held=%d（截止须是当初的 %d，不随重试推后）", r, b.book.Held(), want)
	}
	l.deliver(b, a)
	if a.out(id).NotAfter != want {
		t.Fatal("补写后的回执没把同一截止带给 A")
	}
	l.clk.Advance(30 * time.Minute)
	if has(b.evalIn(), id) || has(a.evalOut(), id) {
		t.Fatal("到点仍放行")
	}

	// 没写成的缩短只在内存：重启后库里仍是原截止（调用方须如实告诉操作者要再操作一次）。
	id2, _ := l.establish(a, b, "udp", 53, h24, h24)
	restore = failWrites(t, b, "inbound")
	l.clk.Advance(time.Minute)
	if err := b.book.Shorten(bg, b.w, id2, 0, h1); err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("预期写库失败：%v", err)
	}
	restore()
	b.reopen()
	if _, ok := b.book.Cut(id2); ok || b.book.Held() != 0 {
		t.Fatal("重启后不应还有内存里的缩短")
	}
}

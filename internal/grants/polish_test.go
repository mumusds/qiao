package grants

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
)

// AUD-01：对端发来编号超长的对象一律拒收——收下的对象要记进审计事件，超长的规则编号会让那一批永远封不了，
// 后面的事件再也传不上去。已取消的申请不核对规则，所以这条检查必须在对象自身的校验里。
func TestOverlongIDsRejectedAndSealSurvives(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	kb, err := keystore.Generate(core.PurposeDeviceAudit)
	noErr(t, err)
	req := l.reqObj(a, b, "req-long", 1, "tcp", 22)
	req.Cancelled, req.RuleID = true, strings.Repeat("r", core.MaxGrantIDLen+1)
	if _, err := b.recv(a, KindRequest, sign(t, a.key, req)); err == nil {
		t.Fatal("规则编号超长的取消申请被收下了")
	}
	// 早先版本已经收下的毒事件：封批时截断，不卡住队列。
	noErr(t, b.book.db.Update(bg, func(tx *sql.Tx) error {
		return note(tx, core.AuditRequestCancelled, "in", &Row{RequestID: "req-old", Revision: 1, Peer: a.id, Proto: "tcp", Port: 22,
			RuleID: strings.Repeat("x", 200)}, l.clk.Now().Unix(), 1)
	}))
	if n, err := b.book.AuditSeal(bg, kb, AuditIdent{NetworkID: tNet, Generation: tGen, DeviceID: b.id, BootID: "boot-1"}); err != nil || n == 0 {
		t.Fatalf("队列里有超长规则编号的旧事件时封批: n=%d err=%v", n, err)
	}
}

// UX-03：同一对端一小时内新开的申请编号有上限。“新编号、随即取消”不能无限写入口表与审计队列。
func TestInboundNewRequestsCappedPerHour(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	limit := b.book.newPerHour()
	count := func(table string) (n int) {
		noErr(t, b.book.db.View(bg, func(tx *sql.Tx) error { return tx.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n) }))
		return
	}
	for i := 0; i < limit+50; i++ {
		req := l.reqObj(a, b, fmt.Sprintf("req-c%d", i), 1, "tcp", 22)
		req.Cancelled = true
		if _, err := b.recv(a, KindRequest, sign(t, a.key, req)); err != nil {
			t.Fatalf("第 %d 份取消: %v", i, err)
		}
	}
	if got := count("inbound"); got != limit {
		t.Fatalf("入口表 %d 行，应停在上限 %d", got, limit)
	}
	if got := count("audit_events"); got != limit {
		t.Fatalf("审计事件 %d 条，应停在上限 %d", got, limit)
	}
	// 上限内新申请先不收，对方稍后重送；别的对端不受影响；一小时后恢复。
	_, err := b.recv(a, KindRequest, sign(t, a.key, l.reqObj(a, b, "req-new", 1, "tcp", 22)))
	wantErr(t, err, ErrTooManyPending, "超出每小时上限的新申请")
	if _, err := b.recv(l.c, KindRequest, sign(t, l.c.key, l.reqObj(l.c, b, "req-c", 1, "tcp", 22))); err != nil {
		t.Fatalf("别的对端的申请: %v", err)
	}
	l.clk.Advance(time.Hour + time.Second)
	if _, err := b.recv(a, KindRequest, sign(t, a.key, l.reqObj(a, b, "req-new", 1, "tcp", 22))); err != nil {
		t.Fatalf("一小时后的新申请: %v", err)
	}
}

// POL-03“中央收紧立即收紧”：规则的单次上限在批准之后被调短，超出现在上限的批准两端都不再放行；
// 没超出的不受影响。
func TestCentralMaxLoweredRevokesLongerGrants(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	forever, _ := l.establish(a, b, "tcp", 22, 0, 0) // 永久
	short, _ := l.establish(a, b, "udp", 53, h8, h1) // 1 小时
	a.rule("r-ab-22").MaxSeconds, b.rule("r-ab-22").MaxSeconds = h1, h1
	a.rule("r-ab-53").MaxSeconds, b.rule("r-ab-53").MaxSeconds = h8, h8
	if has(b.evalIn(), forever) || has(a.evalOut(), forever) {
		t.Fatal("中央上限调到 1 小时后，永久的批准仍在放行")
	}
	if !has(b.evalIn(), short) || !has(a.evalOut(), short) {
		t.Fatal("没超过新上限的批准不应受影响")
	}
}

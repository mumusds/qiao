package grants

import (
	"crypto/sha256"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
)

// seal 封批并取出全部未确认批次，逐份用日志公钥验签。
func (d *dev) seal(k *keystore.Key) []core.AuditBatch {
	d.t.Helper()
	if _, err := d.book.AuditSeal(bg, k, AuditIdent{NetworkID: tNet, Generation: tGen, DeviceID: d.id, BootID: "boot-1"}); err != nil {
		d.t.Fatal(err)
	}
	rows, err := d.book.AuditPending(bg, 100, 1<<30)
	noErr(d.t, err)
	keys := func(id []byte) (core.TrustedKey, bool) {
		return core.TrustedKey{Public: k.Public(), Purpose: core.PurposeDeviceAudit}, string(id) == string(k.KeyID())
	}
	var out []core.AuditBatch
	var prev []byte
	for i, r := range rows {
		var b core.AuditBatch
		if err := core.Verify(r.Raw, tNet, keys, &b); err != nil {
			d.t.Fatalf("批次 %d 验签：%v", r.Seq, err)
		}
		noErr(d.t, b.Validate())
		if i > 0 && string(b.PrevDigest) != string(prev) {
			d.t.Fatalf("批次 %d 的上一批摘要接不上", b.BatchSeq)
		}
		sum := sha256.Sum256(r.Raw)
		prev = sum[:]
		out = append(out, b)
	}
	return out
}

func kinds(bs []core.AuditBatch) (out []string) {
	for _, b := range bs {
		for _, e := range b.Events {
			out = append(out, e.Direction+"/"+e.Kind)
		}
	}
	return
}

func sameKinds(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("事件 %v，预期 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("事件 %v，预期 %v", got, want)
		}
	}
}

// AUD-01、AUD-03：每次状态变化都留下一条事件；批次由日志密钥签名并连成链。
func TestAuditTrail(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	ka, err := keystore.Generate(core.PurposeDeviceAudit)
	noErr(t, err)
	kb, err := keystore.Generate(core.PurposeDeviceAudit)
	noErr(t, err)

	// 授权密钥不能拿来签审计批次。
	if _, err := a.book.AuditSeal(bg, a.key, AuditIdent{NetworkID: tNet, Generation: tGen, DeviceID: a.id}); err == nil {
		t.Fatal("用授权密钥封批应当失败")
	}

	id, _ := l.establish(a, b, "tcp", 22, h8, h1)
	first := a.seal(ka)
	sameKinds(t, kinds(first), "out/"+core.AuditRequestSent, "out/"+core.AuditRequestDelivered, "out/"+core.AuditGrantActive)
	if e := first[0].Events[2]; e.RequestID != id || e.PeerDeviceID != b.id || e.Proto != "tcp" || e.Port != 22 || e.NotAfter == 0 || e.RuleID != "r-ab-22" || e.PolicyVersion != 1 {
		t.Fatalf("生效事件 %+v", e)
	}
	if first[0].BatchSeq != 1 || len(first[0].PrevDigest) != 0 || first[0].FirstSeq != 1 {
		t.Fatalf("首批 %+v", first[0])
	}

	// 目的端撤回；来源端收到。
	noErr(t, b.book.Refuse(bg, b.w, id, 0))
	l.deliver(b, a)
	sameKinds(t, kinds(b.seal(kb)), "in/"+core.AuditRequestReceived, "in/"+core.AuditGrantApproved, "in/"+core.AuditGrantApplied, "in/"+core.AuditGrantWithdrawn)

	// 重连后的重送不重复记“已送达”；第二批接在第一批后面。
	noErr(t, a.book.Resync(bg, b.id))
	l.deliver(a, b)
	both := a.seal(ka)
	if len(both) != 2 || both[1].BatchSeq != 2 || both[1].FirstSeq != 4 {
		t.Fatalf("两批 %+v", both)
	}
	sameKinds(t, kinds(both[1:]), "out/"+core.AuditGrantWithdrawn)

	// 确认之后不再待传；超过保留期才清理；清理后新批次仍接得上链。
	noErr(t, a.book.AuditAck(bg, 1))
	noErr(t, a.book.AuditAck(bg, 2))
	if rows, _ := a.book.AuditPending(bg, 10, 1<<30); len(rows) != 0 {
		t.Fatalf("确认后仍待传 %d 批", len(rows))
	}
	l.clk.Advance(8 * 24 * time.Hour)
	noErr(t, a.book.AuditPrune(bg, DefaultAuditKeep))
	if st, _ := a.book.AuditStatus(bg); st.Bytes != 0 || st.Unsent != 0 {
		t.Fatalf("清理后 %+v", st)
	}
	noErr(t, a.book.Sweep(bg)) // 这条已被撤回：到期整理不再产生事件
	id2, err := a.book.Draft(bg, b.id, "tcp", 443, h1)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, id2))
	third := a.seal(ka)
	if len(third) != 1 || third[0].BatchSeq != 3 || len(third[0].PrevDigest) != 32 || third[0].FirstSeq != 5 {
		t.Fatalf("清理后的新批次 %+v", third)
	}
}

// 到期由 Sweep 记录；取消在两端各记一条。
func TestAuditExpiryAndCancel(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	k, err := keystore.Generate(core.PurposeDeviceAudit)
	noErr(t, err)
	id, _ := l.establish(a, b, "tcp", 22, h1, h1)
	pending := l.request(a, b, "tcp", 443, h1)
	l.clk.Advance(25 * time.Hour)
	noErr(t, a.book.Sweep(bg))
	noErr(t, b.book.Sweep(bg))
	noErr(t, b.book.Sweep(bg)) // 再整理一次不重复记
	// 两行同一秒建立，整理时先后不定：只核对各有一条。
	got := kinds(b.seal(k))
	tail := got[len(got)-2:]
	sort.Strings(tail)
	sameKinds(t, tail, "in/"+core.AuditGrantExpired, "in/"+core.AuditRequestExpired)
	got = kinds(a.seal(k))
	tail = got[len(got)-2:]
	sort.Strings(tail)
	sameKinds(t, tail, "out/"+core.AuditGrantExpired, "out/"+core.AuditRequestExpired)
	_, _ = id, pending

	c := l.c
	id3 := l.request(c, b, "tcp", 22, h1)
	noErr(t, c.book.Cancel(bg, c.w, id3))
	l.deliver(c, b)
	sameKinds(t, kinds(c.seal(k)), "out/"+core.AuditRequestSent, "out/"+core.AuditRequestDelivered, "out/"+core.AuditRequestCancelled)
	got = kinds(b.seal(k))
	sameKinds(t, got[len(got)-2:], "in/"+core.AuditRequestReceived, "in/"+core.AuditRequestCancelled)
}

// AUD-04：队列满时拒绝新建申请与批准；拒绝、撤回、取消照常，已生效的授权不受影响。
func TestAuditFullBlocksOnlyNewGrants(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	live, _ := l.establish(a, b, "tcp", 22, h8, h8)
	waiting := l.request(a, b, "tcp", 443, h1)
	mine, err := a.book.Draft(bg, b.id, "udp", 53, h1)
	noErr(t, err)

	a.book.SetAuditLimit(1)
	b.book.SetAuditLimit(1)
	if st, _ := b.book.AuditStatus(bg); !st.Full || !st.Warn {
		t.Fatalf("应报告已满：%+v", st)
	}
	if err := a.book.Submit(bg, a.w, mine); !errors.Is(err, ErrAuditFull) {
		t.Fatalf("满时提交申请：%v", err)
	}
	if err := b.book.Approve(bg, b.w, waiting, h1); !errors.Is(err, ErrAuditFull) {
		t.Fatalf("满时批准：%v", err)
	}
	if !has(a.evalOut(), live) || !has(b.evalIn(), live) {
		t.Fatal("已生效的授权不应受影响")
	}
	noErr(t, b.book.Refuse(bg, b.w, waiting, 0))
	noErr(t, b.book.Refuse(bg, b.w, live, 0))
	noErr(t, a.book.Cancel(bg, a.w, live))

	// 腾出空间（提高上限）之后恢复。
	a.book.SetAuditLimit(DefaultAuditMaxBytes)
	noErr(t, a.book.Submit(bg, a.w, mine))
}

// 队列到了提醒线：先删网关已确认的最旧批次（中央已有），未确认的一条不删；上传确认之后不用等 7 天的保留期就能腾出空间。
func TestAuditPruneMakesRoomFromAcked(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	ka, err := keystore.Generate(core.PurposeDeviceAudit)
	noErr(t, err)
	id, _ := l.establish(a, b, "tcp", 22, h8, h1)
	first := a.seal(ka)
	noErr(t, a.book.Cancel(bg, a.w, id)) // 来源端取消：再记一条
	l.deliver(a, b)
	pending := a.seal(ka) // 全部待传的批次：前面那批加上新封的
	if len(first) != 1 || len(pending) < 2 {
		t.Fatalf("批次 %d %d", len(first), len(pending))
	}
	second := pending[1:]
	all := len(pending)
	st, _ := a.book.AuditStatus(bg)
	a.book.SetAuditLimit(st.Bytes) // 正好满
	noErr(t, a.book.AuditPrune(bg, DefaultAuditKeep))
	if st, _ := a.book.AuditStatus(bg); !st.Full || st.Unsent != all {
		t.Fatalf("都没确认时一条不删：%+v", st)
	}
	for _, x := range first {
		noErr(t, a.book.AuditAck(bg, x.BatchSeq))
	}
	noErr(t, a.book.AuditPrune(bg, DefaultAuditKeep))
	st, _ = a.book.AuditStatus(bg)
	if st.Full || st.Unsent != len(second) {
		t.Fatalf("确认的批次应被删掉、未确认的留下：%+v", st)
	}
	if rows, _ := a.book.AuditPending(bg, 10, 1<<30); len(rows) != len(second) || rows[0].Seq != second[0].BatchSeq {
		t.Fatalf("待传 %+v", rows)
	}
}

// AUD-03、ADR 0020：网关从备份恢复后落后于本机已确认的批次，本机把仍留存的那些重新置为待传；
// 在报链头之后才确认的批次不动。
func TestAuditReconcile(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	ka, err := keystore.Generate(core.PurposeDeviceAudit)
	noErr(t, err)
	l.establish(a, b, "tcp", 22, h8, h1)
	first := a.seal(ka)
	noErr(t, a.book.Resync(bg, b.id))
	id2, err := a.book.Draft(bg, b.id, "tcp", 443, h1)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, id2))
	both := a.seal(ka)
	if len(first) != 1 || len(both) != 2 {
		t.Fatalf("批次 %d %d", len(first), len(both))
	}
	queue := first[0].QueueID
	noErr(t, a.book.AuditAck(bg, 1))
	noErr(t, a.book.AuditAck(bg, 2))
	l.clk.Advance(time.Minute)
	pending := func() []uint64 {
		rows, err := a.book.AuditPending(bg, 10, 1<<30)
		noErr(t, err)
		var out []uint64
		for _, r := range rows {
			out = append(out, r.Seq)
		}
		return out
	}

	// 网关有全部两批：什么也不做。
	n, err := a.book.AuditReconcile(bg, []control.AuditHead{{QueueID: queue, BatchSeq: 2}}, l.clk.Now())
	if noErr(t, err); n != 0 || len(pending()) != 0 {
		t.Fatalf("网关不落后时重新排队了 %d 批", n)
	}
	// 报链头的时刻早于确认时刻：不动（网关报的时候可能还没收下）。
	if n, _ := a.book.AuditReconcile(bg, []control.AuditHead{}, l.clk.Now().Add(-2*time.Minute)); n != 0 {
		t.Fatalf("确认晚于报链头的批次被重新排队 %d 批", n)
	}
	// 网关只有第 1 批：第 2 批重新待传。
	if n, err := a.book.AuditReconcile(bg, []control.AuditHead{{QueueID: queue, BatchSeq: 1}, {QueueID: "other", BatchSeq: 9}}, l.clk.Now()); err != nil || n != 1 {
		t.Fatalf("网关落后一批: %d %v", n, err)
	}
	if got := pending(); len(got) != 1 || got[0] != 2 {
		t.Fatalf("待传 %v，预期 [2]", got)
	}
	// 网关这条链一批也没有（空表）：留存的全部重新待传。
	noErr(t, a.book.AuditAck(bg, 2))
	l.clk.Advance(time.Minute)
	if n, err := a.book.AuditReconcile(bg, []control.AuditHead{}, l.clk.Now()); err != nil || n != 2 {
		t.Fatalf("网关没有这条链: %d %v", n, err)
	}
}

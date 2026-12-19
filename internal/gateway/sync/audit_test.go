package sync_test

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
)

// batch 让设备 d 签一批事件。prev 是上一批的原文（首批为 nil）。
func (w *world) batch(d *device, queue string, seq, first uint64, prev []byte, mutate func(*core.AuditBatch), evs ...core.AuditEvent) []byte {
	w.t.Helper()
	b := core.AuditBatch{NetworkID: w.trust.NetworkID, Generation: w.trust.Generation, DeviceID: d.id, QueueID: queue, BootID: "boot",
		BatchSeq: seq, FirstSeq: first, LastSeq: first + uint64(len(evs)) - 1, IssuedAt: w.now.Unix()}
	if prev != nil {
		sum := sha256.Sum256(prev)
		b.PrevDigest = sum[:]
	}
	for i := range evs {
		evs[i].Seq = first + uint64(i)
		evs[i].At = w.now.Unix()
	}
	b.Events = evs
	if mutate != nil {
		mutate(&b)
	}
	signer := d.audit
	raw, err := core.Sign(signer, b)
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

func (w *world) upload(d *device, batches ...[]byte) []control.AuditResult {
	w.t.Helper()
	res, err := w.syn.AuditUpload(ctx, w.auth(d, func(r *core.DeviceRequest) { r.Action = control.ActionAuditUpload }), batches)
	if err != nil {
		w.t.Fatalf("上传: %v", err)
	}
	return res
}

func ev(kind, dir, req, peer string) core.AuditEvent {
	return core.AuditEvent{Kind: kind, Direction: dir, RequestID: req, Revision: 1, PeerDeviceID: peer, Proto: "tcp", Port: 22, RuleID: "r1"}
}

// AUD-01、AUD-03：只收设备日志密钥签的批次；去重幂等；链接不上的拒收并留诊断；缺口照实报告。
func TestAuditUpload(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")

	b1 := w.batch(a, "q1", 1, 1, nil, nil, ev(core.AuditRequestSent, "out", "req1", b.id), ev(core.AuditRequestDelivered, "out", "req1", b.id))
	b2 := w.batch(a, "q1", 2, 3, b1, nil, ev(core.AuditGrantActive, "out", "req1", b.id))
	b3 := w.batch(a, "q1", 3, 4, b2, nil, ev(core.AuditGrantWithdrawn, "out", "req1", b.id))
	b4 := w.batch(a, "q1", 4, 5, b3, nil, ev(core.AuditRequestSent, "out", "req2", b.id))

	// 凭据：同步用的凭据不能拿来上传；重放被拒。
	if _, err := w.syn.AuditUpload(ctx, w.auth(a, nil), [][]byte{b1}); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Fatalf("同步凭据用于上传：%v", err)
	}
	cred := w.auth(a, func(r *core.DeviceRequest) { r.Action = control.ActionAuditUpload })
	if _, err := w.syn.AuditUpload(ctx, cred, [][]byte{b1}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.syn.AuditUpload(ctx, cred, [][]byte{b1}); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Fatalf("重放凭据：%v", err)
	}
	if _, err := w.syn.AuditUpload(ctx, w.auth(a, func(r *core.DeviceRequest) { r.Action = control.ActionAuditUpload }), nil); !errors.Is(err, gwsync.ErrBadAudit) {
		t.Fatalf("空上传：%v", err)
	}

	// 重传同一份：幂等。
	if r := w.upload(a, b1); r[0].Status != control.AuditDuplicate {
		t.Fatalf("重传 %+v", r)
	}
	// 跳过第 2 批直接传第 3 批：照收，报告缺口。
	if r := w.upload(a, b3); r[0].Status != control.AuditAccepted {
		t.Fatalf("第 3 批 %+v", r)
	}
	gaps, err := w.syn.AuditGaps(ctx)
	if err != nil || len(gaps) != 1 || gaps[0].Kind != "missing" || gaps[0].From != 2 || gaps[0].To != 2 || gaps[0].DeviceID != a.id || gaps[0].DeviceName != "甲" {
		t.Fatalf("缺口 %+v %v", gaps, err)
	}

	bad := map[string][]byte{
		"别的设备的日志密钥":   w.batch(b, "q1", 9, 9, b1, func(x *core.AuditBatch) { x.DeviceID = a.id }, ev(core.AuditRequestSent, "out", "x", b.id)),
		"原文被改":        flip(b2, 3),
		"同序号不同内容":     w.batch(a, "q1", 1, 1, nil, nil, ev(core.AuditRequestSent, "out", "other", b.id)),
		"上一批摘要不符":     w.batch(a, "q1", 4, 5, b1, nil, ev(core.AuditRequestSent, "out", "x", b.id)),
		"事件序号与上一批不衔接": w.batch(a, "q1", 4, 9, b3, nil, ev(core.AuditRequestSent, "out", "x", b.id)),
		"与已有的下一批接不上":  w.batch(a, "q1", 2, 3, b1, nil, ev(core.AuditGrantDenied, "out", "req1", b.id)),
		"别的代":         w.batch(a, "q1", 4, 5, b3, func(x *core.AuditBatch) { x.Generation++ }, ev(core.AuditRequestSent, "out", "x", b.id)),
		"签发时间在将来":     w.batch(a, "q1", 4, 5, b3, func(x *core.AuditBatch) { x.IssuedAt += 3600 }, ev(core.AuditRequestSent, "out", "x", b.id)),
		"种类不认识":       w.batch(a, "q1", 4, 5, b3, nil, ev("flow.open", "out", "x", b.id)),
	}
	for name, raw := range bad {
		if r := w.upload(a, raw); r[0].Status != control.AuditRejected || r[0].Reason == "" {
			t.Errorf("%s：%+v", name, r)
		}
	}
	rej, err := w.syn.AuditRejects(ctx, 100)
	if err != nil || len(rej) != len(bad) || rej[0].DeviceID != a.id || len(rej[0].Digest) != 64 {
		t.Fatalf("拒收诊断 %d 条 %v", len(rej), err)
	}

	// 补上第 2 批，缺口消失；一次传多批。
	if r := w.upload(a, b2, b4); r[0].Status != control.AuditAccepted || r[1].Status != control.AuditAccepted {
		t.Fatalf("补传 %+v", r)
	}
	if gaps, _ := w.syn.AuditGaps(ctx); len(gaps) != 0 {
		t.Fatalf("补传后仍有缺口 %+v", gaps)
	}
	evs, err := w.syn.AuditEvents(ctx, a.id, 100)
	if err != nil || len(evs) != 5 || evs[0].DeviceName != "甲" || evs[0].PeerName != "乙" {
		t.Fatalf("事件 %d 条 %v", len(evs), err)
	}
	if evs, _ := w.syn.AuditEvents(ctx, b.id, 100); len(evs) != 0 {
		t.Fatal("乙没有上报过")
	}

	// 设备换了新队列（本地日志库重建）：照收，并报告日志重新开始。
	n1 := w.batch(a, "q2", 1, 1, nil, nil, ev(core.AuditRequestSent, "out", "req3", b.id))
	if r := w.upload(a, n1); r[0].Status != control.AuditAccepted {
		t.Fatalf("新队列 %+v", r)
	}
	if gaps, _ := w.syn.AuditGaps(ctx); len(gaps) != 1 || gaps[0].Kind != "requeue" {
		t.Fatalf("新队列应报告 %+v", gaps)
	}
}

// 两端上报合并成授权视图；目的端与来源端各自的最近说法分开保留。超过保留期的事件被清理，且不因此报缺口。
func TestAuditGrantsViewAndRetention(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	a1 := w.batch(a, "qa", 1, 1, nil, nil, ev(core.AuditRequestSent, "out", "req1", b.id), ev(core.AuditGrantActive, "out", "req1", b.id))
	b1 := w.batch(b, "qb", 1, 1, nil, nil, ev(core.AuditRequestReceived, "in", "req1", a.id), ev(core.AuditGrantApproved, "in", "req1", a.id), ev(core.AuditGrantApplied, "in", "req1", a.id))
	w.upload(a, a1)
	w.upload(b, b1)
	gs, err := w.syn.Grants(ctx)
	if err != nil || len(gs) != 1 {
		t.Fatalf("授权 %+v %v", gs, err)
	}
	g := gs[0]
	now := w.now.Unix()
	if g.SrcID != a.id || g.DstID != b.id || g.SrcName != "甲" || g.DstName != "乙" || g.Port != 22 ||
		g.Src.Kind != core.AuditGrantActive || g.Dst.Kind != core.AuditGrantApplied || g.Dst.Class(now) != gwsync.GrantActive {
		t.Fatalf("合并结果 %+v", g)
	}
	// 目的端撤回、来源端还没上报：两端说法不同，都保留。
	w.now = w.now.Add(time.Minute)
	b2 := w.batch(b, "qb", 2, 4, b1, nil, ev(core.AuditGrantWithdrawn, "in", "req1", a.id))
	w.upload(b, b2)
	gs, _ = w.syn.Grants(ctx)
	if gs[0].Dst.Class(now) != gwsync.GrantEnded || gs[0].Src.Class(now) != gwsync.GrantActive {
		t.Fatalf("撤回后 %+v", gs[0])
	}
	// 来源端提交了新修订：旧修订上的说法作废。
	w.now = w.now.Add(time.Minute)
	e := ev(core.AuditRequestSent, "out", "req1", b.id)
	e.Revision = 2
	a2 := w.batch(a, "qa", 2, 3, a1, nil, e)
	w.upload(a, a2)
	gs, _ = w.syn.Grants(ctx)
	if len(gs) != 1 || gs[0].Revision != 2 || gs[0].Dst.Kind != "" || gs[0].Src.Kind != core.AuditRequestSent {
		t.Fatalf("新修订 %+v", gs)
	}

	// 保留期：31 天后定时清理把旧批次与事件删掉（上传本身不清理）；清理不算缺口，被清理的旧批次重传也不再收。
	w.now = w.now.Add(31 * 24 * time.Hour)
	a3 := w.batch(a, "qa", 3, 4, a2, nil, ev(core.AuditRequestCancelled, "out", "req1", b.id))
	w.upload(a, a3)
	if err := w.syn.PruneAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if evs, _ := w.syn.AuditEvents(ctx, "", 100); len(evs) != 1 || evs[0].Kind != core.AuditRequestCancelled {
		t.Fatalf("清理后剩 %d 条", len(evs))
	}
	if gaps, _ := w.syn.AuditGaps(ctx); len(gaps) != 0 {
		t.Fatalf("清理不应算缺口 %+v", gaps)
	}
	if r := w.upload(a, a1); r[0].Status != control.AuditDuplicate {
		t.Fatalf("已清理的旧批次重传 %+v", r)
	}
	if evs, _ := w.syn.AuditEvents(ctx, "", 100); len(evs) != 1 {
		t.Fatal("旧批次不应被重新收下")
	}
}

// AUD-04：没有任何设备再上传时，网关的定时清理照样删掉过了保留期的事件。
func TestPruneAuditWithoutUpload(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.upload(a, w.batch(a, "qa", 1, 1, nil, nil, ev(core.AuditRequestSent, "out", "req1", b.id)))
	w.now = w.now.Add(29 * 24 * time.Hour)
	if err := w.syn.PruneAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if evs, _ := w.syn.AuditEvents(ctx, "", 100); len(evs) != 1 {
		t.Fatalf("保留期内被删了：剩 %d 条", len(evs))
	}
	w.now = w.now.Add(2 * 24 * time.Hour)
	if err := w.syn.PruneAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if evs, _ := w.syn.AuditEvents(ctx, "", 100); len(evs) != 0 {
		t.Fatalf("过了保留期仍剩 %d 条", len(evs))
	}
	if gaps, _ := w.syn.AuditGaps(ctx); len(gaps) != 0 {
		t.Fatalf("清理不应算缺口 %+v", gaps)
	}
}

// 事件自报时间远在将来：照收（签名原文不动），但按收到时刻入索引，不让它长期占住页面顶部。
func TestAuditFutureEventTime(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	raw := w.batch(a, "q1", 1, 1, nil, func(x *core.AuditBatch) { x.Events[0].At = w.now.Add(10 * 365 * 24 * time.Hour).Unix() },
		ev(core.AuditRequestSent, "out", "req1", b.id), ev(core.AuditRequestDelivered, "out", "req1", b.id))
	if r := w.upload(a, raw); r[0].Status != control.AuditAccepted {
		t.Fatalf("%+v", r)
	}
	evs, err := w.syn.AuditEvents(ctx, a.id, 10)
	if err != nil || len(evs) != 2 {
		t.Fatalf("%d 条 %v", len(evs), err)
	}
	for _, e := range evs {
		if e.At != w.now.Unix() {
			t.Fatalf("事件时间 %d，应为收到时刻 %d", e.At, w.now.Unix())
		}
	}
}

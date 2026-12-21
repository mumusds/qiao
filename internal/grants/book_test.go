package grants

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
)

// 本文件测试授权状态机（book.go）。夹具是三台设备 A、B、C：各有自己的授权库、授权密钥与
// 对中央状态的视图（World），共用一只可拨动的时钟。deliver 模拟传输层把待发队列搬到对端。

const (
	tNet = "net-0123456789abcdef"
	tGen = uint64(1)
	h1   = uint64(3600)
	h8   = uint64(8 * 3600)
	h24  = uint64(24 * 3600)
)

var bg = context.Background()

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type dev struct {
	t    testing.TB
	id   string
	ip   string
	key  *keystore.Key
	path string
	clk  *fakeClock
	book *Book
	w    *World
}

type lab struct {
	t       testing.TB
	clk     *fakeClock
	a, b, c *dev
}

func defaultRules() []core.Rule {
	return []core.Rule{
		{RuleID: "r-ab-22", GrantGeneration: 1, SrcDeviceID: "dev-a", DstDeviceID: "dev-b", Proto: "tcp", DstPort: 22},
		{RuleID: "r-ab-443", GrantGeneration: 1, SrcDeviceID: "dev-a", DstDeviceID: "dev-b", Proto: "tcp", DstPort: 443, MaxSeconds: h1},
		{RuleID: "r-ab-53", GrantGeneration: 1, SrcDeviceID: "dev-a", DstDeviceID: "dev-b", Proto: "udp", DstPort: 53, MaxSeconds: h24},
		{RuleID: "r-cb-22", GrantGeneration: 1, SrcDeviceID: "dev-c", DstDeviceID: "dev-b", Proto: "tcp", DstPort: 22},
		{RuleID: "r-ac-22", GrantGeneration: 1, SrcDeviceID: "dev-a", DstDeviceID: "dev-c", Proto: "tcp", DstPort: 22},
		{RuleID: "r-ba-22", GrantGeneration: 1, SrcDeviceID: "dev-b", DstDeviceID: "dev-a", Proto: "tcp", DstPort: 22},
	}
}

func newLab(t testing.TB) *lab {
	t.Helper()
	l := &lab{t: t, clk: &fakeClock{t: time.Unix(1_800_000_000, 0)}}
	dir := t.TempDir()
	mk := func(id, ip string) *dev {
		k, err := keystore.Generate(core.PurposeDeviceAuth)
		if err != nil {
			t.Fatal(err)
		}
		d := &dev{t: t, id: id, ip: ip, key: k, path: filepath.Join(dir, id+".db"), clk: l.clk}
		d.open()
		t.Cleanup(func() { _ = d.book.Close() })
		return d
	}
	l.a, l.b, l.c = mk("dev-a", "10.77.0.2"), mk("dev-b", "10.77.0.3"), mk("dev-c", "10.77.0.4")
	all := []*dev{l.a, l.b, l.c}
	now := l.clk.Now()
	for _, d := range all {
		w := &World{NetworkID: tNet, Generation: tGen, Self: l.binding(d), Peers: map[string]core.DeviceBinding{},
			Policy: &core.PolicySnapshot{StateHeader: core.StateHeader{NetworkID: tNet, Generation: tGen, Version: 1, IssuedAt: now.Unix()},
				Rules: defaultRules()},
			ValidUntil: now.Add(72 * time.Hour)}
		for _, p := range all {
			if p != d {
				w.Peers[p.id] = l.binding(p)
			}
		}
		d.w = w
	}
	return l
}

func (l *lab) binding(d *dev) core.DeviceBinding {
	now := l.clk.Now()
	return core.DeviceBinding{NetworkID: tNet, DeviceID: d.id, VirtualIP: d.ip, TunnelPublicKey: bytes.Repeat([]byte{1}, 32),
		AuthPublicKey: d.key.Public(), AuditPublicKey: bytes.Repeat([]byte{2}, 32), CertFingerprint: "fp-" + d.id,
		BindingVersion: 1, NameVersion: 1, NotBefore: now.Add(-time.Hour).Unix(), NotAfter: now.Add(96 * time.Hour).Unix()}
}

func (d *dev) open() {
	d.t.Helper()
	b, err := Open(bg, d.path, d.key, d.clk.Now)
	if err != nil {
		d.t.Fatalf("打开 %s 的授权库：%v", d.id, err)
	}
	d.book = b
}

// reopen 模拟进程重启：内存状态（synced）丢失，磁盘保留。
func (d *dev) reopen() {
	d.t.Helper()
	if err := d.book.Close(); err != nil {
		d.t.Fatal(err)
	}
	d.open()
}

func (d *dev) rule(id string) *core.Rule {
	d.t.Helper()
	for i := range d.w.Policy.Rules {
		if d.w.Policy.Rules[i].RuleID == id {
			return &d.w.Policy.Rules[i]
		}
	}
	d.t.Fatalf("没有规则 %s", id)
	return nil
}

func (d *dev) out(id string) *Row {
	d.t.Helper()
	r, err := d.book.OutRow(bg, id)
	if err != nil {
		d.t.Fatalf("%s 取出口行 %s：%v", d.id, id, err)
	}
	return r
}

func (d *dev) in(id string) *Row {
	d.t.Helper()
	r, err := d.book.InRow(bg, id)
	if err != nil {
		d.t.Fatalf("%s 取入口行 %s：%v", d.id, id, err)
	}
	return r
}

func (d *dev) eval() (in, out, keepIn, keepOut []Effective) {
	d.t.Helper()
	in, out, keepIn, keepOut, err := d.book.Evaluate(bg, d.w, d.clk.Now())
	if err != nil {
		d.t.Fatal(err)
	}
	return in, out, keepIn, keepOut
}

func (d *dev) evalIn() []Effective      { d.t.Helper(); in, _, _, _ := d.eval(); return in }
func (d *dev) evalOut() []Effective     { d.t.Helper(); _, out, _, _ := d.eval(); return out }
func (d *dev) evalKeepIn() []Effective  { d.t.Helper(); _, _, k, _ := d.eval(); return k }
func (d *dev) evalKeepOut() []Effective { d.t.Helper(); _, _, _, k := d.eval(); return k }

func (d *dev) pending(peer string) []Outgoing {
	d.t.Helper()
	out, err := d.book.PendingFor(bg, peer)
	if err != nil {
		d.t.Fatal(err)
	}
	return out
}

func (d *dev) unapplied() []string {
	d.t.Helper()
	ids, err := d.book.Unapplied(bg, d.w, d.clk.Now())
	if err != nil {
		d.t.Fatal(err)
	}
	return ids
}

// recv 让 d 处理一条来自 from 的对象，丢弃回复。
func (d *dev) recv(from *dev, kind int, raw []byte) (bool, error) {
	_, _, changed, err := d.book.Handle(bg, d.w, from.id, kind, raw)
	return changed, err
}

func has(effs []Effective, id string) bool {
	for _, e := range effs {
		if e.RequestID == id {
			return true
		}
	}
	return false
}

// deliverErrs 把 from 待发给 to 的全部对象交给 to.Handle，回复再交回 from.Handle，然后出队。
// 返回 to、from 各自的 changed（任一条为真即为真）与全部错误。
func (l *lab) deliverErrs(from, to *dev) (toChanged, fromChanged bool, errs []error) {
	l.t.Helper()
	for _, o := range from.pending(to.id) {
		if o.Peer != to.id {
			l.t.Fatalf("PendingFor(%s) 返回了发给 %s 的对象", to.id, o.Peer)
		}
		reply, rk, ch, err := to.book.Handle(bg, to.w, from.id, o.Kind, o.Raw)
		if err != nil {
			errs = append(errs, err)
		}
		toChanged = toChanged || ch
		if reply != nil {
			// 同一条连接上的应答走 HandleReply（与 qiaod 的用法一致）。
			ch2, err := from.book.HandleReply(bg, from.w, to.id, rk, reply)
			if err != nil {
				errs = append(errs, err)
			}
			fromChanged = fromChanged || ch2
		}
		if err := from.book.Delivered(bg, o); err != nil {
			l.t.Fatal(err)
		}
	}
	return
}

func (l *lab) deliver(from, to *dev) (toChanged, fromChanged bool) {
	l.t.Helper()
	toChanged, fromChanged, errs := l.deliverErrs(from, to)
	if len(errs) != 0 {
		l.t.Fatalf("投递 %s→%s 出错：%v", from.id, to.id, errs)
	}
	return
}

// request：src 起草、提交并送达 dst，返回申请编号。
func (l *lab) request(src, dst *dev, proto string, port uint16, secs uint64) string {
	l.t.Helper()
	id, err := src.book.Draft(bg, dst.id, proto, port, secs)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := src.book.Submit(bg, src.w, id); err != nil {
		l.t.Fatal(err)
	}
	l.deliver(src, dst)
	if st := dst.in(id).State; st != StPending {
		l.t.Fatalf("送达后入口行状态 %q，预期 pending", st)
	}
	return id
}

// grant：dst 批准并标记已生效，返回待发的回执原文（尚未投递）。
func (l *lab) grant(dst *dev, id string, secs uint64) []byte {
	l.t.Helper()
	if err := dst.book.Approve(bg, dst.w, id, secs); err != nil {
		l.t.Fatal(err)
	}
	if err := dst.book.MarkApplied(bg, dst.w, id); err != nil {
		l.t.Fatal(err)
	}
	for _, o := range dst.pending("") {
		if o.RequestID == id && o.Kind == KindReceipt {
			return append([]byte(nil), o.Raw...)
		}
	}
	l.t.Fatalf("MarkApplied 之后待发队列里没有 %s 的回执", id)
	return nil
}

// establish：走完整条正常路径，结束时 src 为 allowed 且两端都放行。返回编号与回执原文。
func (l *lab) establish(src, dst *dev, proto string, port uint16, reqSecs, grantSecs uint64) (string, []byte) {
	l.t.Helper()
	id := l.request(src, dst, proto, port, reqSecs)
	rc := l.grant(dst, id, grantSecs)
	l.deliver(dst, src)
	if st := src.out(id).State; st != StAllowed {
		l.t.Fatalf("回执送达后出口行状态 %q，预期 allowed", st)
	}
	if !has(src.evalOut(), id) || !has(dst.evalIn(), id) {
		l.t.Fatalf("建立之后两端应当都放行")
	}
	return id, rc
}

func sign(t testing.TB, k *keystore.Key, p core.Payload) []byte {
	t.Helper()
	raw, err := core.Sign(k, p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// reqObj 构造一份 src→dst 的合法申请（未签）。
func (l *lab) reqObj(src, dst *dev, id string, rev uint64, proto string, port uint16) core.AccessRequest {
	now := l.clk.Now()
	req := core.AccessRequest{NetworkID: tNet, Generation: tGen, RequestID: id, Revision: rev, SrcDeviceID: src.id, DstDeviceID: dst.id,
		Proto: proto, Port: port, Seconds: h8, RuleID: "r-none", GrantGeneration: 1, IssuedAt: now.Unix(), ExpiresAt: now.Add(DefaultPendingTTL).Unix()}
	if r := dst.w.rule(src.id, dst.id, proto, port); r != nil {
		req.RuleID, req.GrantGeneration = r.RuleID, r.GrantGeneration
	}
	return req
}

// rcObj 按 src 的出口行构造一份 dst 本应签出的合法回执（未签）。
func (l *lab) rcObj(src, dst *dev, row *Row) core.Receipt {
	now := l.clk.Now().Unix()
	rc := core.Receipt{NetworkID: tNet, Generation: tGen, RequestID: row.RequestID, Revision: row.Revision, SrcDeviceID: src.id, DstDeviceID: dst.id,
		SrcIP: src.ip, DstIP: dst.ip, Proto: row.Proto, Port: row.Port, Seq: row.Seq + 1, NotBefore: now,
		RuleID: row.RuleID, GrantGeneration: row.GrantGen, PolicyVersion: 1, IssuedAt: now}
	if row.Seconds != 0 {
		rc.NotAfter = now + int64(row.Seconds)
	}
	return rc
}

func wantErr(t testing.TB, err, target error, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s：预期失败，实际成功", what)
	}
	if target != nil && !errors.Is(err, target) {
		t.Fatalf("%s：预期错误 %v，实际 %v", what, target, err)
	}
}

func noErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ---------- 1. 正常路径 ----------

func TestHappyPath(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b

	id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
	noErr(t, err)
	if r := a.out(id); r.State != StDraft || r.Revision != 0 {
		t.Fatalf("草稿行 %+v", r)
	}
	// T27：草稿不进待发队列，改草稿也不进。
	noErr(t, a.book.Edit(bg, id, "tcp", 22, h8))
	if n := len(a.pending("")); n != 0 {
		t.Fatalf("草稿出现在待发队列里：%d 条", n)
	}
	if in, out, _, _ := a.eval(); len(in)+len(out) != 0 {
		t.Fatal("草稿不应放行")
	}

	noErr(t, a.book.Submit(bg, a.w, id))
	ra := a.out(id)
	if ra.State != StRequested || ra.Revision != 1 || ra.RuleID != "r-ab-22" || ra.GrantGen != 1 {
		t.Fatalf("提交后出口行 %+v", ra)
	}
	if ra.Expires != l.clk.Now().Add(DefaultPendingTTL).Unix() {
		t.Fatalf("待处理截止 %d", ra.Expires)
	}
	po := a.pending(b.id)
	if len(po) != 1 || po[0].Kind != KindRequest || po[0].RequestID != id {
		t.Fatalf("待发队列 %+v", po)
	}
	// 送达之前 B 一无所知。
	if rows, _ := b.book.Inbound(bg); len(rows) != 0 {
		t.Fatalf("送达之前 B 已有入口行：%+v", rows)
	}
	if len(a.evalOut()) != 0 {
		t.Fatal("等待批准时不应放行出站")
	}

	if ch, _ := l.deliver(a, b); ch {
		t.Fatal("新申请不应让 B 的有效规则变化")
	}
	if len(a.pending("")) != 0 {
		t.Fatal("送达后应出队")
	}
	rb := b.in(id)
	if rb.State != StPending || rb.Peer != a.id || rb.Port != 22 || rb.Seconds != h8 || rb.Revision != 1 {
		t.Fatalf("B 的入口行 %+v", rb)
	}
	if len(b.evalIn()) != 0 || len(b.unapplied()) != 0 {
		t.Fatal("待批准时 B 不应放行")
	}

	l.clk.Advance(5 * time.Minute)
	t0 := l.clk.Now().Unix()
	noErr(t, b.book.Approve(bg, b.w, id, h1))
	rb = b.in(id)
	if rb.State != StApproved || rb.Applied || rb.NotBefore != t0 || rb.NotAfter-rb.NotBefore != int64(h1) || rb.Seq == 0 {
		t.Fatalf("批准后入口行 %+v", rb)
	}
	// MarkApplied 之前：没有回执，Unapplied 列出它，Evaluate 的 in 包含它。
	if n := len(b.pending("")); n != 0 {
		t.Fatalf("生效之前待发队列里已有 %d 条", n)
	}
	if u := b.unapplied(); len(u) != 1 || u[0] != id {
		t.Fatalf("Unapplied = %v", u)
	}
	in := b.evalIn()
	if len(in) != 1 || in[0].RequestID != id || in[0].Peer != a.id || in[0].PeerIP != netip.MustParseAddr(a.ip) ||
		in[0].Proto != "tcp" || in[0].Port != 22 || in[0].Until != rb.NotAfter {
		t.Fatalf("B 的入站规则 %+v", in)
	}
	// 回执没到，A 不放行。
	l.deliver(b, a)
	if a.out(id).State != StRequested || len(a.evalOut()) != 0 {
		t.Fatal("回执签出之前 A 不应变成 allowed")
	}

	noErr(t, b.book.MarkApplied(bg, b.w, id))
	if !b.in(id).Applied || len(b.unapplied()) != 0 {
		t.Fatal("MarkApplied 之后应为已生效")
	}
	pb := b.pending(a.id)
	if len(pb) != 1 || pb[0].Kind != KindReceipt {
		t.Fatalf("B 的待发队列 %+v", pb)
	}
	var rc core.Receipt
	noErr(t, core.Verify(pb[0].Raw, tNet, a.w.peerKeys(b.id), &rc))
	if rc.SrcIP != a.ip || rc.DstIP != b.ip || rc.Seq != rb.Seq || rc.NotBefore != rb.NotBefore || rc.NotAfter != rb.NotAfter ||
		rc.Revision != 1 || rc.RuleID != "r-ab-22" || rc.GrantGeneration != 1 || rc.PolicyVersion != 1 {
		t.Fatalf("回执内容 %+v", rc)
	}
	// 重复 MarkApplied 不再签第二份。
	noErr(t, b.book.MarkApplied(bg, b.w, id))
	if p2 := b.pending(a.id); len(p2) != 1 || !bytes.Equal(p2[0].Raw, pb[0].Raw) {
		t.Fatal("重复 MarkApplied 改动了待发队列")
	}

	if _, ch := l.deliver(b, a); ch {
		t.Fatal("deliver 的回复方向不该有变化")
	}
	ra = a.out(id)
	if ra.State != StAllowed || ra.NotBefore != rb.NotBefore || ra.NotAfter != rb.NotAfter || ra.Seq != rb.Seq {
		t.Fatalf("A 的出口行 %+v", ra)
	}
	out := a.evalOut()
	if len(out) != 1 || out[0].RequestID != id || out[0].PeerIP != netip.MustParseAddr(b.ip) || out[0].Port != 22 || out[0].Until != rb.NotAfter {
		t.Fatalf("A 的出站规则 %+v", out)
	}
	if len(a.evalIn()) != 0 || len(b.evalOut()) != 0 {
		t.Fatal("方向反了：A 不应有入站、B 不应有出站")
	}
	// C 与此无关。
	if in, out, _, _ := l.c.eval(); len(in)+len(out) != 0 {
		t.Fatal("C 不应有任何规则")
	}
}

func TestReceiptHandleReportsChanged(t *testing.T) {
	l := newLab(t)
	id := l.request(l.a, l.b, "tcp", 22, h8)
	rc := l.grant(l.b, id, h1)
	ch, err := l.a.recv(l.b, KindReceipt, rc)
	noErr(t, err)
	if !ch {
		t.Fatal("首次采用回执应报告 changed")
	}
}

func TestApproveDuration(t *testing.T) {
	cases := []struct {
		name          string
		proto         string
		port          uint16 // 22：上限 0；443：上限 1h；udp/53：上限 24h
		req, choose   uint64
		want          uint64 // 0 = 永久
		wantPermanent bool
	}{
		{"申请8h本机选1h", "tcp", 22, h8, h1, h1, false},
		{"申请8h本机选24h取申请值", "tcp", 22, h8, h24, h8, false},
		{"申请8h本机选永久取申请值", "tcp", 22, h8, 0, h8, false},
		{"申请1h本机选8h取申请值", "tcp", 22, h1, h8, h1, false},
		{"全为永久", "tcp", 22, 0, 0, 0, true},
		{"申请永久本机选1h", "tcp", 22, 0, h1, h1, false},
		{"申请永久本机选永久受中央上限1h", "tcp", 443, 0, 0, h1, false},
		{"申请24h本机选24h受中央上限1h", "tcp", 443, h24, h24, h1, false},
		{"申请24h本机选8h中央上限24h", "udp", 53, h24, h8, h8, false},
		{"申请24h本机选永久中央上限24h", "udp", 53, h24, 0, h24, false},
		{"申请永久本机选永久中央上限24h", "udp", 53, 0, 0, h24, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			id := l.request(l.a, l.b, tc.proto, tc.port, tc.req)
			t0 := l.clk.Now().Unix()
			l.grant(l.b, id, tc.choose)
			rb := l.b.in(id)
			if rb.NotBefore != t0 {
				t.Fatalf("起点 %d，预期 %d", rb.NotBefore, t0)
			}
			if tc.wantPermanent {
				if rb.NotAfter != 0 {
					t.Fatalf("预期永久，NotAfter=%d", rb.NotAfter)
				}
			} else if got := rb.NotAfter - rb.NotBefore; got != int64(tc.want) {
				t.Fatalf("时长 %d，预期 %d", got, tc.want)
			}
			l.deliver(l.b, l.a)
			ra := l.a.out(id)
			if ra.State != StAllowed || ra.NotBefore != rb.NotBefore || ra.NotAfter != rb.NotAfter {
				t.Fatalf("A 的出口行 %+v 与 B 的 %+v 不一致", ra, rb)
			}
			if out := l.a.evalOut(); len(out) != 1 || out[0].Until != rb.NotAfter {
				t.Fatalf("A 的出站规则 %+v", out)
			}
		})
	}
}

func TestApproveRejectsBadDuration(t *testing.T) {
	l := newLab(t)
	id := l.request(l.a, l.b, "tcp", 22, h8)
	for _, s := range []uint64{1, 60, 7200, h24 + 1, 1 << 40} {
		wantErr(t, l.b.book.Approve(bg, l.b.w, id, s), ErrDuration, fmt.Sprintf("时长 %d", s))
	}
	if l.b.in(id).State != StPending {
		t.Fatal("非法时长不应改变状态")
	}
	wantErr(t, l.b.book.Approve(bg, l.b.w, "req-nope", h1), ErrNotFound, "不存在的申请")
}

func TestDraftEditSubmitValidation(t *testing.T) {
	l := newLab(t)
	a := l.a
	bad := []struct {
		peer, proto string
		port        uint16
		secs        uint64
	}{
		{"", "tcp", 22, h1}, {"dev-b", "icmp", 22, h1}, {"dev-b", "", 22, h1}, {"dev-b", "tcp", 0, h1},
		{"dev-b", "tcp", 22, 1800}, {"dev-b", "TCP", 22, h1},
	}
	for _, c := range bad {
		if _, err := a.book.Draft(bg, c.peer, c.proto, c.port, c.secs); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("Draft(%+v) = %v，预期 ErrBadRequest", c, err)
		}
	}
	id, err := a.book.Draft(bg, "dev-b", "tcp", 22, h1)
	noErr(t, err)
	for _, c := range bad[1:] {
		if err := a.book.Edit(bg, id, c.proto, c.port, c.secs); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("Edit(%+v) = %v，预期 ErrBadRequest", c, err)
		}
	}
	wantErr(t, a.book.Edit(bg, "req-nope", "tcp", 22, h1), ErrNotFound, "改不存在的行")
	wantErr(t, a.book.Submit(bg, a.w, "req-nope"), ErrNotFound, "提交不存在的行")

	// 中央没有覆盖规则：待中央处理。
	id2, err := a.book.Draft(bg, "dev-b", "tcp", 8080, h1)
	noErr(t, err)
	wantErr(t, a.book.Submit(bg, a.w, id2), ErrNoRule, "没有规则")
	// 协议不同也不算覆盖。
	id3, err := a.book.Draft(bg, "dev-b", "udp", 22, h1)
	noErr(t, err)
	wantErr(t, a.book.Submit(bg, a.w, id3), ErrNoRule, "协议不同")
	// 对端身份未知。
	id4, err := a.book.Draft(bg, "dev-x", "tcp", 22, h1)
	noErr(t, err)
	wantErr(t, a.book.Submit(bg, a.w, id4), ErrNoPeer, "对端未知")
	// 还没有策略。
	saved := a.w.Policy
	a.w.Policy = nil
	wantErr(t, a.book.Submit(bg, a.w, id), ErrNoRule, "没有策略")
	a.w.Policy = saved
	for _, x := range []string{id, id2, id3, id4} {
		if r := a.out(x); r.State != StDraft || r.Revision != 0 {
			t.Fatalf("失败的提交改了行 %+v", r)
		}
	}
	if len(a.pending("")) != 0 {
		t.Fatal("失败的提交不应进待发队列")
	}
}

// ---------- 2. 回执与决定的重放、乱序 ----------

func TestReplayOldReceiptAfterWithdraw(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, rc := l.establish(a, b, "tcp", 22, h8, h1)

	noErr(t, b.book.Refuse(bg, b.w, id, 0))
	if len(b.evalIn()) != 0 {
		t.Fatal("撤回后 B 仍放行")
	}
	if ch, _ := l.deliver(b, a); !ch {
		t.Fatal("撤回送达 A 应报告 changed")
	}
	if a.out(id).State != StWithdrawn || len(a.evalOut()) != 0 {
		t.Fatal("撤回送达后 A 仍放行")
	}
	for i := 0; i < 3; i++ {
		ch, err := a.recv(b, KindReceipt, rc)
		wantErr(t, err, ErrStale, "撤回之后重放旧回执")
		if ch {
			t.Fatal("被拒绝的重放不应报告 changed")
		}
	}
	if r := a.out(id); r.State != StWithdrawn || r.NotAfter != 0 || r.NotBefore != 0 {
		t.Fatalf("重放之后出口行 %+v", r)
	}
	if len(a.evalOut()) != 0 {
		t.Fatal("重放旧回执恢复了权限")
	}
}

// 撤回只作用于被撤回的那一行：同一对设备反方向的独立许可照常按自己的范围放行（T28）。
func TestWithdrawLeavesReverseGrant(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	ab, _ := l.establish(a, b, "tcp", 22, h8, h8)
	ba, _ := l.establish(b, a, "tcp", 22, h8, h8)

	noErr(t, b.book.Refuse(bg, b.w, ab, 0))
	l.deliver(b, a)
	if has(b.evalIn(), ab) || has(a.evalOut(), ab) {
		t.Fatal("撤回后 A→B 仍放行")
	}
	if !has(b.evalOut(), ba) || !has(a.evalIn(), ba) {
		t.Fatalf("撤回 A→B 连累了反方向的 B→A：B 出口 %+v，A 入口 %+v", b.evalOut(), a.evalIn())
	}
	if r := a.in(ba); r.State != StApproved {
		t.Fatalf("A 的入口行 %+v", r)
	}
}

func TestReplayReceiptBeforeWithdrawArrives(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, rc := l.establish(a, b, "tcp", 22, h8, h1)

	noErr(t, b.book.Refuse(bg, b.w, id, 0)) // 撤回还在路上
	if _, err := a.recv(b, KindReceipt, rc); err != nil {
		t.Fatalf("撤回到达之前重复的回执应当无害：%v", err)
	}
	l.deliver(b, a)
	if a.out(id).State != StWithdrawn || len(a.evalOut()) != 0 {
		t.Fatal("撤回送达后 A 仍放行")
	}
	_, err := a.recv(b, KindReceipt, rc)
	wantErr(t, err, ErrStale, "撤回之后再重放")
	if a.out(id).State != StWithdrawn || len(a.evalOut()) != 0 {
		t.Fatal("最终状态应为不放行")
	}
}

func TestLateReceiptAfterWithdrawNeverDelivered(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id := l.request(a, b, "tcp", 22, h8)
	rc := l.grant(b, id, h1) // 回执签出但滞留在路上
	noErr(t, b.book.Refuse(bg, b.w, id, 0))
	// 待发队列里只剩撤回：回执已被替换。
	if p := b.pending(a.id); len(p) != 1 || p[0].Kind != KindDecision {
		t.Fatalf("B 的待发队列 %+v", p)
	}
	if ch, _ := l.deliver(b, a); ch {
		t.Fatal("A 从未放行，撤回不应报告 changed")
	}
	if a.out(id).State != StWithdrawn {
		t.Fatalf("状态 %q", a.out(id).State)
	}
	_, err := a.recv(b, KindReceipt, rc)
	wantErr(t, err, ErrStale, "迟到的旧回执")
	if a.out(id).State != StWithdrawn || len(a.evalOut()) != 0 {
		t.Fatal("迟到的旧回执恢复了权限")
	}
}

func TestDuplicateReceiptHarmless(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, rc := l.establish(a, b, "tcp", 22, h8, h1)
	before := *a.out(id)

	l.clk.Advance(10 * time.Minute)
	ch, err := a.recv(b, KindReceipt, rc)
	noErr(t, err)
	if ch {
		t.Fatal("重复回执不应报告 changed")
	}
	after := a.out(id)
	if after.State != StAllowed || after.NotBefore != before.NotBefore || after.NotAfter != before.NotAfter || after.Seq != before.Seq {
		t.Fatalf("重复回执改动了出口行：前 %+v 后 %+v", before, after)
	}
	if out := a.evalOut(); len(out) != 1 || out[0].Until != before.NotAfter {
		t.Fatalf("出站规则 %+v", out)
	}
}

func TestDecisionOnOutbound(t *testing.T) {
	l := newLab(t)
	a, b, c := l.a, l.b, l.c
	id := l.request(a, b, "tcp", 22, h8)
	row := a.out(id)
	dec := func(mod func(*core.Decision)) core.Decision {
		d := core.Decision{NetworkID: tNet, Generation: tGen, RequestID: id, Revision: row.Revision, SrcDeviceID: a.id, DstDeviceID: b.id,
			Proto: "tcp", Port: 22, Action: core.ActionDeny, Seq: 5, PolicyVersion: 1, IssuedAt: l.clk.Now().Unix()}
		if mod != nil {
			mod(&d)
		}
		return d
	}
	now := l.clk.Now().Unix()
	cases := []struct {
		name string
		from *dev
		key  *keystore.Key
		mod  func(*core.Decision)
		want error
	}{
		{"由C签名冒充B", b, c.key, nil, core.ErrUnknownKey},
		{"C签名且经C送来", c, c.key, func(d *core.Decision) { d.DstDeviceID = c.id }, ErrMismatch},
		{"目的端字段不是发送者", b, b.key, func(d *core.Decision) { d.DstDeviceID = c.id }, ErrNotForMe},
		{"源端不是本机", b, b.key, func(d *core.Decision) { d.SrcDeviceID = c.id }, ErrNotForMe},
		{"网络世代不符", b, b.key, func(d *core.Decision) { d.Generation = 2 }, ErrNotForMe},
		{"别的网络", b, b.key, func(d *core.Decision) { d.NetworkID = "net-ffffffffffffffff" }, core.ErrWrongNetwork},
		{"修订不符", b, b.key, func(d *core.Decision) { d.Revision = 2 }, ErrStale},
		{"端口不符", b, b.key, func(d *core.Decision) { d.Port = 23 }, ErrMismatch},
		{"协议不符", b, b.key, func(d *core.Decision) { d.Proto = "udp" }, ErrMismatch},
		{"编号不存在", b, b.key, func(d *core.Decision) { d.RequestID = "req-nope" }, ErrNotFound},
		{"Seq为零", b, b.key, func(d *core.Decision) { d.Seq = 0 }, core.ErrBadGrantObject},
		{"未知动作", b, b.key, func(d *core.Decision) { d.Action = "allow" }, core.ErrBadGrantObject},
		{"批准不以决定的形式被采用", b, b.key, func(d *core.Decision) {
			d.Action, d.NotBefore, d.NotAfter, d.RuleID, d.GrantGeneration = core.ActionApprove, now, now+3600, "r-ab-22", 1
		}, ErrBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch, err := a.recv(tc.from, KindDecision, sign(t, tc.key, dec(tc.mod)))
			wantErr(t, err, tc.want, tc.name)
			if ch {
				t.Fatal("失败的处理不应报告 changed")
			}
			if r := a.out(id); r.State != StRequested || r.Seq != 0 {
				t.Fatalf("失败的处理改了状态 %+v", r)
			}
		})
	}
	// 合法的拒绝被采用；之后更低或相同 Seq 的决定、回执都不被采用。
	ch, err := a.recv(b, KindDecision, sign(t, b.key, dec(nil)))
	noErr(t, err)
	if ch {
		t.Fatal("从未放行的行被拒不应报告 changed")
	}
	if r := a.out(id); r.State != StDenied || r.Seq != 5 {
		t.Fatalf("拒绝后 %+v", r)
	}
	_, err = a.recv(b, KindDecision, sign(t, b.key, dec(func(d *core.Decision) { d.Seq = 4; d.Action = core.ActionWithdraw })))
	wantErr(t, err, ErrStale, "更低 Seq 的决定")
	rc := l.rcObj(a, b, a.out(id))
	rc.Seq = 9 // 即使 Seq 更高，被拒的修订也不会再被批准
	_, err = a.recv(b, KindReceipt, sign(t, b.key, rc))
	wantErr(t, err, ErrStale, "被拒之后同一修订的回执")
	if a.out(id).State != StDenied || len(a.evalOut()) != 0 {
		t.Fatal("被拒之后不应放行")
	}
}

// ---------- 3. 重复批准、终态与新修订 ----------

func TestApproveTwiceKeepsWindow(t *testing.T) {
	l := newLab(t)
	b := l.b
	id := l.request(l.a, b, "tcp", 22, h8)
	noErr(t, b.book.Approve(bg, b.w, id, h1))
	first := *b.in(id)

	l.clk.Advance(20 * time.Minute)
	noErr(t, b.book.Approve(bg, b.w, id, h24))
	if r := b.in(id); r.NotBefore != first.NotBefore || r.NotAfter != first.NotAfter || r.Seq != first.Seq || r.Applied {
		t.Fatalf("重复批准改了行：前 %+v 后 %+v", first, r)
	}
	noErr(t, b.book.MarkApplied(bg, b.w, id))
	p1 := b.pending(l.a.id)

	l.clk.Advance(20 * time.Minute)
	noErr(t, b.book.Approve(bg, b.w, id, 0))
	r := b.in(id)
	if r.NotBefore != first.NotBefore || r.NotAfter != first.NotAfter || r.Seq != first.Seq || !r.Applied {
		t.Fatalf("生效后重复批准改了行 %+v", r)
	}
	if p2 := b.pending(l.a.id); len(p2) != 1 || !bytes.Equal(p1[0].Raw, p2[0].Raw) {
		t.Fatal("重复批准改了待发的回执")
	}
	// 源端重送同一修订（重连）也不改起止，回的是同一份回执。
	l.deliver(b, l.a)
	l.clk.Advance(5 * time.Minute)
	noErr(t, l.a.book.Resync(bg, b.id))
	l.deliver(l.a, b)
	if r := b.in(id); r.NotBefore != first.NotBefore || r.NotAfter != first.NotAfter || r.Seq != first.Seq || !r.Applied || r.State != StApproved {
		t.Fatalf("重送之后入口行 %+v", r)
	}
	if ra := l.a.out(id); ra.NotBefore != first.NotBefore || ra.NotAfter != first.NotAfter {
		t.Fatalf("重送之后出口行 %+v", ra)
	}
}

func TestTerminalDecisionNeedsNewRevision(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		name := "拒绝"
		if withdraw {
			name = "撤回"
		}
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			a, b := l.a, l.b
			id := l.request(a, b, "tcp", 22, h8)
			var oldRc []byte
			if withdraw {
				oldRc = l.grant(b, id, h1)
				l.deliver(b, a)
			}
			noErr(t, b.book.Refuse(bg, b.w, id, 0))
			wantState := StDenied
			if withdraw {
				wantState = StWithdrawn
			}
			if st := b.in(id).State; st != wantState {
				t.Fatalf("B 的状态 %q，预期 %q", st, wantState)
			}
			seqRefuse := b.in(id).Seq
			// 同一修订不能再批准。
			for _, s := range []uint64{h1, 0} {
				wantErr(t, b.book.Approve(bg, b.w, id, s), ErrState, "终态之后再批准")
			}
			noErr(t, b.book.MarkApplied(bg, b.w, id)) // 文档：其间已被拒绝或撤回则什么也不做
			if r := b.in(id); r.State != wantState || r.Applied || len(b.evalIn()) != 0 {
				t.Fatalf("终态被改动 %+v", r)
			}
			l.deliver(b, a)
			if st := a.out(id).State; st != wantState {
				t.Fatalf("A 的状态 %q，预期 %q", st, wantState)
			}
			// 源端重送同一修订也不能让它回到待批准。
			noErr(t, a.book.Resync(bg, b.id))
			l.deliver(a, b)
			if st := b.in(id).State; st != wantState {
				t.Fatalf("重送之后 B 的状态 %q", st)
			}

			// A 提交新的修订，B 重新批准。
			l.clk.Advance(time.Minute)
			noErr(t, a.book.Submit(bg, a.w, id))
			if r := a.out(id); r.Revision != 2 || r.State != StRequested {
				t.Fatalf("重新提交后 %+v", r)
			}
			if oldRc != nil {
				// 旧修订的回执不能套到新修订上。
				_, err := a.recv(b, KindReceipt, oldRc)
				wantErr(t, err, ErrStale, "旧修订的回执")
				if a.out(id).State != StRequested {
					t.Fatal("旧回执改了新修订的状态")
				}
			}
			l.deliver(a, b)
			rb := b.in(id)
			if rb.State != StPending || rb.Revision != 2 || rb.NotBefore != 0 || rb.NotAfter != 0 || rb.Applied {
				t.Fatalf("新修订到达后 B 的行 %+v", rb)
			}
			if len(b.evalIn()) != 0 || len(a.evalOut()) != 0 {
				t.Fatal("新修订未批准前不应放行")
			}
			if oldRc != nil {
				_, err := a.recv(b, KindReceipt, oldRc)
				wantErr(t, err, ErrStale, "旧修订的回执（新修订已送达）")
			}
			t1 := l.clk.Now().Unix()
			l.grant(b, id, h1)
			l.deliver(b, a)
			ra, rb := a.out(id), b.in(id)
			if ra.State != StAllowed || rb.Seq <= seqRefuse || ra.Seq != rb.Seq || ra.NotBefore != t1 || ra.NotAfter != t1+int64(h1) {
				t.Fatalf("重新批准后 A %+v，B %+v", ra, rb)
			}
			if !has(a.evalOut(), id) || !has(b.evalIn(), id) {
				t.Fatal("重新批准后两端应放行")
			}
			if oldRc != nil {
				_, err := a.recv(b, KindReceipt, oldRc)
				wantErr(t, err, ErrStale, "旧修订的回执（新修订已获准）")
				if r := a.out(id); r.NotBefore != t1 {
					t.Fatal("旧回执改了起点")
				}
			}
		})
	}
}

// ---------- 4. 拒绝与撤回的原子性 ----------

func TestRefuseAtomicAndIdempotent(t *testing.T) {
	cases := []struct {
		name       string
		prep       func(l *lab, id string)
		wantAction string
		wantState  string
	}{
		{"待批准→拒绝", func(*lab, string) {}, core.ActionDeny, StDenied},
		{"已批准未生效→撤回", func(l *lab, id string) { noErr(l.t, l.b.book.Approve(bg, l.b.w, id, h1)) }, core.ActionWithdraw, StWithdrawn},
		{"已生效回执未送达→撤回", func(l *lab, id string) { l.grant(l.b, id, h1) }, core.ActionWithdraw, StWithdrawn},
		{"已生效回执已送达→撤回", func(l *lab, id string) { l.grant(l.b, id, h1); l.deliver(l.b, l.a) }, core.ActionWithdraw, StWithdrawn},
		// 收紧不依赖中央状态：没有策略、没有状态证明、对端不在名单里也必须能拒绝。
		{"没有中央状态也能撤回", func(l *lab, id string) {
			l.grant(l.b, id, h1)
			l.b.w.Policy, l.b.w.ValidUntil = nil, time.Time{}
			delete(l.b.w.Peers, l.a.id)
		}, core.ActionWithdraw, StWithdrawn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			a, b := l.a, l.b
			id := l.request(a, b, "tcp", 22, h8)
			tc.prep(l, id)
			seqBefore := b.in(id).Seq

			noErr(t, b.book.Refuse(bg, b.w, id, 0))
			r := b.in(id)
			if r.State != tc.wantState || r.Applied || r.Seq <= seqBefore || r.noticeRaw == nil {
				t.Fatalf("拒绝后入口行 %+v", r)
			}
			p := b.pending("")
			if len(p) != 1 || p[0].Kind != KindDecision || p[0].Peer != a.id || p[0].RequestID != id || !bytes.Equal(p[0].Raw, r.noticeRaw) {
				t.Fatalf("决定与待发通知不一致：队列 %d 条", len(p))
			}
			var d core.Decision
			noErr(t, core.Verify(p[0].Raw, tNet, a.w.peerKeys(b.id), &d))
			if d.Action != tc.wantAction || d.Seq != r.Seq || d.Revision != 1 || d.SrcDeviceID != a.id || d.DstDeviceID != b.id || d.Port != 22 {
				t.Fatalf("决定内容 %+v", d)
			}
			if len(b.evalIn()) != 0 || len(b.unapplied()) != 0 {
				t.Fatal("拒绝后仍放行")
			}
			// 幂等。
			l.clk.Advance(time.Minute)
			noErr(t, b.book.Refuse(bg, b.w, id, 0))
			if r2 := b.in(id); r2.State != tc.wantState || r2.Seq != r.Seq || !bytes.Equal(r2.noticeRaw, r.noticeRaw) {
				t.Fatalf("重复拒绝改了行 %+v", r2)
			}
			if p2 := b.pending(""); len(p2) != 1 || !bytes.Equal(p2[0].Raw, p[0].Raw) {
				t.Fatal("重复拒绝改了待发队列")
			}
		})
	}
}

func TestRefuseErrors(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	wantErr(t, b.book.Refuse(bg, b.w, "req-nope", 0), ErrNotFound, "不存在的申请")
	id := l.request(a, b, "tcp", 22, h8)
	noErr(t, a.book.Cancel(bg, a.w, id))
	l.deliver(a, b)
	wantErr(t, b.book.Refuse(bg, b.w, id, 0), ErrState, "已取消的申请")
	if len(b.pending("")) != 0 {
		t.Fatal("失败的拒绝不应进待发队列")
	}
}

// ---------- 5. 目的端对申请的检查 ----------

func TestRequestChecks(t *testing.T) {
	l := newLab(t)
	a, b, c := l.a, l.b, l.c
	now := l.clk.Now()
	type tcase struct {
		name string
		from string
		kind int
		raw  func() []byte
		want error
	}
	req := func(src *dev, key *keystore.Key, mod func(*core.AccessRequest)) func() []byte {
		return func() []byte {
			r := l.reqObj(src, b, "req-check", 1, "tcp", 22)
			if mod != nil {
				mod(&r)
			}
			return sign(t, key, r)
		}
	}
	cases := []tcase{
		{"C签名但声称来自A", a.id, KindRequest, req(a, c.key, nil), core.ErrUnknownKey},
		{"来自C但源端写A", c.id, KindRequest, req(a, c.key, nil), ErrNotForMe},
		{"A签名但经C送来", c.id, KindRequest, req(a, a.key, nil), core.ErrUnknownKey},
		{"目的端不是本机", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.DstDeviceID = c.id }), ErrNotForMe},
		{"别的网络", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.NetworkID = "net-ffffffffffffffff" }), core.ErrWrongNetwork},
		{"网络世代较新", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.Generation = 2 }), ErrNotForMe},
		{"网络世代为零", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.Generation = 0 }), ErrNotForMe},
		{"申请已过期", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) {
			r.IssuedAt, r.ExpiresAt = now.Add(-48*time.Hour).Unix(), now.Add(-time.Second).Unix()
		}), ErrStale},
		{"恰在截止时刻", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) {
			r.IssuedAt, r.ExpiresAt = now.Add(-time.Hour).Unix(), now.Unix()
		}), ErrStale},
		{"签发时间在未来", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) {
			r.IssuedAt, r.ExpiresAt = now.Add(clockSkew+time.Second).Unix(), now.Add(time.Hour).Unix()
		}), ErrStale},
		{"中央没有覆盖规则", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.Port = 9999 }), ErrNoRule},
		{"协议没有覆盖规则", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.Proto = "udp" }), ErrNoRule},
		{"规则编号不符", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.RuleID = "r-ab-443" }), ErrNoRule},
		{"授权世代不符", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.GrantGeneration = 2 }), ErrNoRule},
		{"修订为零", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.Revision = 0 }), core.ErrBadGrantObject},
		{"协议非法", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.Proto = "icmp" }), core.ErrBadGrantObject},
		{"端口为零", a.id, KindRequest, req(a, a.key, func(r *core.AccessRequest) { r.Port = 0 }), core.ErrBadGrantObject},
		{"乱码", a.id, KindRequest, func() []byte { return []byte("not a cose object") }, core.ErrMalformed},
		{"空", a.id, KindRequest, func() []byte { return nil }, nil},
		{"签名被改", a.id, KindRequest, func() []byte {
			raw := req(a, a.key, nil)()
			raw[len(raw)-1] ^= 0x01
			return raw
		}, core.ErrBadSignature},
		{"种类写成回执", a.id, KindReceipt, req(a, a.key, nil), core.ErrWrongMsgType},
		{"种类写成决定", a.id, KindDecision, req(a, a.key, nil), core.ErrWrongMsgType},
		{"种类未知", a.id, 99, req(a, a.key, nil), ErrBadRequest},
		{"种类为零", a.id, 0, req(a, a.key, nil), ErrBadRequest},
		{"发送者不在名单里", "dev-x", KindRequest, req(a, a.key, nil), ErrNoPeer},
		{"发送者是本机自己", b.id, KindRequest, req(a, a.key, nil), ErrNoPeer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply, _, ch, err := b.book.Handle(bg, b.w, tc.from, tc.kind, tc.raw())
			wantErr(t, err, tc.want, tc.name)
			if ch || reply != nil {
				t.Fatal("失败的处理不应有回复或 changed")
			}
			if rows, _ := b.book.Inbound(bg); len(rows) != 0 {
				t.Fatalf("失败的处理留下了入口行 %+v", rows)
			}
			if in, out, _, _ := b.eval(); len(in)+len(out) != 0 {
				t.Fatal("失败的处理不应产生规则")
			}
		})
	}
	// 夹具本身是对的：未改动的申请被接受；时钟偏差内的签发时间也接受。
	_, err := b.recv(a, KindRequest, req(a, a.key, nil)())
	noErr(t, err)
	_, err = b.recv(a, KindRequest, sign(t, a.key, func() core.AccessRequest {
		r := l.reqObj(a, b, "req-skew", 1, "tcp", 22)
		r.IssuedAt = now.Add(clockSkew - time.Second).Unix()
		return r
	}()))
	noErr(t, err)
	if b.in("req-check").State != StPending || b.in("req-skew").State != StPending {
		t.Fatal("合法申请应为待批准")
	}
}

func TestRequestStaleRevisionAndForeignID(t *testing.T) {
	l := newLab(t)
	a, b, c := l.a, l.b, l.c
	id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, id))
	rev1 := a.pending(b.id)[0].Raw
	noErr(t, a.book.Submit(bg, a.w, id))
	l.deliver(a, b)
	if b.in(id).Revision != 2 {
		t.Fatalf("修订 %d", b.in(id).Revision)
	}
	l.grant(b, id, h1)
	before := *b.in(id)

	// 旧修订。
	_, err = b.recv(a, KindRequest, rev1)
	wantErr(t, err, ErrStale, "旧修订")
	// 申请编号属于另一台设备：C 用 A 的编号、更高的修订来申请（C→B:22 有规则）。
	steal := l.reqObj(c, b, id, 9, "tcp", 22)
	reply, _, ch, err := b.book.Handle(bg, b.w, c.id, KindRequest, sign(t, c.key, steal))
	wantErr(t, err, ErrNotForMe, "别人的申请编号")
	if ch || reply != nil {
		t.Fatal("失败的处理不应有回复或 changed")
	}
	// C 用同一修订重送，也拿不到 B 给 A 的回执。
	steal.Revision = 2
	reply, _, _, err = b.book.Handle(bg, b.w, c.id, KindRequest, sign(t, c.key, steal))
	wantErr(t, err, ErrNotForMe, "别人的申请编号（同修订）")
	if reply != nil {
		t.Fatal("把 A 的回执回给了 C")
	}
	after := b.in(id)
	if after.State != StApproved || after.Peer != a.id || after.Revision != 2 || after.Seq != before.Seq ||
		after.NotAfter != before.NotAfter || !after.Applied {
		t.Fatalf("入口行被改动：前 %+v 后 %+v", before, after)
	}
	if in := b.evalIn(); len(in) != 1 || in[0].Peer != a.id {
		t.Fatalf("入站规则 %+v", in)
	}
}

func TestRuleRecreatedWithNewGrantGeneration(t *testing.T) {
	t.Run("旧申请被拒收", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
		noErr(t, err)
		noErr(t, a.book.Submit(bg, a.w, id))
		b.rule("r-ab-22").GrantGeneration = 2 // 删除后重建
		_, _, errs := l.deliverErrs(a, b)
		if len(errs) != 1 || !errors.Is(errs[0], ErrNoRule) {
			t.Fatalf("预期 ErrNoRule，实际 %v", errs)
		}
		if rows, _ := b.book.Inbound(bg); len(rows) != 0 {
			t.Fatal("旧授权世代的申请不应入库")
		}
	})
	t.Run("待批准的行不能再批准", func(t *testing.T) {
		l := newLab(t)
		id := l.request(l.a, l.b, "tcp", 22, h8)
		l.b.rule("r-ab-22").GrantGeneration = 2
		wantErr(t, l.b.book.Approve(bg, l.b.w, id, h1), ErrState, "授权世代已变")
		if l.b.in(id).State != StPending || len(l.b.evalIn()) != 0 {
			t.Fatal("不应批准")
		}
	})
	t.Run("已批准的行立即失效（T30）", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id, rc := l.establish(a, b, "tcp", 22, h8, h1)
		// 另一条已批准未生效的行。
		id2 := l.request(a, b, "tcp", 22, h8)
		noErr(t, b.book.Approve(bg, b.w, id2, h1))

		b.rule("r-ab-22").GrantGeneration = 2
		if in := b.evalIn(); len(in) != 0 {
			t.Fatalf("规则重建后 B 仍放行 %+v", in)
		}
		if u := b.unapplied(); len(u) != 0 {
			t.Fatalf("规则重建后 Unapplied = %v", u)
		}
		a.rule("r-ab-22").GrantGeneration = 2
		if out := a.evalOut(); len(out) != 0 {
			t.Fatalf("规则重建后 A 仍放行 %+v", out)
		}
		// 旧回执、重送都不能恢复。
		_, err := a.recv(b, KindReceipt, rc)
		noErr(t, err) // 逐字节相同的回执本身无害
		noErr(t, a.book.Resync(bg, b.id))
		l.deliver(a, b)
		if len(a.evalOut()) != 0 || len(b.evalIn()) != 0 {
			t.Fatal("重送恢复了旧授权世代下的权限")
		}
		// 规则编号被换掉同理。
		b.rule("r-ab-22").GrantGeneration = 1
		if !has(b.evalIn(), id) {
			t.Fatal("恢复原世代后应重新放行（判定只看当前中央状态）")
		}
		b.rule("r-ab-22").RuleID = "r-ab-22-new"
		if len(b.evalIn()) != 0 {
			t.Fatal("规则编号变化后仍放行")
		}
		// 须重新申请：A 在新世代下提交新修订，B 重新批准。
		b.rule("r-ab-22-new").RuleID = "r-ab-22"
		b.rule("r-ab-22").GrantGeneration = 2
		noErr(t, a.book.Submit(bg, a.w, id))
		if a.out(id).GrantGen != 2 {
			t.Fatal("新修订应带新授权世代")
		}
		l.deliver(a, b)
		l.grant(b, id, h1)
		l.deliver(b, a)
		if !has(a.evalOut(), id) || !has(b.evalIn(), id) {
			t.Fatal("新世代下重新批准后应放行")
		}
	})
}

// ---------- 6. 源端对回执的检查 ----------

func TestReceiptChecks(t *testing.T) {
	l := newLab(t)
	a, b, c := l.a, l.b, l.c
	// 提交两次，使当前修订为 2，便于构造“旧修订”。
	id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, id))
	noErr(t, a.book.Submit(bg, a.w, id))
	l.deliver(a, b)
	row := a.out(id)
	now := l.clk.Now().Unix()

	rc := func(key *keystore.Key, mod func(*core.Receipt)) func() []byte {
		return func() []byte {
			r := l.rcObj(a, b, row)
			if mod != nil {
				mod(&r)
			}
			return sign(t, key, r)
		}
	}
	cases := []struct {
		name string
		from *dev
		kind int
		raw  func() []byte
		want error
	}{
		{"签名被改", b, KindReceipt, func() []byte { raw := rc(b.key, nil)(); raw[len(raw)-1] ^= 0x80; return raw }, core.ErrBadSignature},
		{"载荷被改", b, KindReceipt, func() []byte { raw := rc(b.key, nil)(); raw[len(raw)/2] ^= 0x01; return raw }, nil},
		{"C签名冒充B", b, KindReceipt, rc(c.key, nil), core.ErrUnknownKey},
		{"A自己签名", b, KindReceipt, rc(a.key, nil), core.ErrUnknownKey},
		{"C签名且经C送来", c, KindReceipt, rc(c.key, func(r *core.Receipt) { r.DstDeviceID, r.DstIP = c.id, c.ip }), ErrMismatch},
		{"B签名但经C送来", c, KindReceipt, rc(b.key, nil), core.ErrUnknownKey},
		{"目的端字段不是发送者", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.DstDeviceID = c.id }), ErrNotForMe},
		{"源端不是本机", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.SrcDeviceID = c.id }), ErrNotForMe},
		{"源地址不符", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.SrcIP = c.ip }), ErrMismatch},
		{"目的地址不符", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.DstIP = c.ip }), ErrMismatch},
		{"源与目的地址对调", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.SrcIP, r.DstIP = r.DstIP, r.SrcIP }), ErrMismatch},
		{"时长超过申请", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.NotAfter = r.NotBefore + int64(h8) + 1 }), ErrMismatch},
		{"申请8h却给永久", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.NotAfter = 0 }), ErrMismatch},
		{"已过期", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.NotBefore, r.NotAfter = now-7200, now-3600 }), ErrStale},
		{"恰在截止时刻", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.NotBefore, r.NotAfter = now-3600, now }), ErrStale},
		{"起点在未来", b, KindReceipt, rc(b.key, func(r *core.Receipt) {
			r.NotBefore, r.NotAfter = now+int64(clockSkew.Seconds())+1, now+3600
		}), ErrStale},
		{"旧修订", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.Revision = 1 }), ErrStale},
		{"未来的修订", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.Revision = 3 }), ErrStale},
		{"编号不存在", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.RequestID = "req-nope" }), ErrNotFound},
		{"端口不符", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.Port = 2222 }), ErrMismatch},
		{"协议不符", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.Proto = "udp" }), ErrMismatch},
		{"规则编号不符", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.RuleID = "r-ab-443" }), ErrMismatch},
		{"授权世代不符", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.GrantGeneration = 2 }), ErrMismatch},
		{"网络世代不符", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.Generation = 2 }), ErrNotForMe},
		{"别的网络", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.NetworkID = "net-ffffffffffffffff" }), core.ErrWrongNetwork},
		{"Seq为零", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.Seq = 0 }), core.ErrBadGrantObject},
		{"截止早于起点", b, KindReceipt, rc(b.key, func(r *core.Receipt) { r.NotAfter = r.NotBefore - 1 }), core.ErrBadGrantObject},
		{"种类写成决定", b, KindDecision, rc(b.key, nil), core.ErrWrongMsgType},
		{"种类写成申请", b, KindRequest, rc(b.key, nil), core.ErrWrongMsgType},
		{"乱码", b, KindReceipt, func() []byte { return []byte{0xd2, 0x84, 0x40} }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch, err := a.recv(tc.from, tc.kind, tc.raw())
			wantErr(t, err, tc.want, tc.name)
			if ch {
				t.Fatal("失败的处理不应报告 changed")
			}
			if r := a.out(id); r.State != StRequested || r.Seq != 0 || r.NotBefore != 0 || r.NotAfter != 0 {
				t.Fatalf("失败的处理改了出口行 %+v", r)
			}
			if len(a.evalOut()) != 0 {
				t.Fatal("失败的回执让 A 放行")
			}
		})
	}
	// 夹具本身是对的：未改动的回执被接受。
	ch, err := a.recv(b, KindReceipt, rc(b.key, nil)())
	noErr(t, err)
	if !ch || a.out(id).State != StAllowed || !has(a.evalOut(), id) {
		t.Fatal("合法回执应被采用")
	}
}

func TestReceiptInWrongState(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	check := func(name, id, wantState string) {
		t.Helper()
		row := a.out(id)
		rc := l.rcObj(a, b, row)
		if rc.Revision == 0 { // 从未提交：没有修订号、规则可填，补成格式合法的回执
			rc.Revision, rc.RuleID, rc.GrantGeneration = 1, "r-ab-22", 1
		}
		rc.Seq = row.Seq + 100
		ch, err := a.recv(b, KindReceipt, sign(t, b.key, rc))
		wantErr(t, err, ErrStale, name)
		if ch || a.out(id).State != wantState || has(a.evalOut(), id) {
			t.Fatalf("%s：回执被采用", name)
		}
	}
	// 从未提交的草稿（修订 0）。
	d0, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
	noErr(t, err)
	check("从未提交的草稿", d0, StDraft)
	// 已发出又改回草稿（修订 1）。
	d1 := l.request(a, b, "tcp", 22, h8)
	noErr(t, a.book.Edit(bg, d1, "tcp", 22, h1))
	check("改回草稿", d1, StDraft)
	// 已取消。
	d2 := l.request(a, b, "tcp", 22, h8)
	noErr(t, a.book.Cancel(bg, a.w, d2))
	check("已取消", d2, StCancelled)
	// 已被拒绝。
	d3 := l.request(a, b, "tcp", 22, h8)
	noErr(t, b.book.Refuse(bg, b.w, d3, 0))
	l.deliver(b, a)
	check("已被拒绝", d3, StDenied)
	// 待处理已过期并被整理。
	d4 := l.request(a, b, "tcp", 22, h8)
	l.clk.Advance(DefaultPendingTTL)
	noErr(t, a.book.Sweep(bg))
	check("待处理已过期", d4, StExpired)
}

// ---------- 7. 修改 ----------

func TestEditAfterAllowed(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, rc := l.establish(a, b, "tcp", 22, h1, h1)

	noErr(t, a.book.Edit(bg, id, "tcp", 22, h24)) // 扩权：1h → 24h
	ra := a.out(id)
	if ra.State != StDraft || ra.Revision != 1 || ra.NotBefore != 0 || ra.NotAfter != 0 || ra.Seconds != h24 {
		t.Fatalf("修改后出口行 %+v", ra)
	}
	if out := a.evalOut(); len(out) != 0 {
		t.Fatalf("修改后 A 仍放行 %+v", out)
	}
	if len(a.pending("")) != 0 {
		t.Fatal("修改本身不应发出任何东西")
	}
	// 旧回执（同一修订号）不能把草稿变回 allowed。
	_, err := a.recv(b, KindReceipt, rc)
	wantErr(t, err, ErrStale, "草稿状态下重放旧回执")
	if a.out(id).State != StDraft || len(a.evalOut()) != 0 {
		t.Fatal("旧回执恢复了已修改的许可")
	}
	if has(b.evalIn(), id) {
		t.Log("设计观察：A 修改后、重新提交前，B 不知情，旧范围的入站仍放行（Edit 不通知目的端）")
	}

	noErr(t, a.book.Submit(bg, a.w, id))
	ch, _ := l.deliver(a, b)
	if !ch {
		t.Fatal("新修订顶掉已批准的行，B 应报告 changed")
	}
	rb := b.in(id)
	if rb.State != StPending || rb.Revision != 2 || rb.Seconds != h24 || rb.Applied || rb.NotBefore != 0 || rb.NotAfter != 0 {
		t.Fatalf("新修订到达后 B 的行 %+v", rb)
	}
	if in := b.evalIn(); len(in) != 0 {
		t.Fatalf("新修订未批准前 B 仍放行 %+v", in)
	}
	if len(b.unapplied()) != 0 || len(b.pending("")) != 0 {
		t.Fatal("旧批准的残留")
	}
	_, err = a.recv(b, KindReceipt, rc)
	wantErr(t, err, ErrStale, "旧修订的回执")
	if len(a.evalOut()) != 0 {
		t.Fatal("重新批准之前 A 不应放行")
	}
	// 重新批准。
	l.grant(b, id, h24)
	l.deliver(b, a)
	if r := a.out(id); r.State != StAllowed || r.NotAfter-r.NotBefore != int64(h24) {
		t.Fatalf("重新批准后 %+v", r)
	}
}

func TestEditChangesPortAndRule(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, h8, h8)
	noErr(t, a.book.Edit(bg, id, "tcp", 443, h8))
	noErr(t, a.book.Submit(bg, a.w, id))
	if r := a.out(id); r.RuleID != "r-ab-443" || r.Port != 443 || r.Revision != 2 {
		t.Fatalf("改端口后 %+v", r)
	}
	if ch, _ := l.deliver(a, b); !ch {
		t.Fatal("B 应报告 changed")
	}
	rb := b.in(id)
	if rb.State != StPending || rb.Port != 443 || rb.RuleID != "r-ab-443" {
		t.Fatalf("B 的行 %+v", rb)
	}
	if len(b.evalIn()) != 0 {
		t.Fatal("改端口后旧端口仍放行")
	}
	l.grant(b, id, h8)
	l.deliver(b, a)
	in := b.evalIn()
	if len(in) != 1 || in[0].Port != 443 || in[0].Until-b.in(id).NotBefore != int64(h1) {
		t.Fatalf("新端口的规则 %+v（中央上限 1h）", in)
	}
}

// ---------- 8. 取消 ----------

func TestCancelDraft(t *testing.T) {
	l := newLab(t)
	a := l.a
	id, err := a.book.Draft(bg, l.b.id, "tcp", 22, h8)
	noErr(t, err)
	noErr(t, a.book.Cancel(bg, a.w, id))
	if _, err := a.book.OutRow(bg, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("草稿取消后应删除，实际 %v", err)
	}
	if len(a.pending("")) != 0 {
		t.Fatal("取消草稿不应进待发队列")
	}
	wantErr(t, a.book.Cancel(bg, a.w, id), ErrNotFound, "再次取消")
	wantErr(t, a.book.Cancel(bg, a.w, "req-nope"), ErrNotFound, "取消不存在的行")
}

func TestCancelSubmitted(t *testing.T) {
	t.Run("对端尚未见过", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
		noErr(t, err)
		noErr(t, a.book.Submit(bg, a.w, id))
		noErr(t, a.book.Cancel(bg, a.w, id))
		p := a.pending(b.id)
		if len(p) != 1 || p[0].Kind != KindRequest {
			t.Fatalf("待发队列 %+v", p)
		}
		var req core.AccessRequest
		noErr(t, core.Verify(p[0].Raw, tNet, b.w.peerKeys(a.id), &req))
		if !req.Cancelled || req.Revision != 2 {
			t.Fatalf("取消修订 %+v", req)
		}
		if ch, _ := l.deliver(a, b); ch {
			t.Fatal("B 没见过这条申请，不应报告 changed")
		}
		// 取消留下一行作水位：迟到的旧修订不能再被当成新申请。
		if rows, _ := b.book.Inbound(bg); len(rows) != 1 || rows[0].State != StCancelled || rows[0].Revision != 2 {
			t.Fatalf("B 应留下已取消的水位行 %+v", rows)
		}
	})
	t.Run("对端待批准", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id := l.request(a, b, "tcp", 22, h8)
		noErr(t, a.book.Cancel(bg, a.w, id))
		if r := a.out(id); r.State != StCancelled || r.Revision != 2 {
			t.Fatalf("取消后 %+v", r)
		}
		if ch, _ := l.deliver(a, b); ch {
			t.Fatal("取消待批准的行不应报告 changed")
		}
		if r := b.in(id); r.State != StCancelled || r.Revision != 2 {
			t.Fatalf("B 的行 %+v", r)
		}
		wantErr(t, b.book.Approve(bg, b.w, id, h1), ErrState, "批准已取消的申请")
		if b.in(id).State != StCancelled || len(b.evalIn()) != 0 || len(b.pending("")) != 0 {
			t.Fatal("已取消的申请不应被批准")
		}
	})
	t.Run("已放行", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id, rc := l.establish(a, b, "tcp", 22, h8, h1)
		noErr(t, a.book.Cancel(bg, a.w, id))
		// 本机立即不再使用，不等对端确认。
		if len(a.evalOut()) != 0 || a.out(id).State != StCancelled {
			t.Fatal("取消后 A 仍放行")
		}
		_, err := a.recv(b, KindReceipt, rc)
		wantErr(t, err, ErrStale, "取消后重放旧回执")
		if ch, _ := l.deliver(a, b); !ch {
			t.Fatal("取消已批准的行，B 应报告 changed")
		}
		if r := b.in(id); r.State != StCancelled || r.Applied {
			t.Fatalf("B 的行 %+v", r)
		}
		if len(b.evalIn()) != 0 {
			t.Fatal("取消后 B 仍放行")
		}
		wantErr(t, b.book.Approve(bg, b.w, id, h1), ErrState, "批准已取消的申请")
		noErr(t, b.book.MarkApplied(bg, b.w, id))
		if len(b.pending("")) != 0 || len(b.evalIn()) != 0 {
			t.Fatal("已取消的申请不应产生回执")
		}
		// 幂等；取消之后不能再改、再提交。
		before := a.out(id).Revision
		noErr(t, a.book.Cancel(bg, a.w, id))
		if a.out(id).Revision != before || len(a.pending("")) != 0 {
			t.Fatal("重复取消不应再签新修订")
		}
		wantErr(t, a.book.Submit(bg, a.w, id), ErrState, "取消后提交")
		wantErr(t, a.book.Edit(bg, id, "tcp", 22, h1), ErrState, "取消后修改")
		// 源端重送取消前的旧修订不能让它复活。
		old := l.reqObj(a, b, id, 1, "tcp", 22)
		_, err = b.recv(a, KindRequest, sign(t, a.key, old))
		wantErr(t, err, ErrStale, "取消后重放旧修订")
		if b.in(id).State != StCancelled {
			t.Fatal("旧修订复活了已取消的申请")
		}
	})
	t.Run("改回草稿后取消仍通知对端", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id, _ := l.establish(a, b, "tcp", 22, h8, h1)
		noErr(t, a.book.Edit(bg, id, "tcp", 22, h1))
		noErr(t, a.book.Cancel(bg, a.w, id))
		if a.out(id).State != StCancelled {
			t.Fatalf("已发出过的草稿取消后应保留为 cancelled，实际 %q", a.out(id).State)
		}
		if ch, _ := l.deliver(a, b); !ch {
			t.Fatal("B 应报告 changed")
		}
		if b.in(id).State != StCancelled || len(b.evalIn()) != 0 {
			t.Fatal("B 仍放行")
		}
	})
}

// B 没见过的取消也留下水位：之后到达的、更旧的修订不会被当成新申请收下。
func TestObserveCancelUnseenThenOldRevision(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, id))
	rev1 := a.pending(b.id)[0].Raw
	noErr(t, a.book.Cancel(bg, a.w, id))
	l.deliver(a, b) // 取消先到
	_, err = b.recv(a, KindRequest, rev1)
	if !errors.Is(err, ErrStale) {
		t.Fatalf("取消之后迟到的旧修订应被拒绝，实际 %v（行状态 %q）", err, b.in(id).State)
	}
}

// ---------- 9. 到期 ----------

func TestExpiry(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, h8, h1)
	perm, _ := l.establish(a, b, "udp", 53, h24, h24)

	l.clk.Advance(time.Hour - time.Second)
	if !has(a.evalOut(), id) || !has(b.evalIn(), id) {
		t.Fatal("截止前一秒应仍放行")
	}
	l.clk.Advance(time.Second) // 恰在 NotAfter
	if has(a.evalOut(), id) || has(b.evalIn(), id) {
		t.Fatal("到截止时刻应不再放行")
	}
	if !has(a.evalOut(), perm) || !has(b.evalIn(), perm) {
		t.Fatal("另一条 24h 的许可不应受影响")
	}
	// Sweep 之前状态仍是 allowed/approved（只是索引），判定已按时间拒绝。
	noErr(t, a.book.Sweep(bg))
	noErr(t, b.book.Sweep(bg))
	if st := a.out(id).State; st != StExpired {
		t.Fatalf("A 的状态 %q", st)
	}
	if r := b.in(id); r.State != StExpired || r.Applied {
		t.Fatalf("B 的行 %+v", r)
	}
	if a.out(perm).State != StAllowed || b.in(perm).State != StApproved {
		t.Fatal("Sweep 误伤了未到期的行")
	}
	// 过期后不能在同一修订上再批准；源端重送也不行。
	wantErr(t, b.book.Approve(bg, b.w, id, h1), ErrState, "过期后再批准")
	noErr(t, a.book.Resync(bg, b.id))
	l.deliver(a, b)
	if has(a.evalOut(), id) || has(b.evalIn(), id) {
		t.Fatal("过期后重送恢复了权限")
	}
	// 新修订可以重新获准，起点重新计。
	noErr(t, a.book.Submit(bg, a.w, id))
	l.deliver(a, b)
	t1 := l.clk.Now().Unix()
	l.grant(b, id, h1)
	l.deliver(b, a)
	if r := a.out(id); r.State != StAllowed || r.NotBefore != t1 || !has(a.evalOut(), id) {
		t.Fatalf("重新获准后 %+v", r)
	}
}

func TestExpiryWithoutSweepReplay(t *testing.T) {
	// 不整理也一样：到期后重放原回执不能续命，截止不变。
	l := newLab(t)
	a, b := l.a, l.b
	id, rc := l.establish(a, b, "tcp", 22, h8, h1)
	na := a.out(id).NotAfter
	l.clk.Advance(2 * time.Hour)
	_, _ = a.recv(b, KindReceipt, rc)
	if a.out(id).NotAfter != na || has(a.evalOut(), id) || has(b.evalIn(), id) {
		t.Fatal("到期后重放回执延长了许可")
	}
	noErr(t, b.book.Approve(bg, b.w, id, h24)) // 已批准的行：重复批准不重置
	if b.in(id).NotAfter != na || has(b.evalIn(), id) {
		t.Fatal("到期后重复批准延长了许可")
	}
}

func TestPendingExpiry(t *testing.T) {
	t.Run("未整理直接批准", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id := l.request(a, b, "tcp", 22, h8)
		l.clk.Advance(DefaultPendingTTL - time.Second)
		// 截止前一秒仍可批准（另开一条验证）。
		id2 := l.request(a, b, "tcp", 22, h8)
		l.clk.Advance(time.Second)
		err := b.book.Approve(bg, b.w, id, h1)
		if st := b.in(id).State; st == StApproved || st == StPending && err == nil {
			t.Fatalf("过了待处理截止仍可批准：状态 %q，err=%v", st, err)
		}
		if err == nil {
			t.Logf("设计观察：对已过截止的申请 Approve 返回 nil（行被标为 %q），调用方无法从返回值得知批准没有发生", b.in(id).State)
		}
		if has(b.evalIn(), id) || len(b.unapplied()) != 0 {
			t.Fatal("过期的申请被放行")
		}
		noErr(t, b.book.MarkApplied(bg, b.w, id))
		if len(b.pending("")) != 0 {
			t.Fatal("过期的申请签出了回执")
		}
		noErr(t, b.book.Approve(bg, b.w, id2, h1))
		if b.in(id2).State != StApproved {
			t.Fatal("未过截止的申请应可批准")
		}
	})
	t.Run("整理之后", func(t *testing.T) {
		l := newLab(t)
		a, b := l.a, l.b
		id := l.request(a, b, "tcp", 22, h8)
		l.clk.Advance(DefaultPendingTTL)
		noErr(t, a.book.Sweep(bg))
		noErr(t, b.book.Sweep(bg))
		if a.out(id).State != StExpired || b.in(id).State != StExpired {
			t.Fatalf("整理后 A=%q B=%q", a.out(id).State, b.in(id).State)
		}
		wantErr(t, b.book.Approve(bg, b.w, id, h1), ErrState, "过期后批准")
		wantErr(t, b.book.Refuse(bg, b.w, id, 0), ErrState, "过期后拒绝")
		if len(b.evalIn()) != 0 || len(b.pending("")) != 0 {
			t.Fatal("过期的申请不应有任何效果")
		}
	})
}

// ---------- 10. judge 的各项理由 ----------

func TestJudgeCentralConditions(t *testing.T) {
	// keep：只差可用的状态证明，上游规则保留、闸门不放行（Evaluate 的 keepIn、keepOut）；其余条件不成立时整条去掉。
	cases := []struct {
		name string
		keep bool
		mod  func(l *lab, d, peer *dev)
	}{
		{"没有状态证明", true, func(l *lab, d, _ *dev) { d.w.ValidUntil = time.Time{} }},
		{"状态证明已过期", true, func(l *lab, d, _ *dev) { d.w.ValidUntil = l.clk.Now().Add(-time.Second) }},
		{"状态证明恰在截止时刻", true, func(l *lab, d, _ *dev) { d.w.ValidUntil = l.clk.Now() }},
		{"对端不在名单里", false, func(l *lab, d, peer *dev) { delete(d.w.Peers, peer.id) }},
		// LoadWorld 对“本机已被撤销”给出的是零值 ValidUntil 加 SelfRevoked：不是“只差证明”，不保留。
		{"本机已被撤销", false, func(l *lab, d, _ *dev) { d.w.ValidUntil, d.w.SelfRevoked = time.Time{}, true }},
		{"对端身份已过期", false, func(l *lab, d, peer *dev) {
			p := d.w.Peers[peer.id]
			p.NotAfter = l.clk.Now().Unix()
			d.w.Peers[peer.id] = p
		}},
		{"本机身份已过期", false, func(l *lab, d, _ *dev) { d.w.Self.NotAfter = l.clk.Now().Unix() }},
		{"本机身份尚未生效", false, func(l *lab, d, _ *dev) { d.w.Self.NotBefore = l.clk.Now().Add(time.Hour).Unix() }},
		{"没有策略", false, func(l *lab, d, _ *dev) { d.w.Policy = nil }},
		{"规则被删除", false, func(l *lab, d, _ *dev) { d.w.Policy.Rules = nil }},
		{"规则换了端口", false, func(l *lab, d, _ *dev) { d.rule("r-ab-22").DstPort = 2222 }},
		{"规则换了方向", false, func(l *lab, d, _ *dev) {
			r := d.rule("r-ab-22")
			r.SrcDeviceID, r.DstDeviceID = r.DstDeviceID, r.SrcDeviceID
		}},
		{"授权世代不同", false, func(l *lab, d, _ *dev) { d.rule("r-ab-22").GrantGeneration = 7 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			a, b := l.a, l.b
			id, _ := l.establish(a, b, "tcp", 22, 0, 0) // 永久：只受中央状态约束
			pend := l.request(a, b, "tcp", 22, h8)

			tc.mod(l, b, a)
			if in, out, _, _ := b.eval(); len(in)+len(out) != 0 {
				t.Fatalf("B 侧条件不成立仍放行 in=%+v out=%+v", in, out)
			}
			if has(b.evalKeepIn(), id) != tc.keep || has(b.evalKeepIn(), pend) {
				t.Fatalf("B 的 keepIn 与预期（%v）不符：%+v", tc.keep, b.evalKeepIn())
			}
			row := b.in(id)
			if ok, why := b.book.JudgeIn(b.w, row, l.clk.Now()); ok || why == "" {
				t.Fatalf("JudgeIn = %v %q", ok, why)
			}
			if len(b.unapplied()) != 0 {
				t.Fatal("条件不成立时 Unapplied 不应列出")
			}
			// 条件不成立时也不能批准新的。
			wantErr(t, b.book.Approve(bg, b.w, pend, h1), ErrState, "条件不成立时批准")
			if b.in(pend).State != StPending {
				t.Fatal("条件不成立时批准成功了")
			}
			// A 侧的视图未变，仍放行；改 A 的视图后同样拒绝。
			if !has(a.evalOut(), id) {
				t.Fatal("A 的视图未变，应仍放行")
			}
			tc.mod(l, a, b)
			if in, out, _, _ := a.eval(); len(in)+len(out) != 0 {
				t.Fatalf("A 侧条件不成立仍放行 in=%+v out=%+v", in, out)
			}
			if has(a.evalKeepOut(), id) != tc.keep || has(a.evalKeepOut(), pend) {
				t.Fatalf("A 的 keepOut 与预期（%v）不符：%+v", tc.keep, a.evalKeepOut())
			}
			if ok, why := a.book.JudgeOut(a.w, a.out(id), l.clk.Now()); ok || why == "" {
				t.Fatalf("JudgeOut = %v %q", ok, why)
			}
		})
	}
}

func TestJudgeRecoversWhenWorldRestored(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, 0, 0)
	vu := b.w.ValidUntil
	b.w.ValidUntil, a.w.ValidUntil = time.Time{}, time.Time{}
	if len(a.evalOut())+len(b.evalIn()) != 0 {
		t.Fatal("没有状态证明仍放行")
	}
	// 只差证明：两端都保留上游规则（闸门不放行），已建连接取得新证明后续上（POL-05）。
	if !has(a.evalKeepOut(), id) || !has(b.evalKeepIn(), id) {
		t.Fatal("只差状态证明时应列入 keepOut / keepIn")
	}
	b.w.ValidUntil, a.w.ValidUntil = vu, vu
	if !has(a.evalOut(), id) || !has(b.evalIn(), id) || len(a.evalKeepOut())+len(b.evalKeepIn()) != 0 {
		t.Fatal("状态证明恢复后应重新放行，且不再列入 keep")
	}
	// 永久许可也受状态证明截止约束。
	l.clk.Advance(72 * time.Hour)
	if len(a.evalOut())+len(b.evalIn()) != 0 {
		t.Fatal("过了 ValidUntil 永久许可仍放行")
	}
	// 证明过期期间本机撤回：撤回照常生效，不再保留上游规则。
	noErr(t, b.book.Refuse(bg, b.w, id, 0))
	if has(b.evalKeepIn(), id) {
		t.Fatal("本机已撤回的入口不应保留上游规则")
	}
}

func TestEvaluateSkipsUnparsablePeerIP(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	l.establish(a, b, "tcp", 22, h8, h1)
	p := b.w.Peers[a.id]
	p.VirtualIP = "not-an-ip"
	b.w.Peers[a.id] = p
	if in := b.evalIn(); len(in) != 0 {
		t.Fatalf("对端地址不可解析时不应生成规则 %+v", in)
	}
}

func TestEvaluateOrderAndMultiplePeers(t *testing.T) {
	l := newLab(t)
	a, b, c := l.a, l.b, l.c
	idC, _ := l.establish(c, b, "tcp", 22, h8, h8)
	id53, _ := l.establish(a, b, "udp", 53, h8, h8)
	id443, _ := l.establish(a, b, "tcp", 443, h8, h8)
	id22, _ := l.establish(a, b, "tcp", 22, h8, h8)
	idBA, _ := l.establish(b, a, "tcp", 22, h8, h8)
	in, out, _, _ := b.eval()
	got := []string{}
	for _, e := range in {
		got = append(got, e.RequestID)
	}
	want := []string{id22, id443, id53, idC} // 按对端地址、协议、端口
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("入站顺序 %v，预期 %v", got, want)
	}
	if len(out) != 1 || out[0].RequestID != idBA || out[0].PeerIP != netip.MustParseAddr(a.ip) {
		t.Fatalf("B 的出站 %+v", out)
	}
	// 撤回其中一条不影响其余。
	noErr(t, b.book.Refuse(bg, b.w, id443, 0))
	if in := b.evalIn(); len(in) != 3 || has(in, id443) {
		t.Fatalf("撤回一条后 %+v", in)
	}
}

// ---------- 11. 重新同步 ----------

func TestResyncRestoresAfterRoundTrip(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, h8, h1)
	other, _ := l.establish(a, l.c, "tcp", 22, h8, h1)
	before := *a.out(id)

	noErr(t, a.book.Resync(bg, b.id))
	if has(a.evalOut(), id) {
		t.Fatal("Resync 之后、核对之前 A 不应放行")
	}
	// 只差核对：列入 keepOut（上游规则保留、闸门不放行），已建连接的状态跟踪不丢。
	if !has(a.evalKeepOut(), id) || has(a.evalKeepOut(), other) {
		t.Fatalf("keepOut 应只有等核对的这一条：%+v", a.evalKeepOut())
	}
	if !has(a.evalOut(), other) {
		t.Fatal("Resync(B) 不应影响发往 C 的许可")
	}
	if ok, why := a.book.JudgeOut(a.w, a.out(id), l.clk.Now()); ok || why == "" {
		t.Fatalf("JudgeOut = %v %q", ok, why)
	}
	if a.out(id).State != StAllowed {
		t.Fatal("Resync 不改落盘状态")
	}
	p := a.pending(b.id)
	if len(p) != 1 || p[0].Kind != KindRequest || !bytes.Equal(p[0].Raw, a.out(id).requestRaw) {
		t.Fatalf("Resync 应重新排入申请原文，实际 %d 条", len(p))
	}
	if len(a.pending(l.c.id)) != 0 {
		t.Fatal("Resync(B) 不应给 C 排队")
	}
	l.clk.Advance(10 * time.Minute)
	toCh, fromCh := l.deliver(a, b)
	if toCh {
		t.Fatal("重送同一修订不应让 B 的规则变化")
	}
	if !fromCh {
		t.Fatal("核对完成使 A 的有效规则变化，应报告 changed")
	}
	if !has(a.evalOut(), id) || !has(b.evalIn(), id) || has(a.evalKeepOut(), id) {
		t.Fatal("往返之后应恢复放行，且不再列入 keepOut")
	}
	after := a.out(id)
	if after.NotBefore != before.NotBefore || after.NotAfter != before.NotAfter || after.Seq != before.Seq {
		t.Fatalf("重新同步改了起止：前 %+v 后 %+v", before, after)
	}
}

func TestResyncAfterWithdrawEndsNotAllowed(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, h8, h1)
	noErr(t, b.book.Refuse(bg, b.w, id, 0)) // A 离线，撤回没送到
	noErr(t, a.book.Resync(bg, b.id))
	if has(a.evalOut(), id) {
		t.Fatal("Resync 之后 A 不应放行")
	}
	_, fromCh, errs := l.deliverErrs(a, b)
	if len(errs) != 0 {
		t.Fatalf("重送出错 %v", errs)
	}
	if !fromCh {
		t.Fatal("A 由 allowed 变为撤回，应报告 changed")
	}
	if a.out(id).State != StWithdrawn || has(a.evalOut(), id) || has(b.evalIn(), id) || has(a.evalKeepOut(), id) || has(b.evalKeepIn(), id) {
		t.Fatalf("往返之后 A=%q，应为撤回且不放行，也不再保留上游规则", a.out(id).State)
	}
	// B 待发队列里还有同一份撤回；再送一次不改变结果。
	_, _, errs = l.deliverErrs(b, a)
	if len(errs) != 0 {
		t.Logf("设计观察：重复送达同一份决定返回 %v（重复的回执则返回 nil）；传输层若只在对端成功时才出队，这条通知会一直重试", errs)
	}
	if a.out(id).State != StWithdrawn || has(a.evalOut(), id) {
		t.Fatal("重复的撤回改变了结果")
	}
}

// 重连后必须先同步对端的“最新”决定再恢复出站（synced 的注释、POL-04）。
// 对端已撤回、通知尚未到达时，重放旧回执不是对端的最新决定，不应让出站恢复。
func TestResyncNotSatisfiedByReplayedReceipt(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, rc := l.establish(a, b, "tcp", 22, h8, h1)
	noErr(t, b.book.Refuse(bg, b.w, id, 0)) // 撤回被中间人扣住
	noErr(t, a.book.Resync(bg, b.id))
	if has(a.evalOut(), id) {
		t.Fatal("Resync 之后 A 不应放行")
	}
	_, _ = a.recv(b, KindReceipt, rc) // 中间人重放旧回执
	if has(a.evalOut(), id) {
		t.Fatal("重放的旧回执让 A 在未与对端核对最新决定的情况下恢复了出站（B 其实已撤回）")
	}
}

// ---------- 12. 重启 ----------

func TestRestartSource(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, rc := l.establish(a, b, "tcp", 22, h8, h1)
	draft, err := a.book.Draft(bg, b.id, "tcp", 443, h1)
	noErr(t, err)
	before := *a.out(id)

	a.reopen()
	after := a.out(id)
	if after.State != StAllowed || after.NotBefore != before.NotBefore || after.NotAfter != before.NotAfter ||
		after.Seq != before.Seq || after.Revision != before.Revision || !bytes.Equal(after.noticeRaw, rc) {
		t.Fatalf("重启后出口行 %+v，之前 %+v", after, before)
	}
	if a.out(draft).State != StDraft {
		t.Fatal("草稿应保留")
	}
	if rows, _ := a.book.Outbound(bg); len(rows) != 2 {
		t.Fatalf("重启后出口 %d 行", len(rows))
	}
	if out := a.evalOut(); len(out) != 0 {
		t.Fatalf("重启后未同步就放行 %+v", out)
	}
	noErr(t, a.book.Resync(bg, b.id))
	if len(a.evalOut()) != 0 {
		t.Fatal("Resync 本身不应恢复放行")
	}
	l.deliver(a, b)
	if !has(a.evalOut(), id) {
		t.Fatal("同步后应恢复放行")
	}
	if r := a.out(id); r.NotAfter != before.NotAfter || r.NotBefore != before.NotBefore {
		t.Fatal("重启与同步改了起止")
	}
}

func TestRestartSourceWhileWithdrawn(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id, _ := l.establish(a, b, "tcp", 22, h8, h1)
	a.reopen()
	noErr(t, b.book.Refuse(bg, b.w, id, 0))
	noErr(t, a.book.Resync(bg, b.id))
	_, _, errs := l.deliverErrs(a, b)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if a.out(id).State != StWithdrawn || len(a.evalOut()) != 0 {
		t.Fatal("重启期间被撤回，同步后应为不放行")
	}
}

func TestRestartDestination(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	applied, _ := l.establish(a, b, "tcp", 22, h8, h1)
	unapplied := l.request(a, b, "tcp", 443, h8)
	noErr(t, b.book.Approve(bg, b.w, unapplied, h1))
	denied := l.request(a, b, "udp", 53, h8)
	noErr(t, b.book.Refuse(bg, b.w, denied, 0))
	pendingBefore := b.pending("")
	rowBefore := *b.in(unapplied)

	l.clk.Advance(5 * time.Minute)
	b.reopen()

	// 已批准且已生效：立即放行（目的端是执行点，不依赖对端）。
	in := b.evalIn()
	if !has(in, applied) || !has(in, unapplied) || has(in, denied) || len(in) != 2 {
		t.Fatalf("重启后入站规则 %+v", in)
	}
	// 待发队列在重启后仍在（拒绝通知）。
	pendingAfter := b.pending("")
	if len(pendingAfter) != len(pendingBefore) || len(pendingAfter) != 1 || pendingAfter[0].Kind != KindDecision ||
		!bytes.Equal(pendingAfter[0].Raw, pendingBefore[0].Raw) {
		t.Fatalf("重启后待发队列 %d 条，之前 %d 条", len(pendingAfter), len(pendingBefore))
	}
	// 已批准未生效：仍在 Unapplied 里，MarkApplied 之后恰好一份回执（T31）。
	if u := b.unapplied(); len(u) != 1 || u[0] != unapplied {
		t.Fatalf("重启后 Unapplied = %v", u)
	}
	if r := b.in(unapplied); r.NotBefore != rowBefore.NotBefore || r.NotAfter != rowBefore.NotAfter || r.Seq != rowBefore.Seq || r.Applied {
		t.Fatalf("重启改了批准的起止 %+v", r)
	}
	noErr(t, b.book.MarkApplied(bg, b.w, unapplied))
	noErr(t, b.book.MarkApplied(bg, b.w, unapplied))
	n := 0
	for _, o := range b.pending(a.id) {
		if o.RequestID == unapplied {
			n++
			if o.Kind != KindReceipt {
				t.Fatalf("种类 %d", o.Kind)
			}
			var rc core.Receipt
			noErr(t, core.Verify(o.Raw, tNet, a.w.peerKeys(b.id), &rc))
			if rc.NotBefore != rowBefore.NotBefore || rc.NotAfter != rowBefore.NotAfter || rc.Seq != rowBefore.Seq {
				t.Fatalf("回执的起止与首次批准不一致 %+v", rc)
			}
		}
	}
	if n != 1 || len(b.unapplied()) != 0 {
		t.Fatalf("回执 %d 份，预期恰好 1 份", n)
	}
	l.deliver(b, a)
	if a.out(unapplied).State != StAllowed || a.out(denied).State != StDenied {
		t.Fatalf("送达后 A：%q / %q", a.out(unapplied).State, a.out(denied).State)
	}
	// 重启后序号继续递增，不回退。
	seq := b.in(unapplied).Seq
	noErr(t, b.book.Refuse(bg, b.w, applied, 0))
	if b.in(applied).Seq <= seq {
		t.Fatal("重启后 Seq 没有继续递增")
	}
}

// ---------- 13. 待发队列 ----------

func TestOutbox(t *testing.T) {
	l := newLab(t)
	a, b, c := l.a, l.b, l.c
	id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, id))
	o1 := a.pending(b.id)[0]
	noErr(t, a.book.Submit(bg, a.w, id)) // 修订 2 替换修订 1
	p := a.pending(b.id)
	if len(p) != 1 || bytes.Equal(p[0].Raw, o1.Raw) {
		t.Fatalf("同一申请应只保留最新的对象，实际 %d 条", len(p))
	}
	// 旧对象的送达确认不能删掉新的。
	noErr(t, a.book.Delivered(bg, o1))
	p2 := a.pending(b.id)
	if len(p2) != 1 || !bytes.Equal(p2[0].Raw, p[0].Raw) {
		t.Fatal("旧对象的送达确认删掉了更新的对象")
	}
	// 按对端过滤；空串列出全部。
	idc, err := a.book.Draft(bg, c.id, "tcp", 22, h8)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, idc))
	if len(a.pending(b.id)) != 1 || len(a.pending(c.id)) != 1 || len(a.pending("")) != 2 || len(a.pending("dev-x")) != 0 {
		t.Fatal("PendingFor 过滤不对")
	}
	if a.pending(c.id)[0].RequestID != idc {
		t.Fatal("PendingFor(C) 返回了别人的对象")
	}
	// 重启后仍在。
	a.reopen()
	p3 := a.pending("")
	if len(p3) != 2 || !bytes.Equal(p3[0].Raw, p[0].Raw) {
		t.Fatalf("重启后待发队列 %d 条", len(p3))
	}
	noErr(t, a.book.Delivered(bg, p3[0]))
	noErr(t, a.book.Delivered(bg, p3[0])) // 重复确认无害
	if q := a.pending(""); len(q) != 1 || q[0].RequestID != idc {
		t.Fatalf("出队后 %+v", q)
	}

	// 目的端：回执被撤回替换后，回执的送达确认不能删掉撤回通知。
	rid := l.request(c, b, "tcp", 22, h8)
	l.grant(b, rid, h1)
	oRc := b.pending(c.id)[0]
	noErr(t, b.book.Refuse(bg, b.w, rid, 0))
	noErr(t, b.book.Delivered(bg, oRc))
	q := b.pending(c.id)
	if len(q) != 1 || q[0].Kind != KindDecision {
		t.Fatalf("撤回通知被旧回执的确认删掉了：%+v", q)
	}
	b.reopen()
	if q2 := b.pending(c.id); len(q2) != 1 || !bytes.Equal(q2[0].Raw, q[0].Raw) {
		t.Fatal("撤回通知没有挺过重启")
	}
}

// ---------- 14. 只读打开、列表删除、事件 ----------

func TestOpenWithoutSigner(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	idPending := l.request(a, b, "tcp", 22, h8)
	idApproved := l.request(a, b, "tcp", 443, h8)
	noErr(t, b.book.Approve(bg, b.w, idApproved, h1))

	// 与 qiaod 同时打开同一个库，没有密钥。
	ro, err := Open(bg, b.path, nil, l.clk.Now)
	noErr(t, err)
	defer ro.Close()
	rows, err := ro.Inbound(bg)
	noErr(t, err)
	if len(rows) != 2 {
		t.Fatalf("只读打开看到 %d 行", len(rows))
	}
	if _, err := ro.Outbound(bg); err != nil {
		t.Fatal(err)
	}
	wantErr(t, ro.Approve(bg, b.w, idPending, h1), ErrState, "无密钥批准")
	wantErr(t, ro.Refuse(bg, b.w, idPending, 0), ErrState, "无密钥拒绝")
	wantErr(t, ro.Refuse(bg, b.w, idApproved, 0), ErrState, "无密钥撤回")
	wantErr(t, ro.MarkApplied(bg, b.w, idApproved), ErrState, "无密钥签回执")
	if b.in(idPending).State != StPending || b.in(idApproved).State != StApproved || b.in(idApproved).Applied || len(b.pending("")) != 0 {
		t.Fatal("无密钥的操作改了状态")
	}

	roA, err := Open(bg, a.path, nil, l.clk.Now)
	noErr(t, err)
	defer roA.Close()
	d, err := roA.Draft(bg, b.id, "tcp", 22, h1)
	noErr(t, err)
	wantErr(t, roA.Submit(bg, a.w, d), ErrState, "无密钥提交")
	wantErr(t, roA.Cancel(bg, a.w, idPending), ErrState, "无密钥取消已发出的申请")
	if a.out(idPending).State != StRequested || a.out(d).State != StDraft || len(a.pending("")) != 0 {
		t.Fatal("无密钥的操作改了状态")
	}
	noErr(t, roA.Cancel(bg, a.w, d)) // 草稿可以直接删
	if _, err := a.book.OutRow(bg, d); !errors.Is(err, ErrNotFound) {
		t.Fatal("草稿应被删除")
	}
}

// 申请摘要随修订变化；已结束的行可以从列表删除，仍可能放行的不行；同一申请的新修订重新显示（UX-07、OPS-02）。
func TestDigestAndHide(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	id := l.request(a, b, "tcp", 22, h8)
	d1 := b.in(id).Digest
	if len(d1) != 64 || a.out(id).Digest != d1 {
		t.Fatalf("两端看到的申请摘要应一致：%q %q", d1, a.out(id).Digest)
	}
	wantErr(t, b.book.Hide(bg, true, id), ErrState, "待处理的行不能删")
	noErr(t, b.book.Approve(bg, b.w, id, h1))
	wantErr(t, b.book.Hide(bg, true, id), ErrState, "已批准的行不能删")
	noErr(t, b.book.Refuse(bg, b.w, id, 0))
	noErr(t, b.book.Hide(bg, true, id))
	if rows, _ := b.book.Inbound(bg); len(rows) != 0 {
		t.Fatalf("删除后仍在列表里：%+v", rows)
	}
	if b.in(id).State != StWithdrawn {
		t.Fatal("删除只是不显示，记录与水位要保留")
	}
	wantErr(t, b.book.Hide(bg, true, "no-such"), ErrNotFound, "删不存在的行")
	// 源端改成新修订重新提交：目的端重新显示为待处理，摘要不同。
	noErr(t, a.book.Edit(bg, id, "tcp", 22, h1))
	noErr(t, a.book.Submit(bg, a.w, id))
	l.deliver(a, b)
	rows, _ := b.book.Inbound(bg)
	if len(rows) != 1 || rows[0].State != StPending || rows[0].Digest == d1 || rows[0].Digest == "" {
		t.Fatalf("新修订应重新显示且摘要变化：%+v", rows)
	}
}

func TestEvents(t *testing.T) {
	l := newLab(t)
	b := l.a.book
	add := func(kind, key string, once bool) bool {
		ok, err := b.AddEvent(bg, kind, key, "s", "d", once)
		noErr(t, err)
		return ok
	}
	if !add(EvRequestNew, "req/1/1", true) || add(EvRequestNew, "req/1/1", true) {
		t.Fatal("一次性事件应只记一次")
	}
	if !add(EvSyncFailed, "sync", false) || add(EvSyncFailed, "sync", false) || add(EvSyncFailed, "sync", false) {
		t.Fatal("同类故障未恢复期间应合并")
	}
	evs, err := b.Events(bg, 0, 0)
	noErr(t, err)
	if len(evs) != 2 || evs[1].Count != 3 || evs[1].Resolved != 0 {
		t.Fatalf("事件 = %+v", evs)
	}
	last := evs[1].Seq
	if ch, _ := b.ResolveEvent(bg, "sync"); !ch {
		t.Fatal("应标记已恢复")
	}
	if ch, _ := b.ResolveEvent(bg, "sync"); ch {
		t.Fatal("重复恢复不应有变化")
	}
	evs, _ = b.Events(bg, last, 0)
	if len(evs) != 1 || evs[0].Kind != EvSyncFailed || evs[0].Resolved == 0 {
		t.Fatalf("恢复应作为增量被读到：%+v", evs)
	}
	if !add(EvSyncFailed, "sync", false) {
		t.Fatal("恢复后再次发生应是新事件")
	}
	if add(EvRequestNew, "req/1/1", true) {
		t.Fatal("一次性事件不因别的事件而重复")
	}
}

func TestOpenRejectsWrongPurposeKey(t *testing.T) {
	for _, p := range []core.Purpose{core.PurposeIdentityIssue, core.PurposePolicy, core.PurposeFreshness} {
		k, err := keystore.Generate(p)
		noErr(t, err)
		bk, err := Open(bg, filepath.Join(t.TempDir(), "x.db"), k, nil)
		if err == nil {
			bk.Close()
			t.Fatalf("用途为 %s 的密钥不应能打开授权库", p)
		}
	}
}

// ---------- 15. 并发冒烟 ----------

func TestConcurrentSmoke(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	const n = 16
	ids := make([]string, n)
	raws := make([][]byte, n)
	for i := range ids {
		id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
		noErr(t, err)
		noErr(t, a.book.Submit(bg, a.w, id))
		ids[i] = id
	}
	for _, o := range a.pending(b.id) {
		for i, id := range ids {
			if o.RequestID == id {
				raws[i] = o.Raw
			}
		}
	}

	var wg sync.WaitGroup
	errc := make(chan error, 1024)
	stop := make(chan struct{})
	arrived := make(chan int, n)
	fail := func(format string, args ...any) {
		select {
		case errc <- fmt.Errorf(format, args...):
		default:
		}
	}
	// 送达申请（每条送两次：第二次是重送）。
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(arrived)
		for i := range raws {
			for k := 0; k < 2; k++ {
				if _, _, _, err := b.book.Handle(bg, b.w, a.id, KindRequest, raws[i]); err != nil {
					fail("Handle %d: %v", i, err)
				}
			}
			arrived <- i
		}
	}()
	// 批准、标记生效；偶数号随后撤回。
	var workers sync.WaitGroup
	for wkr := 0; wkr < 3; wkr++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range arrived {
				id := ids[i]
				if err := b.book.Approve(bg, b.w, id, h1); err != nil {
					fail("Approve %d: %v", i, err)
				}
				if err := b.book.Approve(bg, b.w, id, h24); err != nil {
					fail("Approve(2) %d: %v", i, err)
				}
				if err := b.book.MarkApplied(bg, b.w, id); err != nil {
					fail("MarkApplied %d: %v", i, err)
				}
				if i%2 == 0 {
					if err := b.book.Refuse(bg, b.w, id, 0); err != nil {
						fail("Refuse %d: %v", i, err)
					}
				}
			}
		}()
	}
	// 读者：判定、列表、整理、待发队列、拨钟。
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				now := l.clk.Now()
				in, _, _, _, err := b.book.Evaluate(bg, b.w, now)
				if err != nil {
					fail("Evaluate: %v", err)
				}
				for _, e := range in {
					if e.Peer != a.id || e.Port != 22 {
						fail("意外的规则 %+v", e)
					}
				}
				if _, err := b.book.Unapplied(bg, b.w, now); err != nil {
					fail("Unapplied: %v", err)
				}
				if _, err := b.book.PendingFor(bg, ""); err != nil {
					fail("PendingFor: %v", err)
				}
				switch r {
				case 0:
					if err := b.book.Sweep(bg); err != nil {
						fail("Sweep: %v", err)
					}
				case 1:
					l.clk.Advance(time.Millisecond)
					if err := b.book.Resync(bg, a.id); err != nil {
						fail("Resync: %v", err)
					}
				}
			}
		}(r)
	}
	workers.Wait()
	close(stop)
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Error(err)
	}

	in := b.evalIn()
	out := b.pending(a.id)
	if len(out) != n {
		t.Fatalf("待发队列 %d 条，预期每条申请恰好一条（%d）", len(out), n)
	}
	kinds := map[string]int{}
	for _, o := range out {
		kinds[o.RequestID] = o.Kind
	}
	seqs := map[uint64]bool{}
	for i, id := range ids {
		r := b.in(id)
		if seqs[r.Seq] {
			t.Fatalf("Seq %d 重复", r.Seq)
		}
		seqs[r.Seq] = true
		if i%2 == 0 {
			if r.State != StWithdrawn || has(in, id) || kinds[id] != KindDecision {
				t.Fatalf("偶数号 %d：%+v kind=%d", i, r, kinds[id])
			}
		} else if r.State != StApproved || !r.Applied || !has(in, id) || kinds[id] != KindReceipt || r.NotAfter-r.NotBefore != int64(h1) {
			t.Fatalf("奇数号 %d：%+v kind=%d", i, r, kinds[id])
		}
	}
	// 全部送达后 A 的状态与 B 一致。
	l.deliver(b, a)
	for i, id := range ids {
		want := StAllowed
		if i%2 == 0 {
			want = StWithdrawn
		}
		if st := a.out(id).State; st != want {
			t.Fatalf("A 的第 %d 条状态 %q，预期 %q", i, st, want)
		}
	}
	if len(a.evalOut()) != n/2 {
		t.Fatalf("A 的出站规则 %d 条，预期 %d", len(a.evalOut()), n/2)
	}
}

// 通配规则与“全部端口”的授权（ADR 0016）。
func TestWildcardRulesAndAllPortsGrant(t *testing.T) {
	setRules := func(l *lab, rules ...core.Rule) {
		for _, d := range []*dev{l.a, l.b, l.c} {
			d.w.Policy.Rules = append([]core.Rule(nil), rules...)
		}
	}
	def := core.Rule{RuleID: "r-default", GrantGeneration: 1, SrcDeviceID: core.AnyDevice, DstDeviceID: core.AnyDevice, Proto: core.ProtoAny}
	tcpAny := core.Rule{RuleID: "r-tcp-any", GrantGeneration: 1, SrcDeviceID: core.AnyDevice, DstDeviceID: core.AnyDevice, Proto: "tcp", MaxSeconds: h8}

	t.Run("默认规则下申请任意端口与全部端口", func(t *testing.T) {
		l := newLab(t)
		setRules(l, def)
		one, _ := l.establish(l.a, l.b, "udp", 5353, h1, h1)
		if r := l.a.out(one); r.RuleID != "r-default" {
			t.Errorf("具体端口的申请依据的规则是 %q", r.RuleID)
		}
		all, _ := l.establish(l.c, l.b, core.ProtoAny, 0, 0, 0)
		in := l.b.evalIn()
		var got *Effective
		for i := range in {
			if in[i].RequestID == all {
				got = &in[i]
			}
		}
		if got == nil || got.Proto != core.ProtoAny || got.Port != 0 || got.Until != 0 {
			t.Fatalf("全部端口的授权没有按 any/0 永久放行: %+v", got)
		}
		// 撤回全部端口不影响同一目的端上别人的具体端口。
		noErr(t, l.b.book.Refuse(bg, l.b.w, all, 0))
		if has(l.b.evalIn(), all) || !has(l.b.evalIn(), one) {
			t.Error("撤回全部端口后的放行集合不对")
		}
	})

	t.Run("协议通配不覆盖全部端口的申请", func(t *testing.T) {
		l := newLab(t)
		setRules(l, tcpAny)
		id, err := l.a.book.Draft(bg, l.b.id, core.ProtoAny, 0, 0)
		noErr(t, err)
		wantErr(t, l.a.book.Submit(bg, l.a.w, id), ErrNoRule, "tcp/0 的规则下提交全部端口")
		id, err = l.a.book.Draft(bg, l.b.id, "udp", 53, h1)
		noErr(t, err)
		wantErr(t, l.a.book.Submit(bg, l.a.w, id), ErrNoRule, "tcp/0 的规则下提交 udp")
		if sec, ok := l.a.w.Cap(l.a.id, l.b.id, "tcp", 8080); !ok || sec != h8 {
			t.Errorf("tcp/0 的上限: %d %v", sec, ok)
		}
		// 目的端也按自己的规则核：来源端自称有 any/0 的规则没有用。
		setRules(l, def)
		id, err = l.a.book.Draft(bg, l.b.id, core.ProtoAny, 0, 0)
		noErr(t, err)
		noErr(t, l.a.book.Submit(bg, l.a.w, id))
		l.b.w.Policy.Rules = []core.Rule{tcpAny}
		if _, _, errs := l.deliverErrs(l.a, l.b); len(errs) != 1 || !errors.Is(errs[0], ErrNoRule) {
			t.Fatalf("目的端没有 any/0 的规则却收下了全部端口的申请: %v", errs)
		}
	})

	t.Run("更具体的规则优先并带来自己的上限", func(t *testing.T) {
		l := newLab(t)
		named := core.Rule{RuleID: "r-ab-22", GrantGeneration: 1, SrcDeviceID: "dev-a", DstDeviceID: "dev-b", Proto: "tcp", DstPort: 22, MaxSeconds: h1}
		setRules(l, def, tcpAny, named)
		for port, want := range map[uint16]uint64{22: h1, 23: h8} {
			if sec, ok := l.a.w.Cap("dev-a", "dev-b", "tcp", port); !ok || sec != want {
				t.Errorf("tcp/%d 的上限 %d %v，预期 %d", port, sec, ok, want)
			}
		}
		if sec, ok := l.a.w.Cap("dev-a", "dev-b", "udp", 53); !ok || sec != 0 {
			t.Errorf("udp/53 应落到默认规则: %d %v", sec, ok)
		}
		// 管理员后来加了更具体的规则：旧授权依据的规则变了，须重新申请（只紧不松）。
		setRules(l, def)
		id, _ := l.establish(l.a, l.b, "tcp", 22, h8, h8)
		setRules(l, def, named)
		if has(l.a.evalOut(), id) || has(l.b.evalIn(), id) {
			t.Error("命中的规则换了之后旧授权仍在放行")
		}
	})

	t.Run("授权对象不接受 tcp/0", func(t *testing.T) {
		l := newLab(t)
		setRules(l, def)
		for _, c := range []struct {
			proto string
			port  uint16
		}{{"tcp", 0}, {"udp", 0}, {core.ProtoAny, 22}, {"*", 0}} {
			if _, err := l.a.book.Draft(bg, l.b.id, c.proto, c.port, h1); !errors.Is(err, ErrBadRequest) {
				t.Errorf("Draft(%s/%d) = %v", c.proto, c.port, err)
			}
		}
	})
}

// 申请发出后、批准前，覆盖它的规则换了：Rebind 按当前规则签成新修订，目的端才收得下。
// 已批准过的不自动重签；当前没有规则覆盖的原样留着。
func TestRebindPendingRequestWhenRuleChanges(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	def := core.Rule{RuleID: "r-default", GrantGeneration: 1, SrcDeviceID: core.AnyDevice, DstDeviceID: core.AnyDevice, Proto: core.ProtoAny}
	named := l.a.w.Policy.Rules
	a.w.Policy.Rules = []core.Rule{def} // A 还在默认规则上；B 已经换成具体规则
	id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, id))
	if _, _, errs := l.deliverErrs(a, b); len(errs) != 1 || !errors.Is(errs[0], ErrNoRule) {
		t.Fatalf("B 应当拒收依据旧规则的申请: %v", errs)
	}
	if n, err := a.book.Rebind(bg, a.w); err != nil || n != 0 {
		t.Fatalf("规则没变时不应重签: %d %v", n, err)
	}
	a.w.Policy.Rules = named
	n, err := a.book.Rebind(bg, a.w)
	noErr(t, err)
	if r := a.out(id); n != 1 || r.Revision != 2 || r.RuleID != "r-ab-22" || r.State != StRequested {
		t.Fatalf("重签后: n=%d 行=%+v", n, r)
	}
	l.deliver(a, b)
	if r := b.in(id); r.State != StPending || r.Revision != 2 {
		t.Fatalf("B 没有收下新修订: %+v", r)
	}
	// 已批准并生效的：规则再变也不自动重签。
	rc := l.grant(b, id, h1)
	_ = rc
	l.deliver(b, a)
	a.w.Policy.Rules, b.w.Policy.Rules = []core.Rule{def}, []core.Rule{def}
	if n, err := a.book.Rebind(bg, a.w); err != nil || n != 0 || a.out(id).Revision != 2 {
		t.Fatalf("已批准的申请被自动重签: %d %v", n, err)
	}
	if has(a.evalOut(), id) {
		t.Error("依据的规则换了，旧授权仍在放行")
	}
	// 没有规则覆盖：留着不动。
	id2, err := a.book.Draft(bg, b.id, "tcp", 8080, h1)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, id2))
	a.w.Policy.Rules = named
	if n, err := a.book.Rebind(bg, a.w); err != nil || n != 0 || a.out(id2).Revision != 1 {
		t.Fatalf("没有规则覆盖的申请被重签: %d %v", n, err)
	}
}

// UX-03：同一对端之间待处理的申请有上限。来源端超出时不提交（留作草稿）；
// 目的端超出时拒收，来源端留在待发队列里，目的端处理掉一些之后再送就收下。
func TestPendingLimit(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	a.book.SetPendingLimit(2)
	b.book.SetPendingLimit(2)
	id1 := l.request(a, b, "tcp", 22, h1)
	l.request(a, b, "tcp", 443, h1)
	id3, err := a.book.Draft(bg, b.id, "udp", 53, h1)
	noErr(t, err)
	wantErr(t, a.book.Submit(bg, a.w, id3), ErrTooManyPending, "来源端第 3 条")
	if r := a.out(id3); r.State != StDraft || len(a.pending(b.id)) != 0 {
		t.Fatalf("超出上限的提交改了行或进了队列：%+v", r)
	}
	// 发给别的设备不受影响。
	l.request(a, l.c, "tcp", 22, h1)

	// 来源端的上限被改大（例如改过的程序）：目的端自己拒收。
	a.book.SetPendingLimit(5)
	noErr(t, a.book.Submit(bg, a.w, id3))
	q := a.pending(b.id)
	if len(q) != 1 {
		t.Fatalf("待发 %d 份", len(q))
	}
	_, _, _, err = b.book.Handle(bg, b.w, a.id, q[0].Kind, q[0].Raw)
	wantErr(t, err, ErrTooManyPending, "目的端第 3 条")
	if _, err := b.book.InRow(bg, id3); !errors.Is(err, ErrNotFound) {
		t.Fatalf("拒收的申请留下了入口行：%v", err)
	}
	// 目的端拒绝一条之后，重送的那份就收下。
	noErr(t, b.book.Refuse(bg, b.w, id1, 0))
	_, _, _, err = b.book.Handle(bg, b.w, a.id, q[0].Kind, q[0].Raw)
	noErr(t, err)
	if st := b.in(id3).State; st != StPending {
		t.Fatalf("重送后入口行 %q", st)
	}

	// 已在等对方的申请因规则换了而重新签发，不算新提交，不受上限限制。
	a.book.SetPendingLimit(1)
	for i := range a.w.Policy.Rules {
		a.w.Policy.Rules[i].RuleID += "-v2"
	}
	n, err := a.book.Rebind(bg, a.w)
	noErr(t, err)
	if n != 4 { // 发给 B 的三条（B 的拒绝尚未送回 A）与发给 C 的一条
		t.Fatalf("重新签发 %d 条，预期 4", n)
	}
}

// 待批申请的期限可配置（qiaod --request-ttl）：只影响之后签发的申请；目的端按申请里的截止判断。
func TestPendingTTLConfigurable(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	a.book.SetPendingTTL(2 * time.Hour)
	id := l.request(a, b, "tcp", 22, h8)
	if ra := a.out(id); ra.Expires != l.clk.Now().Add(2*time.Hour).Unix() || b.in(id).Expires != ra.Expires {
		t.Fatalf("待处理截止 A=%d B=%d", ra.Expires, b.in(id).Expires)
	}
	l.clk.Advance(2 * time.Hour)
	noErr(t, b.book.Sweep(bg))
	wantErr(t, b.book.Approve(bg, b.w, id, h1), ErrState, "过了配置的期限后批准")
	a.book.SetPendingTTL(0) // 0 取默认值
	id2 := l.request(a, b, "tcp", 22, h8)
	if a.out(id2).Expires != l.clk.Now().Add(DefaultPendingTTL).Unix() {
		t.Fatal("0 没有取默认值")
	}
}

// 终态行的清理：终结、最后改动、待处理截止都早于保留期才删；永久放行着的行不删；
// 删掉之后旧申请再送来按过期拒收，不会变成新的待处理申请；设为 0 不清理。
func TestPruneHistory(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	live, _ := l.establish(a, b, "tcp", 22, 0, 0) // 永久
	id := l.request(a, b, "udp", 53, h8)
	raw := append([]byte(nil), a.out(id).requestRaw...)
	if len(raw) == 0 {
		t.Fatal("取不到申请原文")
	}
	gone := func(d *dev, in bool, id string) bool {
		var err error
		if in {
			_, err = d.book.InRow(bg, id)
		} else {
			_, err = d.book.OutRow(bg, id)
		}
		return errors.Is(err, ErrNotFound)
	}
	l.clk.Advance(DefaultPendingTTL)
	noErr(t, a.book.Sweep(bg))
	noErr(t, b.book.Sweep(bg))
	if a.out(id).State != StExpired || b.in(id).State != StExpired {
		t.Fatal("申请应已过期")
	}
	// 保留期内：还在。
	l.clk.Advance(DefaultHistoryKeep - time.Hour)
	noErr(t, a.book.Sweep(bg))
	noErr(t, b.book.Sweep(bg))
	if gone(a, false, id) || gone(b, true, id) {
		t.Fatal("保留期内就删了")
	}
	// 过了保留期：终态行删掉，放行着的不动。
	l.clk.Advance(2 * time.Hour)
	noErr(t, a.book.Sweep(bg))
	noErr(t, b.book.Sweep(bg))
	if !gone(a, false, id) || !gone(b, true, id) {
		t.Fatal("过了保留期没有删")
	}
	if a.out(live).State != StAllowed || b.in(live).State != StApproved {
		t.Fatal("放行着的行被动了")
	}
	// 旧申请原文再送来：按过期拒收，不成为新的待处理申请。
	if _, err := b.recv(a, KindRequest, raw); !errors.Is(err, ErrStale) {
		t.Fatalf("删行后重送旧申请：%v", err)
	}
	if !gone(b, true, id) {
		t.Fatal("旧申请被当成了新申请")
	}

	// 设为 0：不清理。
	l2 := newLab(t)
	l2.a.book.SetHistoryKeep(0)
	id2 := l2.request(l2.a, l2.b, "udp", 53, h8)
	l2.clk.Advance(DefaultPendingTTL)
	noErr(t, l2.a.book.Sweep(bg))
	l2.clk.Advance(10 * DefaultHistoryKeep)
	noErr(t, l2.a.book.Sweep(bg))
	if gone(l2.a, false, id2) {
		t.Fatal("--history-keep 0 时不应清理")
	}
}

// 待处理期限超过 MaxPendingTTL 的申请不收。
func TestRequestTTLTooLong(t *testing.T) {
	l := newLab(t)
	a, b := l.a, l.b
	a.book.SetPendingTTL(MaxPendingTTL + time.Hour)
	id, err := a.book.Draft(bg, b.id, "tcp", 22, h8)
	noErr(t, err)
	noErr(t, a.book.Submit(bg, a.w, id))
	if _, err := b.recv(a, KindRequest, a.out(id).requestRaw); !errors.Is(err, ErrStale) {
		t.Fatalf("期限过长的申请：%v", err)
	}
}

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/totp"
	"github.com/mumusds/qiao/internal/tunnel"
	"github.com/mumusds/qiao/internal/version"
)

// 本文件是本机受限接口背后的实现（ipc.Backend）。接口的处理协程不直接碰任何状态：
// 每个调用都包成一个函数交给主循环执行，所以本机操作、对端消息、到期核对之间始终是串行的。

// call 把 fn 交给主循环执行并等它做完。
func (d *daemon) call(ctx context.Context, fn func()) error {
	done := make(chan struct{})
	wrapped := func() { defer close(done); fn() }
	t := time.NewTimer(10 * time.Second)
	defer t.Stop()
	select {
	case d.calls <- wrapped:
	case <-ctx.Done():
		return ipc.Errf(ipc.CodeUnavailable, "调用已取消")
	case <-t.C:
		return ipc.Errf(ipc.CodeUnavailable, "本机服务繁忙，请稍后再试")
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ipc.Errf(ipc.CodeUnavailable, "调用已取消；操作可能已经执行，请查看当前状态")
	}
}

// Status 给出此刻的运行状态与两栏。
func (d *daemon) Status(ctx context.Context) (st *ipc.Status, err error) {
	if cerr := d.call(ctx, func() { st, err = d.buildStatus(ctx) }); cerr != nil {
		return nil, cerr
	}
	return
}

func (d *daemon) peerInfo(id string) (name, ip, fp string) {
	b, ok := d.world().Peers[id]
	if !ok {
		return d.names[id], "", ""
	}
	return d.names[id], b.VirtualIP, core.KeyFingerprint(b.AuthPublicKey)
}

func (d *daemon) buildStatus(ctx context.Context) (*ipc.Status, error) {
	now := time.Now()
	w := d.world()
	st := *d.st
	st.UpdatedAt, st.PolicyVersion = now.Unix(), d.loaded.PolicyVersion
	selfName := d.names[d.en.Binding.DeviceID] // 签名的名称对象（UX-01）；还没同步到时用入网时登记的名称
	if selfName == "" {
		selfName = d.en.State.Name
	}
	st.Version = version.Version
	st.Self = ipc.Self{DeviceID: d.en.Binding.DeviceID, Name: selfName, IP: d.en.Binding.VirtualIP,
		Fingerprint: core.KeyFingerprint(d.en.Binding.AuthPublicKey), CertFingerprint: d.en.Binding.CertFingerprint,
		CertNotAfter: d.en.Binding.NotAfter, CertWarn: time.Unix(d.en.Binding.NotAfter, 0).Sub(now) <= d.o.certWarn}
	st.ProofSequence, st.ProofProblem, st.Unfinished, st.Halt = d.loaded.ProofSequence, d.loaded.ProofProblem, d.unfinished, d.halt()
	st.Conflict = conflictText(d.conflicts)
	st.ProofValidUntil = 0
	if !w.ValidUntil.IsZero() {
		st.ProofValidUntil = w.ValidUntil.Unix()
		if !now.Before(w.ValidUntil) {
			st.ProofProblem = "状态证明已过截止时间"
		}
	}
	st.Peers = make([]ipc.Peer, len(d.st.Peers))
	direct := false
	for i, p := range d.st.Peers {
		p.Name = d.names[p.DeviceID]
		st.Peers[i] = p
		direct = direct || p.Path == string(tunnel.PathDirect)
	}
	d.health(&st, now, direct)
	queued, err := d.book.Queued(ctx)
	if err != nil {
		return nil, err
	}
	self := d.en.Binding.DeviceID
	rows := func(list []grants.Row, inbound bool) []ipc.Row {
		out := make([]ipc.Row, 0, len(list))
		for i := range list {
			r := &list[i]
			row := ipc.Row{Row: *r, Direction: "out"}
			src, dst := self, r.Peer
			if inbound {
				row.Direction, src, dst = "in", r.Peer, self
				row.Effective, row.Reason = d.book.JudgeIn(w, r, now)
			} else {
				row.Effective, row.Reason = d.book.JudgeOut(w, r, now)
				if c, ok := d.checks[r.RequestID]; ok {
					row.Service = &c
				}
			}
			row.PeerName, row.PeerIP, row.PeerFingerprint = d.peerInfo(r.Peer)
			row.Digest = cardDigest(r, row.PeerName)
			row.CapSeconds, row.HasRule = w.Cap(src, dst, r.Proto, r.Port)
			row.Stage, row.StageText = ipc.Classify(inbound, r, row.Effective, queued[r.RequestID])
			if inbound && r.State == grants.StApproved && r.Via == grants.ViaOTP {
				row.StageText += " · 凭动态码批准" // 不是本机的人点的（勘误 D4）：让操作者一眼看得出，可随时撤回
			}
			if d.book.IsHeld(!inbound, r.RequestID) {
				row.Stage, row.StageText = ipc.StageApplyFailed, "本机已阻断 · 未写入本机库（未完成）"
			} else if until, ok := d.book.Cut(r.RequestID); ok && inbound && r.State == grants.StApproved {
				row.NotAfter = until
				row.Stage, row.StageText = ipc.StageApplyFailed, "已按新截止执行 · 缩短未写入本机库（未完成）"
			}
			if row.Stage == ipc.StageApplyFailed && d.unfinished != "" {
				row.Reason = d.unfinished
			}
			switch row.Stage {
			case ipc.StageWaitMe:
				st.PendingIn++
			case ipc.StageQueued, ipc.StageWaitPeer:
				st.PendingOut++
			}
			out = append(out, row)
		}
		return out
	}
	outs, err := d.book.Outbound(ctx)
	if err != nil {
		return nil, err
	}
	ins, err := d.book.Inbound(ctx)
	if err != nil {
		return nil, err
	}
	st.PendingIn, st.PendingOut = 0, 0
	st.Outbound, st.Inbound = rows(outs, false), rows(ins, true)
	st.CentralRules = []ipc.CentralRule{}
	if w.Policy != nil {
		for _, r := range w.Policy.Rules {
			st.CentralRules = append(st.CentralRules, ipc.CentralRule{RuleID: r.RuleID, GrantGeneration: r.GrantGeneration,
				Src: r.SrcDeviceID, Dst: r.DstDeviceID, Proto: r.Proto, Port: r.DstPort, MaxSeconds: r.MaxSeconds})
		}
	}
	st.EventSeq, _ = d.book.EventSeq(ctx)
	st.DropOutDst, st.DropOutSrc, st.DropInSrc, _ = d.tn.Drops()
	if st.Audit, err = d.auditState(ctx); err != nil {
		return nil, err
	}
	return &st, nil
}

// auditState 是状态里的审计一项：本机库里的队列情况，加上本进程观察到的中央积压与网关拒收（AUD-04、X04）。
// 后两项只在内存里，取库之后再填：分开填会被库里读出的值整个盖掉。
func (d *daemon) auditState(ctx context.Context) (grants.AuditStatus, error) {
	a, err := d.book.AuditStatus(ctx)
	if err != nil {
		return a, err
	}
	a.Backlog, a.Rejected = d.auditBacklog(), d.auditReject()
	return a, nil
}

// Links 列出连接记录；peer 非空时只列与它之间的，limit 限制条数。
func (d *daemon) Links(ctx context.Context, peer string, limit int) (out []ipc.Link, err error) {
	cerr := d.call(ctx, func() {
		id := ""
		if peer != "" {
			if id, err = d.resolvePeer(peer); err != nil {
				return
			}
		}
		var ls []grants.Link
		if ls, err = d.book.Links(ctx, id, limit); err != nil {
			return
		}
		out = make([]ipc.Link, 0, len(ls))
		for _, l := range ls {
			name, ip, _ := d.peerInfo(l.Peer)
			out = append(out, ipc.Link{Link: l, PeerName: name, PeerIP: ip})
		}
	})
	if cerr != nil {
		return nil, cerr
	}
	return out, err
}

// auditSelf 在主循环里取本机身份：审计的查看与导出都以它为准。
type auditSelf struct {
	id      grants.AuditIdent
	pub     []byte
	trust   core.TrustBundle
	binding []byte
}

func (d *daemon) auditSelf() auditSelf {
	return auditSelf{id: grants.AuditIdent{NetworkID: d.en.Binding.NetworkID, Generation: d.en.Bootstrap.Trust.Generation, DeviceID: d.en.Binding.DeviceID, BootID: d.bootID},
		pub: d.en.Binding.AuditPublicKey, trust: d.en.Bootstrap.Trust, binding: d.en.BindingRaw}
}

// Audit 列出本机授权日志（CL-05、X04）。对端可以是现在的对端的编号、地址或名称；已不在规则里的对端按设备编号原样筛选。
func (d *daemon) Audit(ctx context.Context, f grants.AuditFilter) (*grants.AuditLog, error) {
	var me auditSelf
	if cerr := d.call(ctx, func() {
		me = d.auditSelf()
		if f.Peer != "" {
			if id, err := d.resolvePeer(f.Peer); err == nil {
				f.Peer = id
			}
		}
	}); cerr != nil {
		return nil, cerr
	}
	return d.book.AuditList(ctx, me.id.NetworkID, me.id.DeviceID, me.pub, f)
}

// AuditExport 先封批（本机日志密钥签名，与上传前的封批相同），再逐批写出导出文件。
func (d *daemon) AuditExport(ctx context.Context, w io.Writer) error {
	var me auditSelf
	if cerr := d.call(ctx, func() { me = d.auditSelf() }); cerr != nil {
		return cerr
	}
	if _, err := d.book.AuditSeal(ctx, d.audit, me.id); err != nil {
		return ipc.Errf(ipc.CodeFailed, "封批失败：%v", err)
	}
	n := 0
	if err := d.book.AuditEach(ctx, func([]byte) error { n++; return nil }); err != nil {
		return err
	}
	if n == 0 {
		return ipc.Errf(ipc.CodeFailed, "本机还没有授权事件可导出")
	}
	head := &grants.AuditExport{Format: grants.AuditExportFormat, ExportedAt: time.Now().Unix(), Note: grants.AuditExportNote, Trust: me.trust, Binding: me.binding}
	return grants.WriteAuditExport(w, head, func(fn func([]byte) error) error { return d.book.AuditEach(ctx, fn) })
}

func (d *daemon) Events(ctx context.Context, after int64) (evs []grants.Event, err error) {
	if cerr := d.call(ctx, func() { evs, err = d.book.Events(ctx, after, 0) }); cerr != nil {
		return nil, cerr
	}
	return
}

// Denied 把一次越权调用记为本机事件（T24）。同一账户对同一动作的重复尝试合并计数。
func (d *daemon) Denied(ctx context.Context, c ipc.Caller, action, object string) {
	d.call(ctx, func() {
		key := fmt.Sprintf("ipc/%d/%s", c.UID, action)
		detail := fmt.Sprintf("本机账户 uid %d 试图执行“%s”，已拒绝", c.UID, action)
		if _, err := d.book.AddEvent(ctx, grants.EvIPCDenied, key, object, detail, false); err != nil {
			d.log.Warn("记录越权事件失败", "error", err)
		}
	})
}

// Do 执行一次本机操作。
func (d *daemon) Do(ctx context.Context, c ipc.Caller, op ipc.Op) (res *ipc.OpResult, err error) {
	if cerr := d.call(ctx, func() {
		// 进了主循环就用主循环的上下文（d.run）：调用者中途断开（Ctrl-C、托盘退出）只是不再等结果，
		// 不能让写到一半的操作因为请求上下文取消而失败——重算规则时读库失败会把全部业务规则拿掉一轮。
		run := d.run
		var id string
		if id, err = d.doOp(run, op); err == nil {
			res = &ipc.OpResult{RequestID: id}
		}
		if op.Kind == ipc.OpDeny || op.Kind == ipc.OpWithdraw {
			faultPoint("deny-applied") // 已封住、已落盘、已下发并读回；通知还没发
		}
		d.kickSend(run)
	}); cerr != nil {
		return nil, cerr
	}
	return
}

func (d *daemon) resolvePeer(s string) (string, error) {
	var byName []string
	for _, p := range d.loaded.Peers {
		if p.DeviceID == s || p.IP.String() == s {
			return p.DeviceID, nil
		}
		if n := d.names[p.DeviceID]; n != "" && n == s {
			byName = append(byName, p.DeviceID)
		}
	}
	if len(byName) == 1 {
		return byName[0], nil
	}
	return "", ipc.Errf(ipc.CodeBadRequest, "没有这个对端（须是与本机有中央规则的设备的编号、组网地址或名称）：%s", s)
}

// cardDigest 是本机接口给出的“申请摘要”：签名申请原文的摘要与对端此刻的显示名一起再取 SHA-256。
// 对端改名后它随之变化，按旧卡片给出的修订与摘要不再匹配，待审批卡片须重新展示（UX-01、T19）。
// 修订号来自申请方的签名对象，本机不能改，所以名称放进摘要里。
func cardDigest(r *grants.Row, name string) string {
	if r.Digest == "" {
		return ""
	}
	s := sha256.Sum256([]byte("qiao-card-v1\x00" + r.Digest + "\x00" + name))
	return hex.EncodeToString(s[:])
}

// expect 核对操作者所见的修订与摘要（OPS-02）。must 为真时两者必须给出。
func (d *daemon) expect(r *grants.Row, op ipc.Op, must bool) error {
	if op.ExpectDigest == "" && op.ExpectRevision == 0 {
		if must {
			return ipc.Errf(ipc.CodeBadRequest, "批准须带上所见申请的修订号与摘要")
		}
		return nil
	}
	if op.ExpectRevision != r.Revision || !strings.EqualFold(op.ExpectDigest, cardDigest(r, d.names[r.Peer])) {
		return ipc.Errf(ipc.CodeConflict, "这条申请在你查看之后已经变化（当前修订 %d）：请重新查看后再操作", r.Revision)
	}
	return nil
}

func (d *daemon) doOp(ctx context.Context, op ipc.Op) (string, error) {
	w := d.world()
	rule := func(r *grants.Row) (tunnel.Rule, bool) {
		ip, err := netip.ParseAddr(w.Peers[r.Peer].VirtualIP)
		return tunnel.Rule{Peer: ip, Proto: r.Proto, Port: r.Port}, err == nil
	}
	portOK := func() error {
		if op.Proto == core.ProtoAny {
			if op.Port != 0 {
				return grants.ErrBadRequest // 全部端口（ADR 0016）不带端口号
			}
			return nil
		}
		if op.Port == d.o.controlPort && op.Proto == "tcp" {
			return ipc.Errf(ipc.CodeBadRequest, "这个端口保留给对端控制消息，不能申请")
		}
		if op.Port < 1 || op.Port > 65535 {
			return grants.ErrBadRequest
		}
		return nil
	}
	note := ""
	if op.Note != nil {
		n, err := identity.NormalizeNote(*op.Note)
		if err != nil {
			return "", ipc.Errf(ipc.CodeBadRequest, "%v", err)
		}
		note = n
	}
	// 目的设备的动态码（勘误 D4）：只在提交时有意义。记在内存里，随这份申请送出一次（见 kickSend）。
	if op.OTP != "" {
		if op.Kind != ipc.OpRequest && op.Kind != ipc.OpSubmit && op.Kind != ipc.OpEdit {
			return "", ipc.Errf(ipc.CodeBadRequest, "动态码只能随申请的提交给出")
		}
		if len(op.OTP) != totp.Digits || strings.Trim(op.OTP, "0123456789") != "" {
			return "", ipc.Errf(ipc.CodeBadRequest, "动态码须为 %d 位数字", totp.Digits)
		}
		if op.Proto == core.ProtoAny {
			return "", ipc.Errf(ipc.CodeBadRequest, "全部端口不能凭动态码批准，须由对方的人查看后批准（ADR 0016）；请去掉动态码或改为具体端口")
		}
	}
	// 提交、改动已有记录时带码：先看这条记录本身（op 里可能没有协议端口）。
	if op.OTP != "" && (op.Kind == ipc.OpSubmit || op.Kind == ipc.OpEdit) {
		r, err := d.book.OutRow(ctx, op.ID)
		if err != nil {
			return "", err
		}
		if op.Kind == ipc.OpSubmit && r.Proto == core.ProtoAny {
			return "", ipc.Errf(ipc.CodeBadRequest, "全部端口不能凭动态码批准，须由对方的人查看后批准（ADR 0016）；请去掉动态码")
		}
		if op.Kind == ipc.OpEdit && r.Revision == 0 {
			return "", ipc.Errf(ipc.CodeBadRequest, "这条还是草稿，改动后不会发出：动态码在提交时再给")
		}
	}
	withOTP := func(id string) {
		if op.OTP == "" {
			return
		}
		if r, err := d.book.OutRow(ctx, id); err == nil && r.State == grants.StRequested {
			d.otpOnce[id] = otpOnce{code: op.OTP, rev: r.Revision, at: time.Now()}
		}
	}
	switch op.Kind {
	case ipc.OpDraft, ipc.OpRequest:
		peer, err := d.resolvePeer(op.Peer)
		if err != nil {
			return "", err
		}
		if err := portOK(); err != nil {
			return "", err
		}
		if err := d.book.CheckNotAllowed(ctx, peer, op.Proto, uint16(op.Port)); err != nil {
			return "", err // 已有有效授权：界面定位原行（UX-03）
		}
		id, err := d.book.Draft(ctx, peer, op.Proto, uint16(op.Port), op.Seconds)
		if err != nil {
			return "", err
		}
		if note != "" {
			if err := d.book.SetNote(ctx, id, note); err != nil {
				return "", fmt.Errorf("草稿 %s 已建立但没能写入申请说明：%w", id, err)
			}
		}
		if op.Kind == ipc.OpDraft {
			return id, nil
		}
		if err := d.book.Submit(ctx, w, id); err != nil {
			return "", fmt.Errorf("草稿 %s 已建立但未能提交：%w", id, err)
		}
		withOTP(id)
		return id, nil
	case ipc.OpEdit:
		if err := portOK(); err != nil {
			return "", err
		}
		// 改动已发出的申请会产生新修订：旧修订上的批准随之作废，所以先封出站再改。
		r, err := d.book.OutRow(ctx, op.ID)
		if err != nil {
			return "", err
		}
		if err := d.expect(r, op, false); err != nil {
			return "", err
		}
		sent := r.Revision > 0
		if tr, ok := rule(r); ok {
			d.block(false, tr)
		}
		err = d.book.Edit(ctx, op.ID, op.Proto, uint16(op.Port), op.Seconds)
		if err == nil && op.Note != nil {
			err = d.book.SetNote(ctx, op.ID, note)
		}
		if err == nil && sent {
			// 已发出过的申请改动后立即作为新修订重新提交：目的端据此作废旧范围上的批准，不留下没人用的入站口子。
			if err = d.book.Submit(ctx, w, op.ID); err == nil {
				withOTP(op.ID)
			}
		}
		delete(d.checks, op.ID)
		d.recompute(ctx)
		return op.ID, err
	case ipc.OpSubmit:
		err := d.book.Submit(ctx, w, op.ID)
		if err == nil {
			withOTP(op.ID)
		}
		d.recompute(ctx)
		return op.ID, err
	case ipc.OpCancel:
		r, err := d.book.OutRow(ctx, op.ID)
		if err != nil {
			return "", err
		}
		if tr, ok := rule(r); ok {
			d.block(false, tr) // 先封
		}
		err = d.book.Cancel(ctx, w, op.ID)
		delete(d.checks, op.ID)
		d.recompute(ctx) // 写库失败时这条记录仍判为不放行（held），闸门不会重开
		if grants.Unwritten(err) {
			d.log.Error("取消没能写进本机库，维持停用并自动重试", "request", op.ID, "error", err)
			return "", ipc.Errf(ipc.CodeFailed, "本机已停用这条访问，但没能写入本机库（%v）。重写成功前一直停用；若服务在此之前重启，请再操作一次", err)
		}
		faultPoint("cancel-written")
		return op.ID, err
	case ipc.OpApprove:
		r, err := d.book.InRow(ctx, op.ID)
		if err != nil {
			return "", err
		}
		if err := d.expect(r, op, true); err != nil {
			return "", err
		}
		if err := d.book.Approve(ctx, w, op.ID, op.Seconds); err != nil {
			return "", err
		}
		faultPoint("approve-written")
		d.recompute(ctx)
		if r, err = d.book.InRow(ctx, op.ID); err != nil {
			return "", err
		}
		if !r.Applied {
			return "", ipc.Errf(ipc.CodeFailed, "批准已记录，但规则尚未生效（%s）；生效前不会签发回执，来源端不会显示已允许", d.unfinished)
		}
		return op.ID, nil
	case ipc.OpDeny, ipc.OpWithdraw:
		r, err := d.book.InRow(ctx, op.ID)
		if err != nil {
			return "", err
		}
		if err := d.expect(r, op, false); err != nil {
			return "", err
		}
		// 顺序（POL-04）：先在闸门上封住——新旧流此刻起不再交付；再把决定与待发通知同事务落盘；
		// 然后下发完整规则并读回。通知对端是最后一步，不影响本机已经生效的阻断。
		tr, ok := rule(r)
		if ok {
			d.block(true, tr)
		}
		faultPoint("deny-blocked")
		if err := d.book.Refuse(ctx, w, op.ID, r.Revision); err != nil {
			if grants.Unwritten(err) {
				// 写库失败（磁盘满等）：闸门维持封住，判定一律不放行，每秒自动重写（规格 L279）。
				// 不按库里的旧状态重开；也不记进 d.unfinished——那个字段会随应用回执交给网关，这是本机的决定。
				d.log.Error("拒绝或撤回没能写进本机库，维持阻断并自动重试", "request", op.ID, "error", err)
				return "", ipc.Errf(ipc.CodeFailed, "阻断已在本机生效，但没能写入本机库（%v）。重写成功前一直封住；若服务在此之前重启，请再操作一次", err)
			}
			d.recompute(ctx) // 申请已变或状态不允许：没有新决定，按库里的状态重算
			return "", err
		}
		faultPoint("deny-written")
		d.recompute(ctx)
		if ok && d.tn.IsOpen(true, tr) {
			if other := d.otherApproved(ctx, r); other != "" {
				return "", ipc.Errf(ipc.CodeFailed, "决定已记录；同一来源对同一端口还有一条已批准的申请 %s 在放行，要一并阻断请对它同样操作", other)
			}
			return "", ipc.Errf(ipc.CodeFailed, "决定已记录，但数据面读回仍显示放行：请检查服务日志")
		}
		return op.ID, nil
	case ipc.OpShorten:
		r, err := d.book.InRow(ctx, op.ID)
		if err != nil {
			return "", err
		}
		if err := d.expect(r, op, false); err != nil {
			return "", err
		}
		// 顺序（POL-04 收紧）：新截止先在本机判定里生效并写库，再下发规则、读回闸门上的截止；
		// 更新后的生效回执随后发给来源端。新截止至少在一小时之后，此刻没有流需要立即停止。
		err = d.book.Shorten(ctx, w, op.ID, r.Revision, op.Seconds)
		if err != nil && !grants.Unwritten(err) {
			return "", err
		}
		d.recompute(ctx)
		if err != nil {
			d.log.Error("缩短没能写进本机库，按新截止执行并自动重试", "request", op.ID, "error", err)
			return "", ipc.Errf(ipc.CodeFailed, "新的截止已在本机生效，但没能写入本机库（%v）。重写成功前按新截止执行；若服务在此之前重启，请再操作一次", err)
		}
		faultPoint("shorten-written")
		nr, err := d.book.InRow(ctx, op.ID)
		if err != nil {
			return "", err
		}
		if tr, ok := rule(nr); ok {
			if u := d.tn.OpenUntil(true, tr); u > nr.NotAfter {
				if other := d.otherApproved(ctx, nr); other != "" {
					return "", ipc.Errf(ipc.CodeFailed, "新的截止已记录；同一来源对同一端口还有一条已批准的申请 %s，闸门按较晚的截止放行，要一并缩短请对它同样操作", other)
				}
				return "", ipc.Errf(ipc.CodeFailed, "新的截止已记录，但数据面读回的截止仍更晚：请检查服务日志")
			}
		}
		return op.ID, nil
	case ipc.OpDelete:
		switch op.Direction {
		case "in", "out":
		default:
			return "", ipc.Errf(ipc.CodeBadRequest, "删除须指明 direction 为 in 或 out")
		}
		if err := d.book.Hide(ctx, op.Direction == "in", op.ID); err != nil {
			if errors.Is(err, grants.ErrState) {
				return "", ipc.Errf(ipc.CodeConflict, "这一行仍可能放行，不能直接删除：入口先撤回，出口先取消")
			}
			return "", err
		}
		delete(d.checks, op.ID)
		return op.ID, nil
	}
	return "", ipc.Errf(ipc.CodeBadRequest, "不认识的操作：%s", op.Kind)
}

// Check 对一条出口行做一次连接检查：本机此刻放行、路径可用时，向目的地址与端口发起一次 TCP 连接，
// 区分“有服务应答 / 对端主机拒绝 / 无响应”。同一行在 checkEvery 之内不重复发起（限频）。
func (d *daemon) Check(ctx context.Context, id string) (*ipc.Service, error) {
	var target netip.AddrPort
	var res *ipc.Service
	var err error
	now := time.Now()
	if cerr := d.call(ctx, func() {
		var r *grants.Row
		if r, err = d.book.OutRow(ctx, id); err != nil {
			return
		}
		if c, ok := d.checks[id]; ok && now.Sub(time.Unix(c.At, 0)) < d.o.checkEvery {
			res = &c
			return
		}
		ok, _ := d.book.JudgeOut(d.world(), r, now)
		ip, perr := netip.ParseAddr(d.world().Peers[r.Peer].VirtualIP)
		switch {
		case !ok || perr != nil:
			res = &ipc.Service{State: "not_allowed", At: now.Unix()}
		case r.Proto != "tcp":
			res = &ipc.Service{State: "unsupported", At: now.Unix()}
		case d.tn.Path(ip).State == tunnel.PathNone:
			res = &ipc.Service{State: "no_path", At: now.Unix()}
		default:
			target = netip.AddrPortFrom(ip, r.Port)
			d.checks[id] = ipc.Service{State: "checking", At: now.Unix()} // 占位：检查期间的重复请求不再发起
			return
		}
		d.checks[id] = *res
	}); cerr != nil {
		return nil, cerr
	}
	if err != nil || res != nil {
		return res, err
	}
	state := "open"
	c, derr := hostnet.DialTCPOnDevice(ctx, d.o.tun, d.self, target, 3*time.Second)
	switch {
	case derr == nil:
		c.Close()
	case errors.Is(derr, syscall.ECONNREFUSED):
		state = "refused"
	case ctx.Err() != nil:
		return nil, ctx.Err() // 调用方走了（界面关了、命令被打断）：没测完，不记成“超时”
	default:
		state = "timeout"
	}
	res = &ipc.Service{State: state, At: time.Now().Unix()}
	d.call(context.WithoutCancel(ctx), func() { d.checks[id] = *res })
	return res, nil
}

// noteRequests 为每条新的待处理入站申请记一次事件（OPS-04：一次性请求只通知一次）。
func (d *daemon) noteRequests(ctx context.Context) {
	ins, err := d.book.Inbound(ctx)
	if err != nil {
		return
	}
	for _, r := range ins {
		if r.State != grants.StPending {
			continue
		}
		key := fmt.Sprintf("request/%s/%d", r.RequestID, r.Revision)
		_, ip, _ := d.peerInfo(r.Peer)
		detail := fmt.Sprintf("%s 申请访问本机 %s", ip, control.ScopeText(r.Proto, r.Port, false))
		if _, err := d.book.AddEvent(ctx, grants.EvRequestNew, key, r.RequestID, detail, true); err != nil {
			d.log.Warn("记录事件失败", "error", err)
		}
	}
}

// conditions 把持续性的异常记为事件，恢复时标记已恢复（OPS-04：同类故障合并）。
func (d *daemon) conditions(ctx context.Context) {
	now := time.Now()
	set := func(on bool, kind, key, subject, detail string) {
		if d.alerts[key] == on && d.alertSeen[key] {
			return // 状态没变：未恢复期间不重复计数
		}
		var err error
		if on {
			_, err = d.book.AddEvent(ctx, kind, key, subject, detail, false)
		} else {
			_, err = d.book.ResolveEvent(ctx, key) // 含上次运行留下的未恢复事件
		}
		if err != nil {
			d.log.Warn("记录事件失败", "error", err)
			return
		}
		d.alerts[key], d.alertSeen[key] = on, true
	}
	proofBad := d.loaded.ProofProblem != "" || d.world().ValidUntil.IsZero() || !now.Before(d.world().ValidUntil)
	set(proofBad && d.loaded.PolicyVersion > 0, grants.EvProof, "proof", "", "没有有效的中央状态证明，业务访问全部暂停")
	set(d.unfinished != "", grants.EvApplyFailed, "apply", "", "规则下发未完成，相关范围保持阻断")
	set(d.book.Held() > 0, grants.EvApplyFailed, "held", "", "拒绝、撤回、取消或缩短还没写进本机库，相关范围保持收紧并自动重写")
	set(d.halt() != "", grants.EvHalt, "halt", "", "业务访问全部暂停："+d.halt())
	set(len(d.conflicts) > 0, grants.EvConflict, "conflict", "", "组网网段冲突："+conflictText(d.conflicts)+"。"+ipc.ConflictText)
	storage := d.storageState()
	set(d.syncFails >= controlOfflineAfter && storage == "", grants.EvSyncFailed, "sync", "", "与网关同步连续失败；沿用本机已验证的状态直到截止时间")
	// 本机库写不进时这条事件本身也记不进本机库：托盘与命令行靠状态里的 storage 显示。
	set(storage == ipc.StorageGateway, grants.EvStorage, "storage/gateway", "", ipc.StorageGatewayText)
	set(storage == ipc.StorageLocal, grants.EvStorage, "storage/local", "", ipc.StorageLocalText)
	if a, err := d.auditState(ctx); err == nil {
		set(a.Full, grants.EvAudit, "audit/full", "", "本地已无法记账：审计队列已满，新的申请与批准暂停")
		set(a.Backlog, grants.EvAudit, "audit/backlog", "", "中央积压：审计日志连续几轮没有传到网关")
		set(a.Rejected != "", grants.EvAudit, "audit/rejected", "", "网关拒收本机的审计日志（"+a.Rejected+"），被拒的批次留在本机每轮重试")
		set(a.Warn && !a.Full, grants.EvAudit, "audit/warn", "", "审计队列即将满")
	}
	for _, p := range d.st.Peers {
		down := p.Path == string(tunnel.PathNone) && now.Sub(time.Unix(p.Since, 0)) >= d.o.alertAfter
		detail := p.IP + " 持续没有可用数据路径"
		if p.Reason != "" {
			detail += "：" + p.Reason
		}
		set(down, grants.EvPathDown, "path/"+p.DeviceID, p.DeviceID, detail)
		for _, why := range identityWhy {
			k := identityKey(p.DeviceID, why)
			_, bad := d.idBad[k]
			set(bad, grants.EvIdentityMismatch, k, p.DeviceID, identityText(p.IP, why))
		}
	}
}

// storageState 给出存储故障（T12）：网关答了“存储故障”，或本机库写不进；都没有时为空。这时控制通路是通的。
func (d *daemon) storageState() string {
	switch {
	case d.syncFails > 0 && d.syncWhy == ipc.StorageGateway:
		return ipc.StorageGateway
	case d.syncFails > 0 && d.syncWhy == ipc.StorageLocal, d.book != nil && d.book.StorageHealth().Err != "":
		return ipc.StorageLocal
	}
	return ""
}

// auditBacklog 判断中央积压（规格 L322）：同步正常，审计上传却连续几轮没被网关收下。
func (d *daemon) auditBacklog() bool {
	return d.syncFails == 0 && d.auditFails.Load() >= controlOfflineAfter
}

// health 填写控制面、中继、签名器三项健康与“没有可用数据路径”的诊断（NET-01，故障表 L385～391）。都是本机观察，
// 只用于显示，不参与任何判定：业务是否放行只看授权、证明与证书的截止。
func (d *daemon) health(st *ipc.Status, now time.Time, direct bool) {
	st.Storage = d.storageState()
	st.Control = ipc.Unknown
	switch {
	case d.syncFails > 0 && d.syncWhy != "":
		st.Control = ipc.ControlOnline
	case d.syncFails >= controlOfflineAfter:
		st.Control = ipc.ControlOffline
	case st.LastSyncOK > 0:
		st.Control = ipc.ControlOnline
	}
	switch {
	case st.Gateway != "connected":
		st.Relay = ipc.RelayUnreachable
	case d.relayOff.Load():
		st.Relay = ipc.RelayOff
	default:
		st.Relay = ipc.RelayAvailable
	}
	// 签名器按寿命的三分之一续签（docs/dev/10）。控制通路正常、证明却超过寿命的一半没换新，说明至少错过了一次。
	st.ProofIssuedAt, st.Signer = d.proofIssued, ipc.Unknown
	// 有存储故障时证明换不新不是签名器的事，不下结论。
	if life := d.proofExpires - d.proofIssued; st.Control == ipc.ControlOnline && st.Storage == "" && d.proofIssued > 0 && life > 0 {
		st.Signer = ipc.SignerOK
		if now.Unix()-d.proofIssued > life/2 {
			st.Signer = ipc.SignerLate
		}
	}
	// 控制通路（HTTPS）通，到网关隧道（UDP）不通，与任何对端也没有直连：首版没有可用数据路径，不能只靠 HTTPS 组网。
	st.NoDataPath = st.Control == ipc.ControlOnline && st.Gateway != "connected" && !direct
}

// block 在闸门上先封住一个范围，并让下一次 recompute 无论规则集是否变化都重新下发。
// 同一范围可能另有一条仍然有效的记录（例如对同一端口的第二份申请）：规则集不变时 recompute 不重下发，
// 闸门会一直停在封住的状态，直到别的变化触发下发，表现为“取消一条申请，另一条有效授权也断了”。
func (d *daemon) block(inbound bool, r tunnel.Rule) {
	d.tn.Block(inbound, r)
	d.lastKey = ""
}

// otherApproved 找出与 r 同来源、同协议、同端口、仍在生效的另一条入口记录。
func (d *daemon) otherApproved(ctx context.Context, r *grants.Row) string {
	in, _, _, _, err := d.book.Evaluate(ctx, d.world(), time.Now())
	if err != nil {
		return ""
	}
	for _, e := range in {
		if e.RequestID != r.RequestID && e.Peer == r.Peer && e.Proto == r.Proto && e.Port == r.Port {
			return e.RequestID
		}
	}
	return ""
}

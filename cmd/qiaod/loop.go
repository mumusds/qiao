package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/peerctl"
	"github.com/mumusds/qiao/internal/tunnel"
)

// daemon 是端点服务的主循环状态。除了网络收发（同步、对端控制消息的发送与接收）在各自的协程里，
// 所有判定、落盘与数据面变更都只在主循环这一个协程里做，所以不需要额外的锁，
// 本机操作与对端消息的先后也因此是确定的（T22：并发操作不产生中间态）。
type daemon struct {
	o    options
	log  *slog.Logger
	en   *endpoint.Enrolled
	auth *keystore.Key
	gw   *control.Client
	tn   *tunnel.Tunnel
	book *grants.Book
	self netip.Addr

	loaded     *endpoint.Loaded
	st         *endpoint.Status
	since      map[string]endpoint.PeerStatus
	lastKey    string // 最近一次成功下发的规则集
	unfinished string // 非空：最近一次下发失败，相关范围保持阻断
	ack        []byte // 待随下次同步上交的策略应用确认
	ackFor     string // ack 对应的“版本/结果”，避免重复签
	ackSent    string

	msgs     chan peerMsg
	synced   chan error
	syncBusy bool
	sent     chan []sendResult
	sendBusy bool
	sendMore bool
}

type peerMsg struct {
	from netip.Addr
	kind int
	raw  []byte
	resp chan peerResp
}

type peerResp struct {
	status    int
	reply     []byte
	replyKind int
}

type sendResult struct {
	o         grants.Outgoing
	status    int
	reply     []byte
	replyKind int
	err       error
}

// onPeerConn 在连接协程里运行：把对象交给主循环处理并等结果。
func (d *daemon) onPeerConn(ctx context.Context, from netip.Addr, kind int, raw []byte) (int, []byte, int) {
	m := peerMsg{from: from, kind: kind, raw: raw, resp: make(chan peerResp, 1)}
	t := time.NewTimer(peerctl.IOTimeout / 2)
	defer t.Stop()
	select {
	case d.msgs <- m:
	case <-ctx.Done():
		return peerctl.StatusRetry, nil, 0
	case <-t.C:
		return peerctl.StatusRetry, nil, 0
	}
	select {
	case r := <-m.resp:
		return r.status, r.reply, r.replyKind
	case <-ctx.Done():
		return peerctl.StatusRetry, nil, 0
	}
}

func (d *daemon) world() *grants.World { return d.loaded.World }

// reload 从本机落盘的签名对象重新验证出当前中央状态。出错时得到的是“没有任何对端”的状态：全部拒绝。
func (d *daemon) reload() {
	l, err := endpoint.LoadWorld(d.o.dir, d.en, time.Now())
	if err != nil {
		d.log.Warn("载入中央状态时有问题", "error", err)
		if l.ProofProblem == "" {
			l.ProofProblem = err.Error()
		}
	}
	d.loaded = l
}

func (d *daemon) peerID(ip netip.Addr) (string, bool) {
	for _, p := range d.loaded.Peers {
		if p.IP == ip {
			return p.DeviceID, true
		}
	}
	return "", false
}

func conv(es []grants.Effective) []tunnel.Rule {
	out := make([]tunnel.Rule, 0, len(es))
	for _, e := range es {
		out = append(out, tunnel.Rule{Peer: e.PeerIP, Proto: e.Proto, Port: e.Port})
	}
	return out
}

// recompute 按六项判定算出此刻应放行的规则并交给数据面（POL-01、POL-04）。
//
// 数据面先收紧后放宽（tunnel.SetRules）。放宽成功并从闸门读回之后，才给新批准的入口行签生效回执；
// 任何一步失败，相关范围保持阻断，状态里记“未完成”，下一轮再试。
func (d *daemon) recompute(ctx context.Context) {
	now := time.Now()
	w := d.world()
	in, out, err := d.book.Evaluate(ctx, w, now)
	if err != nil {
		in, out = nil, nil // 读不了授权库：全部阻断
		d.unfinished = "读取授权库失败：" + err.Error()
	}
	var kb strings.Builder
	peers := make([]netip.Addr, 0, len(d.loaded.Peers))
	certs := map[netip.Addr]string{}
	for _, p := range d.loaded.Peers {
		peers = append(peers, p.IP)
		certs[p.IP] = p.CertFingerprint
		fmt.Fprintf(&kb, "p %s %s\n", p.IP, p.CertFingerprint)
	}
	for _, e := range in {
		fmt.Fprintf(&kb, "i %s %s %d\n", e.PeerIP, e.Proto, e.Port)
	}
	for _, e := range out {
		fmt.Fprintf(&kb, "o %s %s %d\n", e.PeerIP, e.Proto, e.Port)
	}
	if key := kb.String(); key != d.lastKey || d.unfinished != "" {
		d.tn.SetPeerCerts(certs)
		if serr := d.tn.SetRules(peers, conv(in), conv(out)); serr != nil {
			d.lastKey = "" // 闸门停在新旧交集上；下一轮重试
			d.unfinished = "下发规则失败：" + serr.Error()
			d.log.Error("下发规则失败，相关范围保持阻断", "error", serr)
			return
		}
		if err == nil {
			d.unfinished = ""
		}
		if key != d.lastKey {
			d.log.Info("规则已更新", "peers", len(peers), "in", len(in), "out", len(out))
		}
		d.lastKey = key
	}
	if err != nil {
		return
	}
	// 新批准的入口：规则确已在闸门上放行，才签回执并通知来源端。
	ids, err := d.book.Unapplied(ctx, w, now)
	if err != nil {
		return
	}
	for _, id := range ids {
		r, err := d.book.InRow(ctx, id)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(w.Peers[r.Peer].VirtualIP)
		if err != nil || !d.tn.IsOpen(true, tunnel.Rule{Peer: ip, Proto: r.Proto, Port: r.Port}) {
			d.unfinished = "批准已记录但规则未能生效：" + id
			continue
		}
		if err := d.book.MarkApplied(ctx, w, id); err != nil {
			d.unfinished = "签发生效回执失败：" + err.Error()
			d.log.Error("签发生效回执失败", "request", id, "error", err)
			continue
		}
		d.log.Info("入站授权已生效并签发回执", "request", id, "peer", r.Peer, "proto", r.Proto, "port", r.Port)
	}
	if len(ids) > 0 {
		d.kickSend(ctx)
	}
}

// ---------- 本机操作（qiaoctl 经授权库的意图表交来）----------

type intentArgs struct {
	ID      string `json:"id,omitempty"`
	Peer    string `json:"peer,omitempty"`
	Proto   string `json:"proto,omitempty"`
	Port    int    `json:"port,omitempty"`
	Seconds uint64 `json:"seconds"`
}

func (d *daemon) resolvePeer(s string) (string, error) {
	for _, p := range d.loaded.Peers {
		if p.DeviceID == s || p.IP.String() == s {
			return p.DeviceID, nil
		}
	}
	return "", fmt.Errorf("没有这个对端（须是与本机有中央规则的设备编号或组网地址）：%s", s)
}

func (d *daemon) intents(ctx context.Context) {
	its, err := d.book.NewIntents(ctx)
	if err != nil {
		d.log.Warn("读取本机操作失败", "error", err)
		return
	}
	for _, it := range its {
		res, err := d.doIntent(ctx, it)
		if err != nil {
			res = err.Error()
		}
		if ferr := d.book.FinishIntent(ctx, it.ID, err == nil, res); ferr != nil {
			d.log.Warn("记录本机操作结果失败", "error", ferr)
		}
		d.log.Info("本机操作", "kind", it.Kind, "ok", err == nil, "result", res)
	}
	if len(its) > 0 {
		d.kickSend(ctx)
		d.writeStatus(ctx)
	}
}

func (d *daemon) doIntent(ctx context.Context, it grants.Intent) (string, error) {
	var a intentArgs
	if err := json.Unmarshal([]byte(it.Args), &a); err != nil {
		return "", errors.New("参数格式不对")
	}
	w := d.world()
	rule := func(r *grants.Row) (tunnel.Rule, bool) {
		ip, err := netip.ParseAddr(w.Peers[r.Peer].VirtualIP)
		return tunnel.Rule{Peer: ip, Proto: r.Proto, Port: r.Port}, err == nil
	}
	switch it.Kind {
	case "draft", "request":
		peer, err := d.resolvePeer(a.Peer)
		if err != nil {
			return "", err
		}
		if a.Port == d.o.controlPort && a.Proto == "tcp" {
			return "", errors.New("这个端口保留给对端控制消息，不能申请")
		}
		if a.Port < 1 || a.Port > 65535 {
			return "", grants.ErrBadRequest
		}
		id, err := d.book.Draft(ctx, peer, a.Proto, uint16(a.Port), a.Seconds)
		if err != nil {
			return "", err
		}
		if it.Kind == "draft" {
			return id, nil
		}
		if err := d.book.Submit(ctx, w, id); err != nil {
			return "", fmt.Errorf("草稿 %s 已建立但未能提交：%w", id, err)
		}
		return id, nil
	case "edit":
		if a.Port < 1 || a.Port > 65535 || (a.Port == d.o.controlPort && a.Proto == "tcp") {
			return "", grants.ErrBadRequest
		}
		// 改动已发出的申请会产生新修订：旧修订上的批准随之作废，所以先封出站再改。
		sent := false
		if r, err := d.book.OutRow(ctx, a.ID); err == nil {
			sent = r.Revision > 0
			if tr, ok := rule(r); ok {
				d.tn.Block(false, tr)
			}
		}
		err := d.book.Edit(ctx, a.ID, a.Proto, uint16(a.Port), a.Seconds)
		if err == nil && sent {
			// 已发出过的申请改动后立即作为新修订重新提交：目的端据此作废旧范围上的批准，不留下没人用的入站口子。
			err = d.book.Submit(ctx, w, a.ID)
		}
		d.recompute(ctx)
		return a.ID, err
	case "submit":
		err := d.book.Submit(ctx, w, a.ID)
		d.recompute(ctx)
		return a.ID, err
	case "cancel":
		r, err := d.book.OutRow(ctx, a.ID)
		if err != nil {
			return "", err
		}
		if tr, ok := rule(r); ok {
			d.tn.Block(false, tr) // 先封
		}
		err = d.book.Cancel(ctx, w, a.ID)
		d.recompute(ctx)
		return a.ID, err
	case "approve":
		if err := d.book.Approve(ctx, w, a.ID, a.Seconds); err != nil {
			return "", err
		}
		d.recompute(ctx)
		r, err := d.book.InRow(ctx, a.ID)
		if err != nil {
			return "", err
		}
		if !r.Applied {
			return "", fmt.Errorf("批准已记录，但规则尚未生效（%s）；生效前不会签发回执，来源端不会显示已允许", d.unfinished)
		}
		return a.ID, nil
	case "deny", "withdraw":
		r, err := d.book.InRow(ctx, a.ID)
		if err != nil {
			return "", err
		}
		// 顺序（POL-04）：先在闸门上封住——新旧流此刻起不再交付；再把决定与待发通知同事务落盘；
		// 然后下发完整规则并读回。通知对端是最后一步，不影响本机已经生效的阻断。
		tr, ok := rule(r)
		if ok {
			d.tn.Block(true, tr)
		}
		if err := d.book.Refuse(ctx, w, a.ID); err != nil {
			d.recompute(ctx) // 没改成：按库里的实际状态恢复
			return "", err
		}
		d.recompute(ctx)
		if ok && d.tn.IsOpen(true, tr) {
			return "", errors.New("决定已记录，但数据面读回仍显示放行：请检查服务日志")
		}
		return a.ID, nil
	}
	return "", fmt.Errorf("不认识的操作：%s", it.Kind)
}

// ---------- 对端消息 ----------

func (d *daemon) onPeerMsg(ctx context.Context, m peerMsg) {
	id, ok := d.peerID(m.from)
	if !ok {
		m.resp <- peerResp{status: peerctl.StatusRetry} // 可能只是本机还没同步到新策略
		return
	}
	reply, rk, changed, err := d.book.Handle(ctx, d.world(), id, m.kind, m.raw)
	if err != nil {
		d.log.Info("未采用对端送来的对象", "peer", id, "kind", m.kind, "error", err)
		m.resp <- peerResp{status: rejectStatus(err)}
		return
	}
	if changed {
		d.recompute(ctx) // 先让本机数据面跟上，再应答
	}
	m.resp <- peerResp{status: peerctl.StatusOK, reply: reply, replyKind: rk}
	d.kickSend(ctx)
	d.writeStatus(ctx)
}

func rejectStatus(err error) int {
	if errors.Is(err, grants.ErrStale) || errors.Is(err, grants.ErrMismatch) || errors.Is(err, grants.ErrNotForMe) {
		return peerctl.StatusReject
	}
	return peerctl.StatusRetry
}

// kickSend 把待发队列里的对象送给各自的对端。发送在协程里做，结果交回主循环；
// 送不到的留在队列里，下一轮再送（对端离线期间的拒绝与撤回通知因此不会丢）。
func (d *daemon) kickSend(ctx context.Context) {
	if d.sendBusy {
		d.sendMore = true
		return
	}
	items, err := d.book.PendingFor(ctx, "")
	if err != nil || len(items) == 0 {
		return
	}
	byPeer := map[string][]grants.Outgoing{}
	addr := map[string]netip.Addr{}
	for _, o := range items {
		ip, err := netip.ParseAddr(d.world().Peers[o.Peer].VirtualIP)
		if err != nil {
			continue // 眼下不是有效对端：留着
		}
		addr[o.Peer] = ip
		byPeer[o.Peer] = append(byPeer[o.Peer], o)
	}
	if len(byPeer) == 0 {
		return
	}
	d.sendBusy = true
	go func() {
		var mu sync.Mutex
		var wg sync.WaitGroup
		var results []sendResult
		for peer, list := range byPeer {
			wg.Add(1)
			go func() {
				defer wg.Done()
				to := netip.AddrPortFrom(addr[peer], uint16(d.o.controlPort))
				for _, o := range list {
					r := sendResult{o: o}
					c, err := hostnet.DialTCPOnDevice(ctx, d.o.tun, d.self, to, 2*time.Second)
					if err == nil {
						r.status, r.reply, r.replyKind, err = peerctl.Send(c, o.Kind, o.Raw)
					}
					r.err = err
					mu.Lock()
					results = append(results, r)
					mu.Unlock()
					if err != nil {
						return // 这个对端眼下不通：其余的也留到下一轮
					}
				}
			}()
		}
		wg.Wait()
		d.sent <- results
	}()
}

func (d *daemon) onSent(ctx context.Context, results []sendResult) {
	d.sendBusy = false
	changed := false
	for _, r := range results {
		if r.err != nil || r.status == peerctl.StatusRetry {
			continue
		}
		if err := d.book.Delivered(ctx, r.o); err != nil {
			d.log.Warn("出队失败", "error", err)
		}
		if r.status == peerctl.StatusReject {
			d.log.Info("对端不采用本机送去的对象（已过时或不一致），不再重送", "peer", r.o.Peer, "request", r.o.RequestID)
			continue
		}
		if len(r.reply) > 0 {
			ch, err := d.book.HandleReply(ctx, d.world(), r.o.Peer, r.replyKind, r.reply)
			if err != nil {
				d.log.Info("未采用对端应答里的对象", "peer", r.o.Peer, "error", err)
			}
			changed = changed || ch
		}
	}
	if changed {
		d.recompute(ctx)
	}
	if len(results) > 0 {
		d.writeStatus(ctx)
	}
	if d.sendMore {
		d.sendMore = false
		d.kickSend(ctx)
	}
}

// ---------- 同步、路径、状态 ----------

func (d *daemon) startSync(ctx context.Context) {
	if d.syncBusy {
		return
	}
	d.syncBusy = true
	ack, ackFor := d.ack, d.ackFor
	go func() {
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		err := endpoint.Sync(sctx, d.o.dir, d.en, d.auth, d.gw, ack, time.Now())
		if err == nil {
			d.ackSent = ackFor // 只在同步协程写、主循环在 syncBusy 为假时读
		}
		d.synced <- err
	}()
}

func (d *daemon) onSynced(ctx context.Context, err error) {
	d.syncBusy = false
	if err != nil {
		d.st.LastSyncError = err.Error()
		if len(d.st.LastSyncError) > 200 {
			d.st.LastSyncError = d.st.LastSyncError[:200]
		}
	} else {
		d.st.LastSyncOK, d.st.LastSyncError = time.Now().Unix(), ""
	}
	d.reload()
	d.recompute(ctx)
	d.makeAck()
	if err == nil && d.ackFor != d.ackSent {
		d.startSync(ctx) // 新版本的应用结果尽快交给网关（GW-03），不等下一个周期
	}
	d.probe(ctx)
}

// makeAck 为当前策略版本签一份应用结果（GW-03、X03）。“已应用”的含义是：本机已按这个版本
// 和有效的状态证明完成规则下发并读回；否则报告未应用与原因。
func (d *daemon) makeAck() {
	v := d.loaded.PolicyVersion
	if v == 0 {
		return
	}
	reason := d.unfinished
	if reason == "" {
		reason = d.loaded.ProofProblem
	}
	key := fmt.Sprintf("%d/%s", v, reason)
	if key == d.ackFor {
		return
	}
	raw, err := endpoint.SignAck(d.auth, d.world().NetworkID, d.en.Binding.DeviceID, v, reason == "", reason, time.Now())
	if err != nil {
		d.log.Warn("签策略应用确认失败", "error", err)
		return
	}
	d.ack, d.ackFor = raw, key
}

func (d *daemon) probe(ctx context.Context) {
	now := time.Now().Unix()
	d.tn.Probe(d.tn.GatewayVIP())
	d.st.Gateway = "unreachable"
	if d.tn.Path(d.tn.GatewayVIP()).State != tunnel.PathNone {
		d.st.Gateway = "connected"
	}
	d.st.Peers = d.st.Peers[:0]
	resynced := false
	for _, p := range d.loaded.Peers {
		d.tn.Probe(p.IP)
		ps := endpoint.PeerStatus{DeviceID: p.DeviceID, IP: p.IP.String(), Path: string(d.tn.Path(p.IP).State), Since: now}
		old, ok := d.since[p.DeviceID]
		if ok && old.Path == ps.Path {
			ps.Since = old.Since
		} else if ok {
			d.log.Info("数据路径变化", "peer", p.DeviceID, "from", old.Path, "to", ps.Path)
		}
		// 与对端（重新）连上：先核对对端的最新决定，再恢复到它的出站（POL-04、T06）。
		if ps.Path != string(tunnel.PathNone) && (!ok || old.Path == string(tunnel.PathNone)) {
			if err := d.book.Resync(ctx, p.DeviceID); err != nil {
				d.log.Warn("重新核对对端决定失败", "peer", p.DeviceID, "error", err)
			}
			resynced = true
		}
		d.since[p.DeviceID] = ps
		d.st.Peers = append(d.st.Peers, ps)
	}
	if resynced {
		d.recompute(ctx)
	}
	d.kickSend(ctx)
	d.writeStatus(ctx)
}

func (d *daemon) writeStatus(ctx context.Context) {
	now := time.Now()
	w := d.world()
	st := d.st
	st.UpdatedAt, st.PolicyVersion = now.Unix(), d.loaded.PolicyVersion
	st.ProofSequence, st.ProofProblem, st.Unfinished = d.loaded.ProofSequence, d.loaded.ProofProblem, d.unfinished
	st.ProofValidUntil = 0
	if !w.ValidUntil.IsZero() {
		st.ProofValidUntil = w.ValidUntil.Unix()
		if !now.Before(w.ValidUntil) {
			st.ProofProblem = "状态证明已过截止时间"
		}
	}
	rows := func(list []grants.Row, judge func(*grants.World, *grants.Row, time.Time) (bool, string)) []endpoint.GrantRow {
		out := make([]endpoint.GrantRow, 0, len(list))
		for i := range list {
			ok, why := judge(w, &list[i], now)
			out = append(out, endpoint.GrantRow{Row: list[i], PeerName: w.Peers[list[i].Peer].VirtualIP, Effective: ok, Reason: why})
		}
		return out
	}
	outs, _ := d.book.Outbound(ctx)
	ins, _ := d.book.Inbound(ctx)
	st.Outbound, st.Inbound = rows(outs, d.book.JudgeOut), rows(ins, d.book.JudgeIn)
	st.DropOutDst, st.DropOutSrc, st.DropInSrc, _ = d.tn.Drops()
	if err := endpoint.SaveStatus(d.o.dir, st); err != nil {
		d.log.Warn("写状态文件失败", "error", err)
	}
}

// jitter 给周期加上 ±10% 的抖动，避免全网设备同一时刻同步（POL-05）。
func jitter(base time.Duration) time.Duration {
	return base - base/10 + time.Duration(rand.Int64N(int64(base)/5+1))
}

func (d *daemon) loop(ctx context.Context) error {
	d.reload()
	d.recompute(ctx) // 用本机已有的、重新验证过的状态起来：网关不可达时，仍在截止时间内的授权可以恢复
	d.makeAck()
	d.probe(ctx)
	d.startSync(ctx)
	syncT := time.NewTimer(jitter(d.o.syncEvery))
	probeT, tick := time.NewTicker(d.o.probeEvery), time.NewTicker(time.Second)
	defer syncT.Stop()
	defer probeT.Stop()
	defer tick.Stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	lastSweep := time.Now()
	for {
		select {
		case <-ctx.Done():
			d.log.Info("端点服务停止；出站保护保留")
			return nil
		case <-syncT.C:
			d.startSync(ctx)
			syncT.Reset(jitter(d.o.syncEvery))
		case err := <-d.synced:
			d.onSynced(ctx, err)
		case <-hup: // qiaoctl 提交了本机操作
			d.intents(ctx)
		case m := <-d.msgs:
			d.onPeerMsg(ctx, m)
		case rs := <-d.sent:
			d.onSent(ctx, rs)
		case <-probeT.C:
			d.intents(ctx) // 信号丢失时的兜底
			d.probe(ctx)
		case <-tick.C:
			// 截止时间到点即停：授权、证书、状态证明任何一个到期，下一秒规则就收回（POL-05、UX-06）。
			d.recompute(ctx)
			if time.Since(lastSweep) > time.Minute {
				lastSweep = time.Now()
				if err := d.book.Sweep(ctx); err != nil {
					d.log.Warn("整理过期记录失败", "error", err)
				}
			}
		}
	}
}

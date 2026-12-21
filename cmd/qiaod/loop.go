package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/peerctl"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/totp"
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
	// audit 是日志签名密钥；bootID 标识本次进程启动（写进每个审计批次）。auditBusy 为真时已有一轮上传在进行。
	audit     *keystore.Key
	bootID    string
	auditBusy atomic.Bool
	gw        *control.Client
	tn        *tunnel.Tunnel
	book      *grants.Book
	self      netip.Addr

	loaded     *endpoint.Loaded
	st         *ipc.Status
	since      map[string]ipc.Peer
	links      map[string]string      // 本机连接日志里仍未结束的记录：对端 → 路径（direct / relay）
	checks     map[string]ipc.Service // 出口行最近一次连接检查的结果
	syncFails  int
	calls      chan func()
	names      map[string]string // 对端设备编号 → 已验签的显示名
	alerts     map[string]bool   // 持续性异常事件的当前状态
	alertSeen  map[string]bool
	idBad      map[string]time.Time // 身份不符提醒（OPS-04）：键为“identity/设备编号/原因”，值为最近一次不符的时间
	lastKey    string               // 最近一次成功下发的规则集（含截止）
	lastSet    string               // 同上，不含截止：只在它变了时写“规则已更新”
	unfinished string               // 非空：最近一次下发失败，相关范围保持阻断
	ack        []byte               // 待随下次同步上交的策略应用确认
	ackFor     string               // ack 对应的“版本/结果”，避免重复签
	ackSent    string
	// peerCert：各对端上次见到的证书（指纹、绑定版本、地址）；overlap：续证后仍接受的旧证书及截止时间（T19）。
	peerCert map[string]certSeen
	overlap  map[string]certSeen
	// renewSyncs：本机已领到续证后的新证书、尚未换上时，此后成功同步的轮数（满 renewWait 轮才换，等对端得知新指纹）。
	renewSyncs int

	// retry：没有可用数据路径的对端的退避重试进度与最近的失败原因（规格 L328）；relayOff：网关在同步应答里说不提供中继。
	// proofIssued、proofExpires：最近一次接受的证明的签发与截止时间——证明过期后 LoadWorld 不再给出，
	// 仍要据此显示“签名器已多久没有续签”（故障表第 4 行）。三者只用于显示。
	retry                     map[string]*retryState
	relayOff                  atomic.Bool
	auditFails                atomic.Int32           // 连续几轮审计上传没被网关收下（中央积压）
	auditRejected             atomic.Pointer[string] // 网关最近一次拒收本机审计批次的原因；之后有批次被收下即清空
	syncWhy                   string                 // 最近一次同步失败是不是存储故障：ipc.StorageGateway、StorageLocal 或空
	proofIssued, proofExpires int64

	// 时钟可信（POL-05）：clockBad 非空时业务全部暂停；clockGen 每判一次失信加一，syncGen 是在途同步开始时的 clockGen，
	// 只有失信之后才开始的同步取得了有效证明，才算重新取得可信状态。
	clock    clockWatch
	clockBad string
	clockGen int
	syncGen  int
	wallHigh time.Time // 上次把墙上时钟高水位写进本机库的时刻
	// clockReset：刚在当前时钟下重新取得可信状态，下一次把高水位直接写成此刻（不取较大值）。
	clockReset bool
	// 出站保护的运行期复核（CL-04、发布阻断项）：guard 是启动时装入的那份配置，nft 为空时不复核（单元测试）。
	// 别的工具清掉规则集（nft flush ruleset、防火墙服务重载）之后，qiaod 一旦崩溃，发往组网网段的包就会走默认路由明文发出，
	// 所以每 --guard-interval 从内核读回一次：不符就重装；重装不上时 guardBad 非空，业务全部暂停，装回后自动放开。
	guard   hostnet.GuardConfig
	nft     hostnet.Runner
	guardAt time.Time
	// guardBad 非空：出站保护不在且装不回去。
	guardBad string
	// revokedKey：最近一次交给隧道层的撤销证书名单；revokedErr：那一次没成功，下一轮重试。
	revokedKey string
	revokedErr bool
	// rebindErr：最近一次重新签发申请的错误文字；相同的不重复告警。
	rebindErr string
	// rejectLog：各对端最近一次记拒收日志的时刻与其后没记的次数。
	rejectLog map[string]rejectNote
	// storageBad 非空：启动时本机库写不进，无法保证此前的拒绝已落盘，业务全部暂停，恢复可写后自动放开（规格 L279）。
	storageBad string
	// 运行中的网段冲突（规格 L220、CL-02）：overlay 是组网网段；netKey 是本机接口地址与路由的摘要，变了才重查；
	// conflicts 非空时冲突范围内的对端暂停组网通信，冲突消失后自动恢复。localNets 读本机网络，测试里可替换。
	overlay   netip.Prefix
	netKey    string
	conflicts []preflight.Conflict
	localNets func() ([]preflight.LocalNet, error)
	// linksClosed：上次运行留下的未结束连接记录已标为未知（见 noteLinks）。
	linksClosed bool

	// run 是主循环的上下文（服务停止时取消）。后台协程用它；本机接口请求的上下文在请求返回时就取消了。
	run context.Context

	msgs     chan peerMsg
	synced   chan error
	syncBusy bool
	// 状态提示（GW-03）：watch 协程得知网关有新状态时往 poke 里放一个；proofSeq 是本机已接受的证明序号，
	// 供 watch 协程读；syncMore：提示到时正有一轮同步在途，结束后再同步一次。
	poke     chan struct{}
	proofSeq atomic.Uint64
	syncMore bool
	sent     chan []sendResult
	sendBusy bool
	sendMore bool
	gwReset  gwReset
	// otpOnce：操作者随申请给出的目的设备动态码（勘误 D4），键是申请编号。只在内存，随这份申请送给对端：
	// 对端收下（无论结果）即丢掉；连不上时留着随下一轮重送再带，过了 otpKeep 还没送到也丢掉（码已过期）。
	// 不进待发队列、不进日志。
	otpOnce map[string]otpOnce
}

type otpOnce struct {
	code string
	rev  uint64
	at   time.Time
}

// otpKeep 是动态码在内存里等待送出的最长时间：一个时间步加一步偏差之后它必然失效。
const otpKeep = 60 * time.Second

// retryState 是到一个对端的退避重试（规格 L328）：间隔从探测周期起每次翻倍，到 --retry-interval-max 为止。
type retryState struct {
	ip      netip.Addr
	next    time.Time
	every   time.Duration
	certBad bool // 对端出示过与登记不符的证书，会话被拆除
	// stuck：从这一刻起，到它没有路径、而经网关中继本该能通（网关连着、中继开着、网关报它在线且网关到它的隧道连着）。零值 = 不是这种情况。
	stuck time.Time
}

// gwReset 是“中继本该能通却一直不通”时重建到网关会话的兜底（--relay-reset-after）。
// 连续重建的间隔每次翻倍，到 gwResetMaxFactor 倍为止；翻到头仍不通（连续 gwResetTries 次之后）就降到
// --relay-reset-slow 的慢节奏：重建会打断本机经网关到其他对端的中继，一个对端建不起来不该让别的对端每几分钟抖一次。
// 没有卡住的对端持续满 after 才归零：重建之后到网关的会话要重新握手，那一两秒里“网关没连着”会让卡住的计时
// 暂时清零，不能因此把退避也清掉。
type gwReset struct {
	next  time.Time
	every time.Duration
	n     int       // 连续重建了几次
	calm  time.Time // 从何时起没有卡住的对端；零值 = 眼下有
}

const (
	gwResetMaxFactor = 8
	gwResetTries     = 4
)

// due 判断现在该不该重建：oldest 是卡得最久的对端从何时起卡住（零值 = 没有），after 是 --relay-reset-after（0 = 关闭），
// slow 是降频后的间隔。返回 true 时已把下一次排好。
func (g *gwReset) due(oldest, now time.Time, after, slow time.Duration) bool {
	if after <= 0 {
		*g = gwReset{}
		return false
	}
	if oldest.IsZero() {
		if g.calm.IsZero() {
			g.calm = now
		}
		if now.Sub(g.calm) >= after {
			*g = gwReset{calm: g.calm}
		}
		return false
	}
	g.calm = time.Time{}
	if now.Sub(oldest) < after || now.Before(g.next) {
		return false
	}
	g.n++
	if g.n > gwResetTries {
		g.every = max(slow, gwResetMaxFactor*after)
	} else {
		g.every = backoff(g.every, after, gwResetMaxFactor*after)
	}
	g.next = now.Add(g.every)
	return true
}

// slowed 报告兜底是否已降到慢节奏。
func (g *gwReset) slowed() bool { return g.n > gwResetTries }

// controlOfflineAfter：连续这么多次同步失败即判“控制面离线”，与同步失败事件同一个阈值。
const controlOfflineAfter = 3

type certSeen struct {
	fp    string
	ver   uint64
	ip    netip.Addr
	until time.Time
}

// renewWait 是领到新证书之后再等几轮成功同步才换上：对端同步周期相同，两轮后大都已得知新指纹（T19）。
const renewWait = 2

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
	o grants.Outgoing
	// otp 非空：这份申请带着这个动态码；dialed：已连上对端（码可能已被对方收到并用掉）。只在内存，不写日志。
	otp       string
	dialed    bool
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
	d.names = l.Names
	d.proofSeq.Store(l.ProofSequence)
	if l.ProofIssuedAt > 0 {
		d.proofIssued, d.proofExpires = l.ProofIssuedAt, l.ProofExpiresAt
	}
}

// online 把网关上报的最近同步时间换成在线状态。它只是提示：来源是网关，不参与任何判定。
// 本机自己很久没同步到网关时，手里的资料已经旧了，一律显示未知。
func (d *daemon) online(id string, now int64) (string, int64) {
	last, ok := d.loaded.Presence[id]
	stale := int64(d.o.staleAfter / time.Second)
	switch {
	case !ok || d.loaded.PresenceAt == 0 || now-d.loaded.PresenceAt > stale:
		return "unknown", last
	case now-last <= stale:
		return "online", last
	default:
		return "stale", last
	}
}

func (d *daemon) peerID(ip netip.Addr) (string, bool) {
	for _, p := range d.loaded.Peers {
		if p.IP == ip {
			return p.DeviceID, true
		}
	}
	return "", false
}

// conv 把判定结果交给数据面。每条带上闸门的绝对截止：授权、对端证书与 World.ValidUntil（状态证明与本机证书）中最早的，
// 闸门按包比对，不等下一秒的重算（POL-05“唤醒后先检查截止时间”）。
func conv(es []grants.Effective, w *grants.World) []tunnel.Rule {
	out := make([]tunnel.Rule, 0, len(es))
	for _, e := range es {
		until := w.ValidUntil.Unix()
		if e.Until > 0 {
			until = min(until, e.Until)
		}
		if p, ok := w.Peers[e.Peer]; ok && p.NotAfter > 0 {
			until = min(until, p.NotAfter)
		}
		out = append(out, tunnel.Rule{Peer: e.PeerIP, Proto: e.Proto, Port: e.Port, Until: until})
	}
	return out
}

// keepOnly 把规则标成只写进上游配置、闸门不放行（截止为 0，见 tunnel.Rule）。
func keepOnly(rs []tunnel.Rule) []tunnel.Rule {
	for i := range rs {
		rs[i].Until = 0
	}
	return rs
}

// halt 返回本机此刻暂停全部业务的原因；空串表示没有。
func (d *daemon) halt() string {
	switch {
	case d.clockBad != "":
		return d.clockBad
	case d.storageBad != "":
		return d.storageBad
	case d.guardBad != "":
		return d.guardBad
	}
	return ""
}

// checkGuard 从内核读回出站保护；不符就重装并读回。返回状态是否变了（调用方据此重算规则）。
func (d *daemon) checkGuard(ctx context.Context) bool {
	if d.nft == nil {
		return false
	}
	d.guardAt = time.Now()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	was := d.guardBad
	verr := hostnet.VerifyGuard(ctx, d.nft, d.guard)
	if verr == nil {
		d.guardBad = ""
	} else if err := hostnet.ApplyGuard(ctx, d.nft, d.guard); err != nil {
		d.guardBad = "出站保护不在内核里，也装不回去（" + err.Error() + "）"
		if was == "" {
			d.log.Error("出站保护被移除且重装失败：业务全部暂停，装回后自动恢复", "error", err)
		}
	} else {
		d.guardBad = ""
		d.log.Warn("出站保护与预期不符（被别的工具清掉或改动），已重装并读回核验", "found", verr)
	}
	if was != "" && d.guardBad == "" {
		d.log.Info("出站保护已装回，恢复业务")
	}
	return was != d.guardBad
}

// recompute 按六项判定算出此刻应放行的规则并交给数据面（POL-01、POL-04）。
//
// 数据面先收紧后放宽（tunnel.SetRules）。放宽成功并从闸门读回之后，才给新批准的入口行签生效回执；
// 任何一步失败，相关范围保持阻断，状态里记“未完成”，下一轮再试。
func (d *daemon) recompute(ctx context.Context) {
	now := time.Now()
	w := d.world()
	// 尚未批准的申请所依据的中央规则换了：按当前规则重新签发，否则目的端会一直拒收旧修订。
	n, rerr := d.book.Rebind(ctx, w)
	msg := ""
	if rerr != nil {
		msg = rerr.Error()
	}
	if msg != "" && msg != d.rebindErr { // 这里每秒走一遍：同一个错只报一次
		d.log.Warn("按当前规则重新签发申请失败，下一轮重试", "error", rerr)
	}
	d.rebindErr = msg
	if n > 0 {
		d.log.Info("中央规则已变，尚未批准的申请已按当前规则重新签发", "count", n)
		defer d.kickSend(ctx)
	}
	in, out, kin, kout, err := d.book.Evaluate(ctx, w, now)
	if err != nil {
		in, out, kin, kout = nil, nil, nil, nil // 读不了授权库：全部阻断
		d.unfinished = "读取授权库失败：" + err.Error()
	}
	halt := d.halt()
	if halt != "" {
		in, out, kin, kout = nil, nil, nil, nil // 时钟失信或本机库写不进：全部阻断，也不签新的生效回执
	}
	rin, rout := d.dropConflicted(conv(in, w)), d.dropConflicted(conv(out, w))
	// 只差与对端核对、或只差可用状态证明的行：上游规则保留，闸门不放行（截止为 0）。已建连接不因此失去
	// 上游的状态跟踪，核对完成或取得新证明后续上；其余情况整条去掉（grants.Book.Evaluate）。
	rkin, rkout := keepOnly(d.dropConflicted(conv(kin, w))), keepOnly(d.dropConflicted(conv(kout, w)))
	var kb strings.Builder
	peers := make([]netip.Addr, 0, len(d.loaded.Peers))
	certs := map[netip.Addr][]string{}
	for _, p := range d.loaded.Peers {
		peers = append(peers, p.IP)
		certs[p.IP] = []string{p.CertFingerprint}
		// 续证的重叠窗口（T19、规格 L339）：同一台设备、同一地址、绑定版本更高时，旧证书在 --cert-overlap 内仍接受，
		// 对端换证书时已有会话不断。窗口过了，出示旧证书的会话由 Path 拆除。
		ver := w.Peers[p.DeviceID].BindingVersion
		if old, ok := d.peerCert[p.DeviceID]; ok && old.fp != p.CertFingerprint {
			if ver > old.ver && old.ip == p.IP {
				d.overlap[p.DeviceID] = certSeen{fp: old.fp, ip: p.IP, until: now.Add(d.o.certOverlap)}
			} else {
				delete(d.overlap, p.DeviceID)
			}
		}
		d.peerCert[p.DeviceID] = certSeen{fp: p.CertFingerprint, ver: ver, ip: p.IP}
		if o, ok := d.overlap[p.DeviceID]; ok && o.ip == p.IP && now.Before(o.until) {
			certs[p.IP] = append(certs[p.IP], o.fp)
		} else {
			delete(d.overlap, p.DeviceID)
		}
		fmt.Fprintf(&kb, "p %s %s\n", p.IP, strings.Join(certs[p.IP], ","))
	}
	// 规则集（不含截止）决定要不要写日志；截止变了（证明续签）也要重新下发，闸门才用新的截止。
	for _, e := range rin {
		fmt.Fprintf(&kb, "i %s %s %d\n", e.Peer, e.Proto, e.Port)
	}
	for _, e := range rout {
		fmt.Fprintf(&kb, "o %s %s %d\n", e.Peer, e.Proto, e.Port)
	}
	for _, e := range rkin {
		fmt.Fprintf(&kb, "ki %s %s %d\n", e.Peer, e.Proto, e.Port)
	}
	for _, e := range rkout {
		fmt.Fprintf(&kb, "ko %s %s %d\n", e.Peer, e.Proto, e.Port)
	}
	set := kb.String()
	for _, e := range rin {
		fmt.Fprintf(&kb, "u i %s %s %d %d\n", e.Peer, e.Proto, e.Port, e.Until)
	}
	for _, e := range rout {
		fmt.Fprintf(&kb, "u o %s %s %d %d\n", e.Peer, e.Proto, e.Port, e.Until)
	}
	drill := false
	if d.o.drillFailFile != "" {
		_, serr := os.Stat(d.o.drillFailFile)
		drill = serr == nil
	}
	// 撤销名单里的证书挡在握手之外（ID-03、POL-07）。与规则集无关：被撤销的不一定是本机的对端。
	// 规则这一轮也要下发时，名单随规则一次重载（tunnel.Apply）；只有名单变了时单独下发。
	rk := strings.Join(d.loaded.RevokedCerts, ",")
	revChanged := rk != d.revokedKey || d.revokedErr
	if key := kb.String(); key != d.lastKey || d.unfinished != "" || drill {
		serr := error(nil)
		if drill {
			// 演练：当作下发失败。先把数据面收到最紧（不放行任何范围），再走与真实失败相同的路径。
			if serr = d.tn.Apply(d.loaded.RevokedCerts, certs, peers, nil, nil); serr == nil {
				d.revokedKey, d.revokedErr = rk, false
				serr = errors.New("演练注入的失败（--drill-fail-file）")
			}
		} else {
			serr = d.tn.Apply(d.loaded.RevokedCerts, certs, peers, append(append([]tunnel.Rule(nil), rin...), rkin...), append(append([]tunnel.Rule(nil), rout...), rkout...))
			if serr == nil {
				d.revokedKey, d.revokedErr = rk, false
			}
		}
		if serr != nil {
			d.lastKey = "" // 闸门停在新旧交集上；下一轮重试
			d.unfinished = "下发规则失败：" + serr.Error()
			d.log.Error("下发规则失败，相关范围保持阻断", "error", serr)
			return
		}
		if err == nil {
			d.unfinished = ""
		}
		if set != d.lastSet {
			d.log.Info("规则已更新", "peers", len(peers), "in", len(in), "out", len(out))
		}
		d.lastKey, d.lastSet = key, set
	} else if revChanged {
		err := d.tn.SetRevokedCerts(d.loaded.RevokedCerts)
		if d.revokedKey, d.revokedErr = rk, err != nil; err != nil {
			d.log.Warn("把撤销的证书写进握手阻断名单失败，下一轮重试；这些设备已不在对端集合里，业务不放行", "error", err)
		}
	}
	if err != nil || halt != "" {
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
		if err == nil && d.inConflict(ip) {
			continue // 冲突范围内暂停组网通信：冲突消失、规则放行后再签回执
		}
		if err != nil || !d.tn.IsOpen(true, tunnel.Rule{Peer: ip, Proto: r.Proto, Port: r.Port}) {
			d.unfinished = "批准已记录但规则未能生效：" + id
			continue
		}
		faultPoint("approve-applied")
		if err := d.book.MarkApplied(ctx, w, id); err != nil {
			d.unfinished = "签发生效回执失败：" + err.Error()
			d.log.Error("签发生效回执失败", "request", id, "error", err)
			continue
		}
		d.log.Info("入站授权已生效并签发回执", "request", id, "peer", r.Peer, "proto", r.Proto, "port", r.Port)
		faultPoint("approve-receipt")
	}
	if len(ids) > 0 {
		d.kickSend(ctx)
	}
}

// ---------- 对端消息 ----------

func (d *daemon) onPeerMsg(ctx context.Context, m peerMsg) {
	id, ok := d.peerID(m.from)
	if !ok {
		m.resp <- peerResp{status: peerctl.StatusRetry} // 可能只是本机还没同步到新策略
		return
	}
	if m.kind == grants.KindRequestOTP {
		d.onRequestOTP(ctx, id, m)
		return
	}
	reply, rk, changed, err := d.book.Handle(ctx, d.world(), id, m.kind, m.raw)
	if err != nil {
		// 同一对端的拒收一分钟只记一条，其间的次数并在下一条里：不让一台对端反复送坏对象把日志写满。
		now := time.Now()
		r := d.rejectLog[id]
		if now.Sub(r.at) >= time.Minute {
			d.log.Info("未采用对端送来的对象", "peer", id, "kind", m.kind, "error", err, "suppressed", r.n)
			r = rejectNote{at: now}
		} else {
			r.n++
		}
		if d.rejectLog == nil {
			d.rejectLog = map[string]rejectNote{}
		}
		d.rejectLog[id] = r
		m.resp <- peerResp{status: rejectStatus(err)}
		return
	}
	if changed {
		d.recompute(ctx) // 先让本机数据面跟上，再应答
		d.log.Info("已采用对端送来的对象，本机数据面已跟上", "peer", id, "kind", kindText[m.kind])
	}
	m.resp <- peerResp{status: peerctl.StatusOK, reply: reply, replyKind: rk}
	d.kickSend(ctx)
	if m.kind == grants.KindRequest {
		d.noteRequests(ctx) // 新申请不改变数据面（changed 为假），但要让操作者知道
	}
}

// onRequestOTP 处理对端送来的“申请 + 动态码”（勘误 D4、ADR 0030）。申请照常收下；码正确且条件齐备时由本机批准，
// 之后与操作者批准走同一条路：下发、读回、签回执。应答里带回执（已生效）或“没有凭动态码批准”（不说原因）。
// 动态码不写日志。
func (d *daemon) onRequestOTP(ctx context.Context, id string, m peerMsg) {
	if len(m.raw) <= totp.Digits {
		m.resp <- peerResp{status: peerctl.StatusReject}
		return
	}
	code, raw := string(m.raw[:totp.Digits]), m.raw[totp.Digits:]
	if d.halt() != "" {
		// 时钟失信或本机库写不进，业务全部暂停：动态码按时间算，这时不验码也不批准。申请照常收下，留给人处理。
		code = ""
	}
	reply, rk, changed, res, err := d.book.HandleRequestOTP(ctx, d.world(), id, raw, code)
	if err != nil {
		d.log.Info("未采用对端送来的对象", "peer", id, "kind", grants.KindRequest, "error", err)
		m.resp <- peerResp{status: rejectStatus(err)}
		return
	}
	_, ip, _ := d.peerInfo(id)
	if res.Locked != 0 {
		d.log.Warn("动态码连续输错，凭动态码批准已暂时锁定；人工批准不受影响", "peer", id, "until", time.Unix(res.Locked, 0).Format(time.RFC3339))
		until := time.Unix(res.Locked, 0).Format("01-02 15:04")
		detail := fmt.Sprintf("%s 连续输错动态码，它的凭动态码批准已锁定到 %s；人工批准不受影响", ip, until)
		if res.LockedAll {
			detail = fmt.Sprintf("各设备输错动态码的总次数已到上限（最近一次来自 %s），本机对所有设备的凭动态码批准已锁定到 %s；人工批准不受影响", ip, until)
		}
		if _, err := d.book.AddEvent(ctx, grants.EvOTPLocked, fmt.Sprintf("otp-lock/%s/%d", id, res.Locked), id, detail, true); err != nil {
			d.log.Warn("记录事件失败", "error", err)
		}
	}
	if changed {
		d.recompute(ctx) // 新批准在这里下发、读回并签回执；旧修订上的批准作废也在这里收紧
	}
	if res.Approved {
		if r, rerr := d.book.InRow(ctx, res.RequestID); rerr == nil {
			d.log.Info("已凭动态码批准入站申请", "request", r.RequestID, "peer", id, "proto", r.Proto, "port", r.Port, "applied", r.Applied)
			detail := fmt.Sprintf("已凭动态码允许 %s 访问本机 %s；可随时撤回", ip, control.ScopeText(r.Proto, r.Port, false))
			if _, err := d.book.AddEvent(ctx, grants.EvOTPApproved, fmt.Sprintf("otp/%s/%d", r.RequestID, r.Revision), r.RequestID, detail, true); err != nil {
				d.log.Warn("记录事件失败", "error", err)
			}
		}
		// 已生效的话把回执放在同一条连接的应答里：来源端立刻显示“已允许”。
		reply, rk, _, _ = d.book.Handle(ctx, d.world(), id, grants.KindRequest, raw)
	}
	if len(reply) == 0 && !res.Approved {
		rk = grants.KindOTPRefused
	}
	m.resp <- peerResp{status: peerctl.StatusOK, reply: reply, replyKind: rk}
	d.kickSend(ctx)
	d.noteRequests(ctx)
}

type rejectNote struct {
	at time.Time
	n  int
}

var kindText = map[int]string{grants.KindRequest: "申请", grants.KindDecision: "拒绝或撤回", grants.KindReceipt: "生效回执"}

func rejectStatus(err error) int {
	if errors.Is(err, grants.ErrStale) || errors.Is(err, grants.ErrMismatch) || errors.Is(err, grants.ErrNotForMe) {
		return peerctl.StatusReject
	}
	return peerctl.StatusRetry
}

// kickSend 把待发队列里的对象送给各自的对端。发送在协程里做，结果交回主循环；
// 送不到的留在队列里，下一轮再送（对端离线期间的拒绝与撤回通知因此不会丢）。
//
// 发送协程用主循环的上下文（d.run），不用调用方的：本机接口的请求一返回它的上下文就取消，
// 拿它拨号会立即失败，通知要等到下一次路径探测才发出（M2-B 实测：撤回后约 0.4～1 秒，探测周期为 5 秒时最长 5 秒；
// 规格 L277“在同一次阻断操作中立即触发推送”）。
func (d *daemon) kickSend(ctx context.Context) {
	d.otpSweep(ctx)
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
	// 随申请送的动态码：在主循环里取一份交给发送协程。对端收下之后才从 otpOnce 里丢掉（见 onSent）；
	// 申请已被新修订取代（改动、取消、按新规则重签）的，码不再适用，直接丢掉。
	codes := map[int64]otpOnce{}
	for _, list := range byPeer {
		for _, o := range list {
			c, ok := d.otpOnce[o.RequestID]
			if !ok || o.Kind != grants.KindRequest {
				continue
			}
			if r, err := d.book.OutRow(ctx, o.RequestID); err != nil || r.Revision != c.rev || r.State != grants.StRequested {
				delete(d.otpOnce, o.RequestID)
				continue
			}
			codes[o.ID] = c
		}
	}
	d.sendBusy = true
	run := d.run
	if run == nil {
		run = ctx
	}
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
					c, err := hostnet.DialTCPOnDevice(run, d.o.tun, d.self, to, 2*time.Second)
					// 拨号可能等很久（对端刚回来时在重传里连上）：连上的那一刻码已过保留期的，不再带——
					// 主循环那边已经丢掉它并记过事件，这时再送只会让对端白记一次输错。按普通申请送。
					code := codes[o.ID].code
					if code != "" && time.Since(codes[o.ID].at) > otpKeep {
						code = ""
					}
					r.otp, r.dialed = code, err == nil
					if err == nil {
						if code != "" {
							r.status, r.reply, r.replyKind, err = peerctl.Send(c, grants.KindRequestOTP, append([]byte(code), o.Raw...))
						} else {
							r.status, r.reply, r.replyKind, err = peerctl.Send(c, o.Kind, o.Raw)
						}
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
		if r.otp != "" && r.dialed {
			// 已连上对端：码可能已被对方收到并验过（即使应答没读回来），不再重送——重送一个错码会被再计一次输错。
			// 只有拨号失败（确定没送出）的留着，下一轮再带，直到 otpKeep。
			// 其间操作者若已给同一申请换了新码（重新提交），不动新的那一份。
			if c, ok := d.otpOnce[r.o.RequestID]; ok && c.code == r.otp {
				delete(d.otpOnce, r.o.RequestID)
				if r.err != nil || r.status != peerctl.StatusOK || r.replyKind == grants.KindOTPRefused {
					d.otpRefused(ctx, r.o.Peer, r.o.RequestID)
				}
			}
		}
		if r.err != nil || r.status == peerctl.StatusRetry {
			continue
		}
		if r.o.Kind == grants.KindDecision {
			faultPoint("notice-sent") // 对端已收下、本机尚未出队：重启后会再送一次（重复件）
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
	if d.sendMore {
		d.sendMore = false
		d.kickSend(ctx)
	}
}

// otpRefused 在来源端记一条事件：带着动态码送出的申请没有被对方凭动态码批准（没送到、对方未启用或版本较旧、
// 码不对、范围不允许等，对方不说明原因）。申请本身仍在，等对方的人处理；码已丢掉，不会重送。
func (d *daemon) otpRefused(ctx context.Context, peer, id string) {
	_, ip, _ := d.peerInfo(peer)
	rev := uint64(0)
	if r, err := d.book.OutRow(ctx, id); err == nil {
		rev = r.Revision
	}
	detail := fmt.Sprintf("对 %s 的申请没有凭动态码通过，仍在等对方处理；同一个码只能用一次，可取消后等认证器换下一个码再申请", ip)
	if _, err := d.book.AddEvent(ctx, grants.EvOTPRefused, fmt.Sprintf("otp-refused/%s/%d", id, rev), id, detail, true); err != nil {
		d.log.Warn("记录事件失败", "error", err)
	}
}

// otpSweep 丢掉等了 otpKeep 还没送到对端的动态码（它已经过期），并记“没有凭动态码通过”。
func (d *daemon) otpSweep(ctx context.Context) {
	now := time.Now()
	for id, c := range d.otpOnce {
		if now.Sub(c.at) < otpKeep {
			continue
		}
		delete(d.otpOnce, id)
		if r, err := d.book.OutRow(ctx, id); err == nil && r.Revision == c.rev && r.State == grants.StRequested {
			d.otpRefused(ctx, r.Peer, id)
		}
	}
}

// ---------- 同步、路径、状态 ----------

func (d *daemon) startSync(ctx context.Context) {
	if d.syncBusy {
		return
	}
	d.syncBusy = true
	d.syncGen = d.clockGen
	ack, ackFor := d.ack, d.ackFor
	go func() {
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		now := time.Now()
		raw, err := endpoint.SignSync(d.auth, d.en.Binding.NetworkID, d.en.Binding.DeviceID, now)
		var resp *control.SyncResponse
		if err == nil {
			resp, err = d.gw.SyncAck(sctx, raw, ack)
		}
		if err == nil {
			err = endpoint.Accept(d.o.dir, d.en, resp, now)
		}
		if err == nil {
			if !resp.Recovering {
				d.relayOff.Store(resp.RelayOff)
			}
			d.ackSent = ackFor // 只在同步协程写、主循环在 syncBusy 为假时读
			// 网关落后于本机已确认的审计批次（从备份恢复）：把留存的那些重新排队上传（AUD-03）。
			if resp.AuditReceived != nil {
				if n, rerr := d.book.AuditReconcile(sctx, resp.AuditReceived, now); rerr != nil {
					d.log.Warn("对照网关的审计链头失败", "error", rerr)
				} else if n > 0 {
					d.log.Warn("网关缺少本机已确认的审计批次，重新上传本机留存的部分", "batches", n)
				}
			}
		}
		d.synced <- err
	}()
}

// watch 挂着网关的状态提示（GW-03“常规推送加周期拉取”）：网关收到新的一组状态即答，本机马上同步，
// 中央撤销不必等下一个同步周期（NFR-03：在线撤销传播 P95 ≤5 秒）。提示不带任何对象，信任仍只在签名同步里；
// 网关不答、晚答或不支持时，本机照常按同步周期拉取。两次请求至少隔 1 秒；出错后隔一个同步周期再挂。
// seen 是网关提示过的最大序号：网关不给本机证明时（签名器缺本机的视图）本机序号不涨，靠它不反复提示。
func (d *daemon) watch(ctx context.Context) {
	network, device := d.en.Binding.NetworkID, d.en.Binding.DeviceID // d.en 只由主循环改；这两项入网后不变
	var seen uint64
	for {
		start := time.Now()
		known := max(d.proofSeq.Load(), seen)
		raw, err := endpoint.SignWatch(d.auth, network, device, start)
		var cur uint64
		if err == nil {
			cur, err = d.gw.Watch(ctx, raw, known)
		}
		wait := time.Second - time.Since(start)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			d.log.Debug("状态提示不可用，按同步周期拉取", "error", err)
			wait = jitter(d.o.syncEvery)
		case cur > known:
			seen = cur
			select {
			case d.poke <- struct{}{}:
			default:
			}
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}
}

// syncNoState：网关答了，但没有给本机的证明与策略视图（签名器缺本机的视图，ADR 0026）。控制通路是通的，
// 不算控制面离线；原因在 LastSyncError 里，证明换不新时签名器健康照常显示。
const syncNoState = "no_state"

// syncRecovering：网关答了“恢复中”（ADR 0020 的恢复模式）。同样是通的，不算控制面离线（M3-A 第十九批）。
const syncRecovering = "recovering"

func (d *daemon) onSynced(ctx context.Context, err error) {
	d.syncBusy = false
	if err != nil {
		d.st.LastSyncError = err.Error()
		if len(d.st.LastSyncError) > 200 {
			d.st.LastSyncError = d.st.LastSyncError[:200]
		}
		d.syncFails++
		// 网关答了“存储故障”，或本机写不进网关给的对象：控制通路是通的，不算控制面离线（T12）。
		var ae *control.APIError
		switch {
		case errors.As(err, &ae) && ae.Code == control.CodeStorage:
			d.syncWhy = ipc.StorageGateway
		case errors.Is(err, endpoint.ErrGatewayRecovering):
			d.syncWhy = syncRecovering
		case store.IsStorage(err):
			d.syncWhy = ipc.StorageLocal
		case errors.Is(err, endpoint.ErrNoState):
			d.syncWhy = syncNoState
		default:
			d.syncWhy = ""
		}
	} else {
		d.st.LastSyncOK, d.st.LastSyncError = time.Now().Unix(), ""
		d.syncFails, d.syncWhy = 0, ""
		d.startAudit(ctx) // 网关可达：把攒下的审计批次传上去
	}
	if err == nil {
		d.renewCert()
	}
	d.reload()
	if d.clockBad != "" {
		// 失信之后才开始的一次同步取得了在当前时钟下有效的证明，才算重新取得可信状态（POL-05）。
		// 往回拨得多的，新证明的签发时间落在“未来”被拒收，这里就一直不满足。
		w := d.world()
		if err == nil && d.syncGen == d.clockGen && d.loaded.ProofProblem == "" && !w.ValidUntil.IsZero() && time.Now().Before(w.ValidUntil) {
			d.log.Info("已在当前时钟下取得有效的状态证明，恢复业务")
			d.clockBad, d.clockReset, d.wallHigh = "", true, time.Time{} // 下一秒按此刻重写高水位
		} else if d.syncGen != d.clockGen {
			defer d.startSync(ctx) // 这一轮开始于失信之前，不算数：马上再同步一次
		}
	}
	d.recompute(ctx)
	d.makeAck()
	if err == nil && d.ackFor != d.ackSent {
		d.startSync(ctx) // 新版本的应用结果尽快交给网关（GW-03），不等下一个周期
	}
	if d.syncMore {
		d.syncMore = false
		d.startSync(ctx) // 状态提示到时这一轮已在途，可能取的是提示之前的状态
	}
	d.probe(ctx)
}

// renewCert 在本机领到续证后的新证书（同步时已按续证规则复核并落盘）之后，再等 renewWait 轮成功同步，
// 把隧道证书热换成新的（T19）。等这几轮是为了让对端先得知新指纹：它们在重叠窗口内新旧都接受。
func (d *daemon) renewCert() {
	en, err := endpoint.LoadEnrolled(d.o.dir, time.Now())
	if err != nil || en.Binding.BindingVersion <= d.en.Binding.BindingVersion {
		d.renewSyncs = 0
		return
	}
	d.renewSyncs++
	if d.renewSyncs == 1 {
		d.log.Info("已领到续证后的新证书，等对端得知新指纹后换上", "binding_version", en.Binding.BindingVersion, "cert", en.Binding.CertFingerprint)
	}
	if d.renewSyncs <= renewWait {
		return
	}
	if err := d.tn.SetCert(en.CertPEM); err != nil {
		d.log.Error("换上续证后的新证书失败，继续用原证书", "error", err)
		return
	}
	d.en, d.renewSyncs = en, 0
	d.log.Info("隧道证书已换成续证后的新证书", "binding_version", en.Binding.BindingVersion, "cert", en.Binding.CertFingerprint,
		"not_after", time.Unix(en.Binding.NotAfter, 0).Format(time.RFC3339))
}

// startAudit 封批并上传审计事件（AUD-01、AUD-03）。不占主循环；同一时刻只跑一轮。
// 网关答“已保存”或“已有”才在本机记为已确认；被拒收的批次留在队列里，下一轮再试，并写日志。
func (d *daemon) startAudit(ctx context.Context) {
	if !d.auditBusy.CompareAndSwap(false, true) {
		return
	}
	id := grants.AuditIdent{NetworkID: d.en.Binding.NetworkID, Generation: d.en.Bootstrap.Trust.Generation, DeviceID: d.en.Binding.DeviceID, BootID: d.bootID}
	go func() {
		defer d.auditBusy.Store(false)
		// 中央积压（规格 L322）：网关连续几轮没有收下。本机这一侧的失败（封批、读写本机库）不算在内，那是本机库的问题。
		central := 0 // 1 这一轮都传上去了；-1 网关没收下
		defer func() {
			switch central {
			case 1:
				d.auditFails.Store(0)
			case -1:
				d.auditFails.Add(1)
			}
		}()
		actx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if _, err := d.book.AuditSeal(actx, d.audit, id); err != nil {
			d.log.Warn("审计事件封批失败", "error", err)
			return
		}
		for round := 0; round < 16; round++ {
			// 请求体是 JSON（批次按 base64 编码）：原文总长留在请求上限的一半以内。
			pend, err := d.book.AuditPending(actx, control.MaxAuditUploadBatches, control.MaxBody/2)
			if err != nil {
				break
			}
			if len(pend) == 0 {
				central = 1
				break
			}
			auth, err := endpoint.SignAuditUpload(d.auth, id.NetworkID, id.DeviceID, time.Now())
			if err != nil {
				return
			}
			raws := make([][]byte, len(pend))
			for i := range pend {
				raws[i] = pend[i].Raw
			}
			resp, err := d.gw.AuditUpload(actx, auth, raws)
			if err != nil || len(resp.Results) != len(pend) {
				d.log.Warn("审计批次上传失败，下次同步时重试", "error", err)
				central = -1
				return
			}
			for i, r := range resp.Results {
				if r.Status != control.AuditAccepted && r.Status != control.AuditDuplicate {
					d.log.Warn("网关拒收审计批次，保留在本机队列", "batch", pend[i].Seq, "reason", r.Reason)
					why := rejectText(pend[i].Seq, r.Reason)
					d.auditRejected.Store(&why)
					central = -1
					return
				}
				central = 1
				d.auditRejected.Store(nil)
				if err := d.book.AuditAck(actx, pend[i].Seq); err != nil {
					return
				}
			}
		}
		if err := d.book.AuditPrune(actx, d.o.auditKeep); err != nil {
			d.log.Warn("清理已确认的审计批次失败", "error", err)
		}
	}()
}

// rejectText 写出网关拒收的原因。原因来自网关，只保留可打印字符并限长后再显示。
func rejectText(batch uint64, reason string) string {
	var b strings.Builder
	n := 0
	for _, r := range reason {
		if n >= 80 {
			b.WriteString("…")
			break
		}
		if unicode.IsPrint(r) && !unicode.Is(unicode.Bidi_Control, r) {
			b.WriteRune(r)
			n++
		}
	}
	if b.Len() == 0 {
		b.WriteString("没有给出原因")
	}
	return fmt.Sprintf("第 %d 批：%s", batch, b.String())
}

func (d *daemon) auditReject() string {
	if p := d.auditRejected.Load(); p != nil {
		return *p
	}
	return ""
}

// makeAck 为当前策略版本签一份应用结果（GW-03、X03）。“已应用”的含义是：本机已按这个版本
// 和有效的状态证明完成规则下发并读回；否则报告未应用与原因。已应用时一并报告执行的撤销名单版本（T07）。
func (d *daemon) makeAck() {
	v := d.loaded.PolicyVersion
	if v == 0 {
		return
	}
	reason := d.unfinished
	if reason == "" {
		reason = d.loaded.ProofProblem
	}
	// 撤销名单还没写进握手阻断名单时不报“已应用”：确认里带着撤销版本，签发端据此判断撤销是否到位（T07）。
	if reason == "" && d.revokedErr {
		reason = "撤销的证书尚未写进握手阻断名单"
	}
	rev := d.loaded.RevocationVersion
	key := fmt.Sprintf("%d/%d/%s", v, rev, reason)
	if key == d.ackFor {
		return
	}
	raw, err := endpoint.SignAck(d.auth, d.world().NetworkID, d.en.Binding.DeviceID, v, rev, reason == "", reason, time.Now())
	if err != nil {
		d.log.Warn("签策略应用确认失败", "error", err)
		return
	}
	d.ack, d.ackFor = raw, key
}

func (d *daemon) probe(ctx context.Context) {
	now := time.Now().Unix()
	swept := d.tn.SweepSessions() // 先把证书不符的会话（含非主会话）拆掉，下面再看路径；拆了谁记下来，身份不符提醒要用
	d.tn.Probe(d.tn.GatewayVIP())
	d.st.Gateway = "unreachable"
	if d.tn.Path(d.tn.GatewayVIP()).State != tunnel.PathNone {
		d.st.Gateway = "connected"
	}
	d.st.Peers = d.st.Peers[:0]
	resynced := false
	// 只靠通配规则联系起来的对端（ADR 0016）：与它有申请或授权往来时才主动探测；
	// 否则不探测、不保活，隧道在发出第一份申请时按需建立。
	busy := map[string]bool{}
	if outs, err := d.book.Outbound(ctx); err == nil {
		for i := range outs {
			busy[outs[i].Peer] = true
		}
	}
	if ins, err := d.book.Inbound(ctx); err == nil {
		for i := range ins {
			busy[ins[i].Peer] = true
		}
	}
	nowT := time.Now()
	keep := map[string]bool{}
	for _, p := range d.loaded.Peers {
		pi := d.tn.Path(p.IP)
		path := pi.State
		d.noteIdentity(p.DeviceID, pi, nowT)
		if why := swept[p.IP]; why != "" {
			// 不符的会话刚才已被拆掉，Path 看不到它了（真设备的会话可能还连着）：照样记一次身份不符。
			d.idBad[identityKey(p.DeviceID, why)] = nowT
		}
		if path != tunnel.PathNone {
			delete(d.retry, p.DeviceID)
		}
		if !p.Wide || busy[p.DeviceID] {
			if path == tunnel.PathNone {
				keep[p.DeviceID] = true
				d.retryPeer(p.DeviceID, p.IP, !pi.CertOK, nowT) // 不可达：按退避间隔重试，不是每个探测周期都建连
				if on, _ := d.online(p.DeviceID, now); on == "online" && d.loaded.TunnelUp[p.DeviceID] && pi.CertOK && d.st.Gateway == "connected" && !d.relayOff.Load() {
					if s := d.retry[p.DeviceID]; s.stuck.IsZero() {
						s.stuck = nowT
					}
				} else {
					d.retry[p.DeviceID].stuck = time.Time{}
				}
			} else {
				d.tn.Probe(p.IP)
			}
		} else if path == tunnel.PathNone {
			ps := ipc.Peer{DeviceID: p.DeviceID, IP: p.IP.String(), Fingerprint: p.Fingerprint, CertFingerprint: p.CertFingerprint, Related: true,
				Path: ipc.PathIdle}
			ps.Online, ps.OnlineAt = d.online(p.DeviceID, now)
			delete(d.since, p.DeviceID)
			d.st.Peers = append(d.st.Peers, ps)
			continue
		}
		ps := ipc.Peer{DeviceID: p.DeviceID, IP: p.IP.String(), Fingerprint: p.Fingerprint, CertFingerprint: p.CertFingerprint, Related: true,
			Path: string(path), Since: now}
		ps.Online, ps.OnlineAt = d.online(p.DeviceID, now)
		if s := d.retry[p.DeviceID]; s != nil {
			ps.Reason, ps.Retry = d.whyNone(s), int(s.every/time.Second)
		}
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
	for id := range d.retry {
		if !keep[id] {
			delete(d.retry, id) // 已不是对端，或不再主动连它
		}
	}
	d.resetGatewayIfStuck(nowT)
	d.forgetGone(ctx)
	// 成员目录里与本机没有规则的设备：只列出身份，不探测、不建隧道，也拿不到它们的真实地址。
	for _, p := range d.loaded.Directory {
		ps := ipc.Peer{DeviceID: p.DeviceID, IP: p.IP.String(), Fingerprint: p.Fingerprint, CertFingerprint: p.CertFingerprint}
		ps.Online, ps.OnlineAt = d.online(p.DeviceID, now)
		d.st.Peers = append(d.st.Peers, ps)
	}
	d.noteLinks(ctx)
	if resynced {
		d.recompute(ctx)
	}
	d.kickSend(ctx)
	d.conditions(ctx)
}

// retryPeer 到了重试时刻就对没有可用数据路径的对端发起一次建连（一次建连本身按握手参数重发若干次），
// 并把下一次排在翻倍后的间隔之后。探测周期与每秒的检查都调用它。
// forgetGone 清掉已不是对端的设备留下的记录：按设备记的几张表不随见过的设备数一直涨，
// 它们名下未恢复的路径与身份事件也标成已恢复（对端都不在了，这些事件再也等不到“恢复”）。
func (d *daemon) forgetGone(ctx context.Context) {
	cur := make(map[string]bool, len(d.loaded.Peers))
	for _, p := range d.loaded.Peers {
		cur[p.DeviceID] = true
	}
	for id := range d.since {
		if !cur[id] {
			delete(d.since, id)
		}
	}
	for id := range d.peerCert {
		if !cur[id] {
			delete(d.peerCert, id)
			delete(d.overlap, id)
		}
	}
	for key := range d.alertSeen {
		id, ok := strings.CutPrefix(key, "path/")
		if !ok {
			var rest string
			if rest, ok = strings.CutPrefix(key, "identity/"); ok {
				id, _, _ = strings.Cut(rest, "/")
			}
		}
		if !ok || cur[id] {
			continue
		}
		if d.alerts[key] {
			if _, err := d.book.ResolveEvent(ctx, key); err != nil {
				continue // 下一轮再试
			}
		}
		delete(d.alerts, key)
		delete(d.alertSeen, key)
	}
	for key := range d.idBad {
		rest, _ := strings.CutPrefix(key, "identity/")
		if id, _, _ := strings.Cut(rest, "/"); !cur[id] {
			delete(d.idBad, key)
		}
	}
}

// resetGatewayIfStuck 是建中继卡死的兜底：有对端持续 --relay-reset-after 没有路径，而网关连着、中继开着、
// 网关报它在线且网关到它的隧道连着，就重建本机到网关的会话（Tunnel.ResetGateway），各对端重新计时。
// 对端只通 HTTPS 时控制面在线而隧道不通，重建解决不了，所以要看网关报的隧道状态；网关没给出时不重建。
// 代价是本机经网关的其他中继要跟着重建，所以连续重建的间隔翻倍。
func (d *daemon) resetGatewayIfStuck(now time.Time) {
	var oldest time.Time
	for _, s := range d.retry {
		if !s.stuck.IsZero() && (oldest.IsZero() || s.stuck.Before(oldest)) {
			oldest = s.stuck
		}
	}
	was := d.gwReset.slowed()
	if !d.gwReset.due(oldest, now, d.o.relayResetAfter, d.o.relayResetSlow) {
		return
	}
	d.log.Warn("到对端持续没有路径而经网关中继本该能通：重建到网关的会话", "stuck_for", now.Sub(oldest).Round(time.Second).String(), "next_after", d.gwReset.every.String())
	if d.gwReset.slowed() && !was {
		d.log.Warn("连续重建到网关的会话都没有让中继建起来：改为低频重试，免得反复打断经网关到其他对端的中继", "tries", gwResetTries, "every", d.gwReset.every.String())
	}
	d.tn.ResetGateway()
	for _, s := range d.retry {
		if !s.stuck.IsZero() {
			s.stuck = now
		}
	}
}

func (d *daemon) retryPeer(id string, ip netip.Addr, certBad bool, now time.Time) {
	s := d.retry[id]
	if s == nil {
		s = &retryState{ip: ip}
		d.retry[id] = s
	}
	s.certBad = s.certBad || certBad
	if now.Before(s.next) {
		return
	}
	d.tn.Probe(ip)
	s.every = backoff(s.every, d.o.probeEvery, d.o.retryMax)
	s.next = now.Add(s.every)
}

// backoff 给出下一次重试的间隔：第一次取 base，之后每次翻倍，不超过 max。
func backoff(every, base, max time.Duration) time.Duration {
	if every == 0 {
		return min(base, max)
	}
	return min(2*every, max)
}

// noteIdentity 记下一个已知设备的会话证书是否与登记的相符（OPS-04 身份不符提醒）。
// 不符的会话已由 Path 拆除；拆除之后到下一次连上之间路径为空，这期间不算恢复。
// 冒用者与真设备同时在线时，真设备会在两次冒用之间重新连上：要等它以登记的证书连着、
// 且 --alert-after 内没有再出现不符，才算恢复，免得同一件事反复记成新事件。
func (d *daemon) noteIdentity(id string, pi tunnel.PathInfo, now time.Time) {
	switch {
	case pi.Mismatch != "":
		d.idBad[identityKey(id, pi.Mismatch)] = now
	case pi.State != tunnel.PathNone:
		for _, why := range identityWhy {
			k := identityKey(id, why)
			if t, ok := d.idBad[k]; ok && now.Sub(t) >= d.o.alertAfter {
				delete(d.idBad, k)
			}
		}
	}
}

var identityWhy = []string{tunnel.MismatchNonconforming, tunnel.MismatchUnregistered}

func identityKey(id, why string) string { return "identity/" + id + "/" + why }

// identityText 是身份不符事件的说明；不带对端的真实地址与证书指纹（锁屏时只显示“有待处理的组网事件”）。
func identityText(ip, why string) string {
	if why == tunnel.MismatchNonconforming {
		return ip + " 出示的隧道证书不符合本网络的签发约束，会话已拆除，不放行"
	}
	return ip + " 出示的隧道证书不是登记的那张（可能已被替换或撤销），会话已拆除，不放行"
}

// whyNone 给出到一个对端没有可用数据路径的最近原因（故障表第 3 行“最近失败原因和重试状态”）。
func (d *daemon) whyNone(s *retryState) string {
	switch {
	case s.certBad:
		return "对端出示的证书与登记的不符，会话已拆除"
	case d.st.Gateway != "connected":
		return "直连没有建立；到网关隧道不通，无法中继"
	case d.relayOff.Load():
		return "直连没有建立；网关没有开启中继"
	}
	return "直连与经网关中继都没有建立（对端可能不在线）"
}

// noteLinks 把各对端隧道的建立、断开与路径切换记进本机连接日志（勘误 D1、D2）。
// 只在本机；写不进去只告警，不影响业务。
func (d *daemon) noteLinks(ctx context.Context) {
	// 上次运行留下的未结束记录，结束时间无从得知，照实标为未知；做完这一步才记本次的。
	// 不在启动时做：本机库写不进时启动要进入“业务全部暂停”，不能因为这条记账退出（规格 L279）。
	if !d.linksClosed {
		if err := d.book.LinksCloseUnknown(ctx); err != nil {
			d.log.Warn("写本机连接日志失败", "error", err)
			return
		}
		d.linksClosed = true
	}
	cur := map[string]string{}
	for _, p := range d.st.Peers {
		if p.Path == string(tunnel.PathDirect) || p.Path == string(tunnel.PathRelay) {
			cur[p.DeviceID] = p.Path
		}
	}
	for id, path := range cur {
		if d.links[id] == path {
			continue
		}
		if err := d.book.LinkUp(ctx, id, path, d.o.linksMax); err != nil {
			d.log.Warn("写本机连接日志失败", "error", err)
			continue
		}
		d.links[id] = path
	}
	for id := range d.links {
		if _, ok := cur[id]; ok {
			continue
		}
		if err := d.book.LinkDown(ctx, id); err != nil {
			d.log.Warn("写本机连接日志失败", "error", err)
			continue
		}
		delete(d.links, id)
	}
}

// startupChecks 在第一次下发规则之前做两件事：
//   - 试写本机库（规格 L279）。写不进就无法保证此前的拒绝与撤回已经落盘，业务全部暂停，可写后自动放开；
//   - 对照库里的墙上时钟高水位（POL-05、T07）。时钟早于上次运行时记下的时刻，说明被往回拨过：先隔离，重新取得可信状态。
func (d *daemon) startupChecks(ctx context.Context) {
	if faultBuild {
		d.log.Warn("这是故障注入构建（-tags qiaofault），只用于实验网")
	}
	now := time.Now()
	d.clock.step(now.UnixNano(), bootNanos())
	if high, err := d.book.WallHigh(ctx); err == nil && high > 0 && now.Unix() < high-int64(clockJumpTolerance/time.Second) {
		d.clockLost(ctx, fmt.Sprintf("本机时钟早于上次运行时记下的时刻 %s", time.Unix(high, 0).Format(time.RFC3339)))
	}
	if err := d.book.ProbeWrite(ctx, false); err != nil {
		d.storageBad = "本机库写不进（" + err.Error() + "），无法确认此前的拒绝与撤回都已落盘"
		d.log.Error("本机库写不进，业务全部暂停，恢复可写后自动放开", "error", err)
		return
	}
	d.wallHigh = now
}

// checkNets 是网络变化时的检查（规格 L220“入网、启动、唤醒和网络变化时再检查”；CL-02）。每秒读一次本机接口地址与路由，
// 变了就让隧道重新通告地址、重新打洞（换网、唤醒后尽快恢复），并重查组网网段冲突。有冲突时冲突范围内的对端暂停组网通信，
// 发往这些地址的明文由出站保护挡住（启动时装入，运行中由 checkGuard 定期读回、被清掉时重装）；冲突消失后自动恢复。启动时的冲突在 main 里直接拒绝启动。
func (d *daemon) checkNets(ctx context.Context) {
	if d.localNets == nil {
		return
	}
	nets, err := d.localNets()
	if err != nil {
		return
	}
	changed, conflict := d.noteNets(nets)
	if !changed {
		return
	}
	d.log.Info("本机网络变化：重新通告地址，重查组网网段冲突与出站保护")
	d.tn.Rebind()
	// 网络变化常伴随防火墙服务重载规则集：马上复核一次，不等下一个周期。
	if d.checkGuard(ctx) {
		conflict = true
	}
	if !conflict {
		return
	}
	if len(d.conflicts) > 0 {
		d.log.Error("组网网段冲突：冲突范围内的对端暂停组网通信，冲突消失后自动恢复", "conflict", conflictText(d.conflicts))
	} else {
		d.log.Info("组网网段冲突已消失，恢复组网通信")
	}
	d.recompute(ctx)
}

// noteNets 记下本机当前的网络：返回网络是否变了，以及冲突是否随之变了。
func (d *daemon) noteNets(nets []preflight.LocalNet) (changed, conflict bool) {
	key := netsKey(nets)
	if key == d.netKey {
		return false, false
	}
	d.netKey = key
	cs := preflight.FindConflicts(d.overlay, nets, d.o.tun)
	if conflictText(cs) == conflictText(d.conflicts) {
		return true, false
	}
	d.conflicts = cs
	return true, true
}

// netsKey 是本机接口地址与路由的摘要，顺序无关。
func netsKey(nets []preflight.LocalNet) string {
	ks := make([]string, 0, len(nets))
	for _, n := range nets {
		ks = append(ks, n.Iface+"|"+n.Source+"|"+n.Prefix.String())
	}
	sort.Strings(ks)
	return strings.Join(ks, "\n")
}

func conflictText(cs []preflight.Conflict) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		parts = append(parts, c.String())
	}
	return strings.Join(parts, "；")
}

// inConflict：ip 落在冲突的本机网络里。
func (d *daemon) inConflict(ip netip.Addr) bool {
	for _, c := range d.conflicts {
		if c.With.Prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// dropConflicted 去掉冲突范围内对端的规则。
func (d *daemon) dropConflicted(rs []tunnel.Rule) []tunnel.Rule {
	if len(d.conflicts) == 0 {
		return rs
	}
	out := rs[:0:0]
	for _, r := range rs {
		if !d.inConflict(r.Peer) {
			out = append(out, r)
		}
	}
	return out
}

// clockLost 记一次时钟失信：业务全部暂停，并马上开始一次新的同步。
func (d *daemon) clockLost(ctx context.Context, why string) {
	d.clockGen++
	d.clockBad = why
	d.log.Error("本机时钟不可信，业务全部暂停，在当前时钟下取得新的状态证明后恢复", "detail", why)
	d.startSync(ctx)
}

// tick 是每秒的检查：墙上时钟有没有跳变，本机网络有没有变（网段冲突），暂停中的本机库是否已可写，没写进库的拒绝、撤回与取消重写一次，
// 每分钟记一次墙上时钟高水位。
func (d *daemon) tick(ctx context.Context) {
	now := time.Now()
	if jump, ok := d.clock.step(now.UnixNano(), bootNanos()); !ok {
		dir := "往前"
		if jump < 0 {
			dir, jump = "往回", -jump
		}
		d.clockLost(ctx, fmt.Sprintf("本机墙上时钟%s跳了 %s", dir, jump.Round(time.Second)))
	}
	d.checkNets(ctx)
	if now.Sub(d.guardAt) >= d.o.guardEvery {
		d.checkGuard(ctx)
	}
	if d.storageBad != "" {
		if err := d.book.ProbeWrite(ctx, false); err == nil {
			d.log.Info("本机库已可写，恢复业务")
			d.storageBad, d.wallHigh = "", now
		}
	}
	for id, s := range d.retry {
		if !now.Before(s.next) {
			d.retryPeer(id, s.ip, false, now)
		}
	}
	if d.book.Held() > 0 {
		n, err := d.book.RetryHeld(ctx, d.world())
		if n > 0 {
			d.log.Info("此前没写进本机库的拒绝、撤回、取消或缩短已写入", "count", n)
			d.kickSend(ctx)
		}
		if err != nil && n == 0 && now.Unix()%60 == 0 {
			d.log.Warn("拒绝、撤回、取消或缩短仍没能写进本机库，维持收紧", "pending", d.book.Held(), "error", err)
		}
	}
	if d.clockBad == "" && d.storageBad == "" && now.Sub(d.wallHigh) >= wallHighEvery {
		reset := d.clockReset
		if err := d.book.ProbeWrite(ctx, reset); err != nil {
			d.log.Warn("记录墙上时钟高水位失败", "error", err)
		} else {
			d.wallHigh, d.clockReset = now, false
		}
	}
}

// jitter 给周期加上 ±10% 的抖动，避免全网设备同一时刻同步（POL-05）。
func jitter(base time.Duration) time.Duration {
	return base - base/10 + time.Duration(rand.Int64N(int64(base)/5+1))
}

func (d *daemon) loop(ctx context.Context) error {
	d.run = ctx
	d.reload()
	d.startupChecks(ctx)
	d.recompute(ctx) // 用本机已有的、重新验证过的状态起来：网关不可达时，仍在截止时间内的授权可以恢复
	d.makeAck()
	d.probe(ctx)
	d.startSync(ctx)
	go d.watch(ctx)
	syncT := time.NewTimer(jitter(d.o.syncEvery))
	probeT, tick := time.NewTicker(d.o.probeEvery), time.NewTicker(time.Second)
	defer syncT.Stop()
	defer probeT.Stop()
	defer tick.Stop()
	lastSweep := time.Now()
	for {
		select {
		case <-ctx.Done():
			// 先把闸门与上游规则收到最紧，再去拆隧道：收尾期间不按旧规则继续放行。
			if err := d.tn.SetRules(nil, nil, nil); err != nil {
				d.log.Warn("停止前收紧规则失败；闸门已停在只紧不松的一侧", "error", err)
			}
			d.log.Info("端点服务停止；出站保护保留")
			return nil
		case <-syncT.C:
			d.startSync(ctx)
			syncT.Reset(jitter(d.o.syncEvery))
		case err := <-d.synced:
			d.onSynced(ctx, err)
		case <-d.poke:
			if d.syncBusy {
				d.syncMore = true
			} else {
				d.startSync(ctx)
			}
		case fn := <-d.calls: // 本机接口（qiaoctl、托盘）交来的调用
			fn()
		case m := <-d.msgs:
			d.onPeerMsg(ctx, m)
		case rs := <-d.sent:
			d.onSent(ctx, rs)
		case <-probeT.C:
			d.probe(ctx)
		case <-tick.C:
			// 截止时间到点即停：授权、证书、状态证明任何一个到期，下一秒规则就收回（POL-05、UX-06）。
			// 闸门本身也按包比对截止；这里是把规则收回、把状态与界面跟上。
			d.tick(ctx)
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

package tunnel

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// gate 是隧道接口与上游数据面之间的闸门。
//
// 它有两个作用：
//
//  1. 差距 G1（PRIV-01；发布阻断项“向未经批准的候选地址发起探测”）。上游对出站包是先握手后查规则：
//     本机任何程序向组网段内任意地址发一个包，都会触发灯塔查询和对该地址的握手探测。
//     闸门在包交给上游之前拦下不该发的，上游根本看不到它。
//  2. 即时阻断（POL-04、NFR-03，差距 G5）。闸门按（对端、协议、端口、方向）判断，整张表原子替换。
//     收紧时先换闸门——此后新旧流的包在进出接口时即被丢弃——再去重载上游规则；放宽时反过来。
//
// 业务规则各带一个绝对截止（Unix 秒，墙上时钟）：授权截止、中央状态证明截止、双方证书截止中最早的一个。
// 每个包都比对它，所以即使守护进程的循环停顿（例如系统刚从休眠中醒来），过了截止的包也一个都不交付
// （POL-05“唤醒后先检查截止时间”）。截止为 0 的规则不放行。对端控制端口单独判断，不受截止约束：
// 证明过期后仍要能送达拒绝与撤回通知（规格 L387）。
//
// 闸门与上游防火墙是两层，任何一层拒绝即拒绝。闸门是无状态的：
// “回程包”按“对端端口等于已放行的服务端口”认定，TCP 回程方向上不接受新建连接的 SYN；
// 更细的连接状态由上游的连接跟踪负责。
type gate struct {
	state atomic.Pointer[gateState]

	// held 是会话证书与登记不符而被扣住的对端（ID-02、ADR 0011 的 G3）：与它之间的包双向都不交付，控制端口也一样，
	// 直到看到它出示登记的证书（Tunnel.Path）。整张表原子替换；写入方持 holdMu。
	held   atomic.Pointer[map[netip.Addr]struct{}]
	holdMu sync.Mutex

	// 丢弃计数，供诊断；不记录包内容与地址。
	DropOutNotIPv4, DropOutSrc, DropOutDst atomic.Uint64
	DropInSrc, DropInDst, DropInNotIPv4    atomic.Uint64
}

type flowKey struct {
	peer  netip.Addr
	proto uint8
	port  uint16 // 服务端口
}

// allKey 是“该对端的全部 TCP 与 UDP 端口”（ADR 0016）在表里的键：协议与端口都为 0。
// 它与具体端口的键并存、各自增删；判定时先查具体键，再查它。
func allKey(peer netip.Addr) flowKey { return flowKey{peer: peer} }

// keyOf 把一条规则换成表键。ok 为假：规则不合规，不进表（等于拒绝）。
func keyOf(r Rule) (flowKey, bool) {
	if r.Proto == protoAnyName {
		return allKey(r.Peer), r.Port == 0
	}
	pn := protoNum(r.Proto)
	return flowKey{r.Peer, pn, r.Port}, pn != 0 && r.Port != 0
}

// hit 判断（对端、协议、端口）在 now（Unix 秒）是否放行：先查具体端口，再查“全部端口”。
func hit(m map[flowKey]int64, peer netip.Addr, proto uint8, port uint16, now int64) bool {
	if u, ok := m[flowKey{peer, proto, port}]; ok && now < u {
		return true
	}
	u, ok := m[allKey(peer)]
	return ok && now < u
}

type gateState struct {
	self  netip.Addr
	peers map[netip.Addr]struct{} // 与本机有中央规则的对端：可以探测与建连
	ctl   uint16                  // 对端控制端口（TCP），对 peers 双向放行，不受截止约束；0 = 无
	in    map[flowKey]int64       // 对端 → 本机的服务端口 → 截止
	out   map[flowKey]int64       // 本机 → 对端的服务端口 → 截止
}

// control 判断这是不是发往（或来自）某个许可对端控制端口的 TCP 包。
func (st *gateState) control(peer netip.Addr, proto uint8, port uint16) bool {
	if st.ctl == 0 || proto != protoTCP || port != st.ctl {
		return false
	}
	_, ok := st.peers[peer]
	return ok
}

const (
	protoTCP = 6
	protoUDP = 17

	protoAnyName = "any" // 与 core.ProtoAny 同值；本包不导入 core
)

func protoNum(s string) uint8 {
	switch s {
	case "tcp":
		return protoTCP
	case "udp":
		return protoUDP
	}
	return 0
}

func newGate(self netip.Addr, ctl uint16) *gate {
	g := &gate{}
	g.state.Store(&gateState{self: self, peers: map[netip.Addr]struct{}{}, ctl: ctl, in: map[flowKey]int64{}, out: map[flowKey]int64{}})
	return g
}

// ruleKeys 把规则换成表。截止不大于 0 的规则不进表（等于拒绝）；同一个键取最晚的截止。
func ruleKeys(self netip.Addr, rules []Rule) map[flowKey]int64 {
	m := make(map[flowKey]int64, len(rules))
	for _, r := range rules {
		if k, ok := keyOf(r); ok && r.Peer.Is4() && r.Peer != self && r.Until > 0 && r.Until > m[k] {
			m[k] = r.Until
		}
	}
	return m
}

// intersect 取两张表都有的键，截止取较早的一个：收紧这一步不会让任何范围开得更久。
func intersect(a, b map[flowKey]int64) map[flowKey]int64 {
	m := map[flowKey]int64{}
	for k, ua := range a {
		if ub, ok := b[k]; ok {
			m[k] = min(ua, ub)
		}
	}
	return m
}

// packetInfo 取出 IPv4 包的地址、协议与端口。以下情况 ok 为假（一律丢弃，POL-01）：
// 不是合法的 IPv4 包头；不是 TCP / UDP；是分片（无法判定端口）；传输层头部不完整。
func packetInfo(p []byte) (src, dst netip.Addr, proto uint8, sport, dport uint16, syn bool, ok bool) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return
	}
	ihl := int(p[0]&0x0f) * 4
	if ihl < 20 || ihl > len(p) {
		return
	}
	src, dst = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
	if binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 { // MF 标志或非零片偏移
		return
	}
	proto = p[9]
	l4 := p[ihl:]
	switch proto {
	case protoTCP:
		if len(l4) < 20 {
			return
		}
		syn = l4[13]&0x12 == 0x02 // SYN 置位且 ACK 未置位：新建连接
	case protoUDP:
		if len(l4) < 8 {
			return
		}
	default:
		return
	}
	return src, dst, proto, binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4]), syn, true
}

// ipv4Addrs 取出 IPv4 包头里的源与目的地址，供计数分类用。
func ipv4Addrs(p []byte) (src, dst netip.Addr, ok bool) {
	if len(p) < 20 || p[0]>>4 != 4 || int(p[0]&0x0f)*4 < 20 || int(p[0]&0x0f)*4 > len(p) {
		return src, dst, false
	}
	return netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20])), true
}

// isHeld 报告对端是否被扣住。
func (g *gate) isHeld(peer netip.Addr) bool {
	m := g.held.Load()
	if m == nil {
		return false
	}
	_, ok := (*m)[peer]
	return ok
}

// setHeld 扣住或放开一个对端；状态没有变化时不换表。
func (g *gate) setHeld(peer netip.Addr, hold bool) {
	if g.isHeld(peer) == hold {
		return
	}
	g.holdMu.Lock()
	defer g.holdMu.Unlock()
	next := map[netip.Addr]struct{}{}
	if m := g.held.Load(); m != nil {
		for p := range *m {
			next[p] = struct{}{}
		}
	}
	if hold {
		next[peer] = struct{}{}
	} else {
		delete(next, peer)
	}
	g.held.Store(&next)
}

// keepHeld 只留下仍在 peers 里的扣住项（对端不再有中央规则时，它本来就不在许可集里）。
func (g *gate) keepHeld(peers map[netip.Addr]struct{}) {
	g.holdMu.Lock()
	defer g.holdMu.Unlock()
	m := g.held.Load()
	if m == nil || len(*m) == 0 {
		return
	}
	next := map[netip.Addr]struct{}{}
	for p := range *m {
		if _, ok := peers[p]; ok {
			next[p] = struct{}{}
		}
	}
	g.held.Store(&next)
}

// allowOut 判定一个从本机发往隧道的包能否交给上游。
func (g *gate) allowOut(p []byte) bool {
	src, dst, ok := ipv4Addrs(p)
	if !ok {
		g.DropOutNotIPv4.Add(1)
		return false
	}
	st := g.state.Load()
	if src != st.self {
		g.DropOutSrc.Add(1)
		return false
	}
	if g.isHeld(dst) {
		g.DropOutDst.Add(1)
		return false
	}
	_, _, proto, sport, dport, syn, ok := packetInfo(p)
	if ok {
		now := time.Now().Unix()
		if hit(st.out, dst, proto, dport, now) || st.control(dst, proto, dport) { // 本机发起，去对端的服务端口
			return true
		}
		if !syn && (hit(st.in, dst, proto, sport, now) || st.control(dst, proto, sport)) { // 本机服务的回程
			return true
		}
	}
	g.DropOutDst.Add(1)
	return false
}

// allowIn 判定一个上游解密后要写回接口的包能否交给本机。
func (g *gate) allowIn(p []byte) bool {
	src, dst, ok := ipv4Addrs(p)
	if !ok {
		g.DropInNotIPv4.Add(1)
		return false
	}
	st := g.state.Load()
	if dst != st.self {
		g.DropInDst.Add(1)
		return false
	}
	if g.isHeld(src) {
		g.DropInSrc.Add(1)
		return false
	}
	_, _, proto, sport, dport, syn, ok := packetInfo(p)
	if ok {
		now := time.Now().Unix()
		if hit(st.in, src, proto, dport, now) || st.control(src, proto, dport) { // 对端发起，到本机的服务端口
			return true
		}
		if !syn && (hit(st.out, src, proto, sport, now) || st.control(src, proto, sport)) { // 本机发起的连接的回程
			return true
		}
	}
	g.DropInSrc.Add(1)
	return false
}

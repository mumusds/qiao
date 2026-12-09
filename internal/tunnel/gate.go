package tunnel

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"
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
// 闸门与上游防火墙是两层，任何一层拒绝即拒绝。闸门是无状态的：
// “回程包”按“对端端口等于已放行的服务端口”认定，TCP 回程方向上不接受新建连接的 SYN；
// 更细的连接状态由上游的连接跟踪负责。
type gate struct {
	state atomic.Pointer[gateState]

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

func hit(m map[flowKey]struct{}, peer netip.Addr, proto uint8, port uint16) bool {
	if _, ok := m[flowKey{peer, proto, port}]; ok {
		return true
	}
	_, ok := m[allKey(peer)]
	return ok
}

type gateState struct {
	self  netip.Addr
	peers map[netip.Addr]struct{} // 与本机有中央规则的对端：可以探测与建连
	in    map[flowKey]struct{}    // 对端 → 本机的服务端口
	out   map[flowKey]struct{}    // 本机 → 对端的服务端口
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

func newGate(self netip.Addr) *gate {
	g := &gate{}
	g.state.Store(&gateState{self: self, peers: map[netip.Addr]struct{}{}, in: map[flowKey]struct{}{}, out: map[flowKey]struct{}{}})
	return g
}

func ruleKeys(self netip.Addr, rules []Rule) map[flowKey]struct{} {
	m := make(map[flowKey]struct{}, len(rules))
	for _, r := range rules {
		if k, ok := keyOf(r); ok && r.Peer.Is4() && r.Peer != self {
			m[k] = struct{}{}
		}
	}
	return m
}

func intersect(a, b map[flowKey]struct{}) map[flowKey]struct{} {
	m := map[flowKey]struct{}{}
	for k := range a {
		if _, ok := b[k]; ok {
			m[k] = struct{}{}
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
	_, _, proto, sport, dport, syn, ok := packetInfo(p)
	if ok {
		if hit(st.out, dst, proto, dport) { // 本机发起，去对端的服务端口
			return true
		}
		if !syn && hit(st.in, dst, proto, sport) { // 本机服务的回程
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
	_, _, proto, sport, dport, syn, ok := packetInfo(p)
	if ok {
		if hit(st.in, src, proto, dport) { // 对端发起，到本机的服务端口
			return true
		}
		if !syn && hit(st.out, src, proto, sport) { // 本机发起的连接的回程
			return true
		}
	}
	g.DropInSrc.Add(1)
	return false
}

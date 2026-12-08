package tunnel

import (
	"net/netip"
	"sync/atomic"
)

// gate 是隧道接口与上游数据面之间的闸门（差距 G1；PRIV-01；发布阻断项“向未经批准的候选地址发起探测”）。
//
// 上游对出站包是先握手后查规则：本机任何程序向组网段内任意地址发一个包，都会触发灯塔查询
// 和对该地址的握手探测。闸门在包交给上游之前拦下不该发的：上游根本看不到它。
// 入站方向（解密后写回接口之前）再查一次，作为上游自身检查之外的第二道。
type gate struct {
	state atomic.Pointer[gateState]

	// 丢弃计数，供诊断；不记录包内容与地址。
	DropOutNotIPv4, DropOutSrc, DropOutDst atomic.Uint64
	DropInSrc, DropInDst, DropInNotIPv4    atomic.Uint64
}

type gateState struct {
	self  netip.Addr
	peers map[netip.Addr]struct{}
}

func newGate(self netip.Addr) *gate {
	g := &gate{}
	g.set(self, nil)
	return g
}

// set 原子地换上新的许可集。许可集为空时，闸门拒绝一切。
func (g *gate) set(self netip.Addr, peers []netip.Addr) {
	m := make(map[netip.Addr]struct{}, len(peers))
	for _, p := range peers {
		if p.Is4() && p != self {
			m[p] = struct{}{}
		}
	}
	g.state.Store(&gateState{self: self, peers: m})
}

// ipv4Addrs 取出 IPv4 包头里的源与目的地址。不是合法的 IPv4 包头时 ok 为假。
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
	if _, ok := st.peers[dst]; !ok {
		g.DropOutDst.Add(1)
		return false
	}
	return true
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
	if _, ok := st.peers[src]; !ok {
		g.DropInSrc.Add(1)
		return false
	}
	return true
}

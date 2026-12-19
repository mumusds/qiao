package tunnel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
)

var overlayNet = netip.MustParsePrefix("10.77.0.0/24")

type loopCA struct {
	pem  []byte
	sign nebcert.SignFunc
	t    *testing.T
}

func newLoopCA(t *testing.T) *loopCA {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil }
	now := time.Now().Add(-time.Hour)
	ca, err := nebcert.NewCA("test-net", overlayNet, pub, now, now.Add(48*time.Hour), sign)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ca.MarshalPEM()
	return &loopCA{pem: p, sign: sign, t: t}
}

func (c *loopCA) issue(id, ip string) (*keystore.TunnelKey, []byte) {
	k, _ := keystore.GenerateTunnel()
	ca, _ := nebcert.ParseCA(c.pem)
	now := time.Now().Add(-time.Minute)
	crt, err := nebcert.Issue(ca, c.sign, nebcert.Request{DeviceID: id, VirtualIP: netip.MustParseAddr(ip), TunnelPublicKey: k.Public(), NotBefore: now, NotAfter: now.Add(time.Hour)})
	if err != nil {
		c.t.Fatal(err)
	}
	p, _ := crt.MarshalPEM()
	return k, p
}

// pipeTun 在测试里充当隧道接口：app 一侧写入的包由隧道读走，隧道写回的包由 app 一侧读到。
type pipeTun struct {
	toTunnel   chan []byte
	fromTunnel chan []byte
	done       chan struct{}
}

func newPipeTun() *pipeTun {
	return &pipeTun{toTunnel: make(chan []byte, 64), fromTunnel: make(chan []byte, 64), done: make(chan struct{})}
}
func (p *pipeTun) Read(b []byte) (int, error) {
	select {
	case pkt := <-p.toTunnel:
		return copy(b, pkt), nil
	case <-p.done:
		return 0, os.ErrClosed
	}
}
func (p *pipeTun) Write(b []byte) (int, error) {
	select {
	case p.fromTunnel <- append([]byte(nil), b...):
	default:
	}
	return len(b), nil
}
func (p *pipeTun) Close() error {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
	return nil
}

func udpPacket(src, dst netip.Addr, dport uint16, payload string) []byte {
	b := make([]byte, 28+len(payload))
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(b[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(b[20:], 40000)
	binary.BigEndian.PutUint16(b[22:], dport)
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(payload)))
	copy(b[28:], payload)
	return b
}

func freePort(t *testing.T) netip.AddrPort {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func recv(p *pipeTun, d time.Duration) string {
	select {
	case b := <-p.fromTunnel:
		if len(b) > 28 {
			return string(b[28:])
		}
		return "?"
	case <-time.After(d):
		return ""
	}
}

type node struct {
	tun  *Tunnel
	pipe *pipeTun
	ip   netip.Addr
}

func startEndpoint(t *testing.T, ca *loopCA, id, ip string, gw netip.AddrPort) *node {
	k, crt := ca.issue(id, ip)
	p := newPipeTun()
	tn, err := Start(Config{CAPEM: ca.pem, CertPEM: crt, Key: k, Self: netip.MustParseAddr(ip), Overlay: overlayNet,
		Listen: freePort(t), GatewayUnderlay: gw.String(), TunName: "qiaotest", Tun: p})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tn.Stop)
	return &node{tun: tn, pipe: p, ip: netip.MustParseAddr(ip)}
}

// 三个节点跑在回环上：网关 G、端点 A 与 B，另有 C 与任何人都没有规则。
func TestEndpointsThroughGateway(t *testing.T) {
	ca := newLoopCA(t)
	gk, gcrt := ca.issue("gateway", "10.77.0.1")
	gwAddr := freePort(t)
	g, err := Start(Config{Gateway: true, CAPEM: ca.pem, CertPEM: gcrt, Key: gk, Self: netip.MustParseAddr("10.77.0.1"), Overlay: overlayNet, Listen: gwAddr, Relay: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Stop)
	a := startEndpoint(t, ca, "dev-a", "10.77.0.2", gwAddr)
	b := startEndpoint(t, ca, "dev-b", "10.77.0.3", gwAddr)
	c := startEndpoint(t, ca, "dev-c", "10.77.0.4", gwAddr)

	send := func(from *node, to netip.Addr, port uint16, msg string) {
		from.pipe.toTunnel <- udpPacket(from.ip, to, port, msg)
	}

	// 1. 没有规则时：闸门拦下，上游看不到包，不产生对 B 的握手（G1）。
	send(a, b.ip, 5000, "before-rules")
	if got := recv(b.pipe, 500*time.Millisecond); got != "" {
		t.Fatalf("没有规则却送达: %q", got)
	}
	if d, _, _, _ := a.tun.Drops(); d != 1 {
		t.Fatalf("出站闸门丢弃计数 %d，应为 1", d)
	}
	if a.tun.ctrl.GetHostInfoByVpnAddr(b.ip, true) != nil || a.tun.ctrl.GetHostInfoByVpnAddr(b.ip, false) != nil {
		t.Fatal("未获准的目的地址触发了握手")
	}

	// 2. 网关默认拒绝一切查询：即使端点两侧都有规则，也拿不到对方地址，建不了会话。
	pair := func(x, y netip.Addr) {
		if err := a.tun.SetRules([]netip.Addr{b.ip}, nil, []Rule{{Peer: b.ip, Proto: "udp", Port: 5000, Until: far}}); err != nil {
			t.Fatal(err)
		}
		if err := b.tun.SetRules([]netip.Addr{a.ip}, []Rule{{Peer: a.ip, Proto: "udp", Port: 5000, Until: far}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	pair(a.ip, b.ip)
	g.SetQueryFilter(func(q, target netip.Addr) bool {
		return (q == a.ip && target == b.ip) || (q == b.ip && target == a.ip)
	})

	// 3. 放行的端口送达。
	deadline := time.Now().Add(15 * time.Second)
	var got string
	for got == "" && time.Now().Before(deadline) {
		send(a, b.ip, 5000, "hello-b")
		got = recv(b.pipe, 300*time.Millisecond)
	}
	if got != "hello-b" {
		t.Fatalf("放行的流量未送达: %q", got)
	}
	if p := a.tun.Path(b.ip); p.State == PathNone || !p.CertOK {
		t.Fatalf("路径状态 %+v", p)
	}

	// 4. 同一对端、未放行的端口不送达（规则精确到端口）。
	send(a, b.ip, 5001, "wrong-port")
	if got := recv(b.pipe, 500*time.Millisecond); got != "" {
		t.Fatalf("未放行的端口送达: %q", got)
	}
	// 5. 反方向没有规则：B 不能向 A 的端口发起。
	b.pipe.toTunnel <- udpPacket(b.ip, a.ip, 5000, "reverse")
	if got := recv(a.pipe, 500*time.Millisecond); got != "" {
		t.Fatalf("反方向未授权却送达: %q", got)
	}
	// 6. 伪造源地址的出站包在本机闸门就被拦下。
	a.pipe.toTunnel <- udpPacket(c.ip, b.ip, 5000, "spoofed-src")
	if got := recv(b.pipe, 500*time.Millisecond); got != "" {
		t.Fatalf("伪造源地址的包送达: %q", got)
	}
	if _, s, _, _ := a.tun.Drops(); s != 1 {
		t.Errorf("伪造源丢弃计数 %d", s)
	}

	// 7. C 与谁都没有规则：C 发往 B 被 C 自己的闸门拦下；即使 C 绕过闸门，网关也不告诉它 B 在哪。
	send(c, b.ip, 5000, "from-c")
	if got := recv(b.pipe, 500*time.Millisecond); got != "" {
		t.Fatalf("无规则的 C 送达了 B: %q", got)
	}
	// 模拟被攻破的 C 去掉了自己的闸门
	c.tun.gate.state.Store(&gateState{self: c.ip, peers: map[netip.Addr]struct{}{b.ip: {}},
		in: map[flowKey]int64{}, out: ruleKeys(c.ip, []Rule{{Peer: b.ip, Proto: "udp", Port: 5000, Until: far}})})
	c.tun.ctrl.CreateTunnel(b.ip)
	time.Sleep(2 * time.Second)
	if c.tun.ctrl.GetHostInfoByVpnAddr(b.ip, false) != nil {
		// 中继通道不受查询过滤约束（见 ADR 0010）：会话可能经网关建立，但 B 没有给 C 的规则。
		send(c, b.ip, 5000, "from-c-bypass")
		if got := recv(b.pipe, 500*time.Millisecond); got != "" {
			t.Fatalf("绕过闸门的 C 送达了 B: %q", got)
		}
	}
	if q := c.tun.ctrl.QueryLighthouse(b.ip); q != nil {
		for owner, c := range *q {
			if len(c.Learned) > 0 || len(c.Reported) > 0 {
				t.Fatalf("网关向无规则的 C 泄露了 B 的候选地址（来源 %s）: %+v", owner, c)
			}
		}
	}

	// 8. 撤掉规则：闸门立刻拦下，会话被拆除。
	if err := a.tun.SetRules(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	send(a, b.ip, 5000, "after-revoke")
	if got := recv(b.pipe, 500*time.Millisecond); got != "" {
		t.Fatalf("撤掉规则后仍送达: %q", got)
	}
	if a.tun.Path(b.ip).State != PathNone {
		t.Error("撤掉规则后会话仍在")
	}
}

func TestRenderIsFixedAndMinimal(t *testing.T) {
	in := renderInput{ca: "CA", cert: "CERT", key: "KEY", listen: netip.MustParseAddrPort("0.0.0.0:4242"),
		gwVIP: netip.MustParseAddr("10.77.0.1"), gwUnderlay: "192.0.2.1:4242", mtu: 1300,
		in: []Rule{{Peer: netip.MustParseAddr("10.77.0.3"), Proto: "tcp", Port: 22, Until: far}, {Peer: netip.MustParseAddr("10.77.0.3"), Proto: "tcp", Port: 22, Until: far},
			{Peer: netip.MustParseAddr("10.77.0.3"), Proto: "icmp", Port: 1, Until: far}, {Peer: netip.MustParseAddr("10.77.0.3"), Proto: "tcp", Port: 0, Until: far}}}
	a, err := render(in)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := render(in)
	if a != b {
		t.Error("同样的输入生成了不同的配置")
	}
	for _, banned := range []string{"sshd", "stats", "serve_dns", "local_api", "am_lighthouse\":true", "\"any\"", "unsafe_routes", "calculated_remotes", "pkcs11"} {
		if strings.Contains(a, banned) {
			t.Errorf("端点配置里出现了 %q", banned)
		}
	}
	if strings.Count(a, `"cidr":"10.77.0.3/32"`) != 1 {
		t.Errorf("重复或不合规的规则没有被去掉: %s", a)
	}
	for _, want := range []string{`"relays":["10.77.0.1"]`, `"relay_allow":["10.77.0.1"]`, `"hosts":["10.77.0.1"]`, `"inbound_action":"drop"`, `"outbound_action":"drop"`, `"cipher":"aes"`,
		`"promote_cooldown":"30s"`, `"promote_interval":"5s"`, `"promote_interval_max":"20s"`,
		fmt.Sprintf(`"read_buffer":%d`, DefaultSocketBuffer), fmt.Sprintf(`"write_buffer":%d`, DefaultSocketBuffer)} {
		if !strings.Contains(a, want) {
			t.Errorf("缺少 %s", want)
		}
	}
	gw, _ := render(renderInput{gateway: true, ca: "CA", cert: "CERT", key: "KEY", listen: netip.MustParseAddrPort("0.0.0.0:4242"), relay: true, mtu: 1300})
	for _, want := range []string{`"am_lighthouse":true`, `"am_relay":true`, `"inbound":[]`, `"outbound":[]`, `"drop_inactive":true`, `"inactivity_timeout":"10m0s"`} {
		if !strings.Contains(gw, want) {
			t.Errorf("网关配置缺少 %s", want)
		}
	}
	if !strings.Contains(gw, fmt.Sprintf(`"read_buffer":%d`, DefaultSocketBuffer)) {
		t.Error("网关的套接字缓冲没有设")
	}
	sys := in
	sys.tun.SocketBuffer = -1
	if c, _ := render(sys); strings.Contains(c, "_buffer") {
		t.Error("套接字缓冲为负时应当不设、用系统默认")
	}
	if strings.Contains(gw, "promote_") || strings.Contains(a, "drop_inactive") {
		t.Error("回切冷却只给端点，空闲回收只给网关")
	}
	if strings.Contains(gw, "relay_allow") {
		t.Error("中继名单只给端点：网关自己不经中继连别人")
	}
	// 超出范围的值被拒绝，不静默截断。
	for _, bad := range []Tuning{{AliveInterval: 1500 * time.Millisecond}, {PendingDeletion: 500 * time.Millisecond}, {PromoteCooldown: time.Millisecond},
		{PromoteInterval: 10 * time.Second, PromoteIntervalMax: 5 * time.Second}, {IdleTimeout: 30 * time.Second}, {SocketBuffer: MaxSocketBuffer + 1}} {
		if bad.withDefaults().check() == nil {
			t.Errorf("%+v 应被拒绝", bad)
		}
	}
	if err := (Tuning{}).withDefaults().check(); err != nil {
		t.Errorf("默认值被拒：%v", err)
	}
	if _, err := render(renderInput{ca: "CA"}); err == nil {
		t.Error("缺少网关地址的端点配置被接受")
	}
}

// 全部端口（ADR 0016）：闸门按对端放行全部 TCP 与 UDP，仍不放 ICMP、分片与别的对端；
// 它与具体端口的键各自增删，读回按规则自己的键。
func TestGateAllPorts(t *testing.T) {
	self, peer, other := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("10.77.0.9")
	all := Rule{Peer: peer, Proto: "any", Until: far}
	const syn, ack = 0x02, 0x10
	udpFrom := func(src, dst netip.Addr, sport, dport uint16) []byte {
		p := udpPacket(src, dst, dport, "")
		binary.BigEndian.PutUint16(p[20:], sport)
		return p
	}
	icmp := udpPacket(peer, self, 1, "")
	icmp[9] = 1
	frag := tcpPacket(peer, self, 40000, 22, ack)
	frag[6] = 0x20

	// 入站全部端口：对端可以连本机任意端口；本机不能借此向对端新建连接。
	g := newGate(self, 0)
	g.state.Store(&gateState{self: self, peers: map[netip.Addr]struct{}{peer: {}}, in: ruleKeys(self, []Rule{all}), out: map[flowKey]int64{}})
	for _, c := range []struct {
		name string
		out  bool
		pkt  []byte
		want bool
	}{
		{"入站 tcp 任意端口", false, tcpPacket(peer, self, 40000, 8443, syn), true},
		{"入站 udp 任意端口", false, udpFrom(peer, self, 40000, 5353), true},
		{"入站 ICMP", false, icmp, false},
		{"入站分片", false, frag, false},
		{"入站：别的对端", false, tcpPacket(other, self, 40000, 22, syn), false},
		{"出站：回程", true, tcpPacket(self, peer, 8443, 40000, ack), true},
		{"出站：本机向对端新建连接", true, tcpPacket(self, peer, 40000, 22, syn), false},
		{"出站：到别的对端", true, tcpPacket(self, other, 8443, 40000, ack), false},
	} {
		got := g.allowIn(c.pkt)
		if c.out {
			got = g.allowOut(c.pkt)
		}
		if got != c.want {
			t.Errorf("%s: 得到 %v", c.name, got)
		}
	}

	// 不合规的写法不进表。
	if m := ruleKeys(self, []Rule{{Peer: peer, Proto: "any", Port: 22, Until: far}, {Peer: peer, Proto: "tcp", Port: 0, Until: far}, {Peer: peer, Proto: "icmp", Until: far}}); len(m) != 0 {
		t.Errorf("不合规的规则进了闸门: %v", m)
	}
	// 生成给上游的规则：拆成 tcp、udp 两条任意端口，不出现 proto any。
	raw, err := render(renderInput{ca: "CA", cert: "CERT", key: "KEY", listen: netip.MustParseAddrPort("0.0.0.0:4242"),
		gwVIP: netip.MustParseAddr("10.77.0.1"), gwUnderlay: "192.0.2.1:4242", mtu: 1300, in: []Rule{all, all, {Peer: peer, Proto: "any", Port: 22, Until: far}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, `"any"`) || strings.Contains(raw, "icmp") ||
		!strings.Contains(raw, `"inbound":[{"cidr":"10.77.0.3/32","port":0,"proto":"tcp"},{"cidr":"10.77.0.3/32","port":0,"proto":"udp"}]`) {
		t.Errorf("全部端口生成的上游规则不对: %s", raw)
	}
}

func tcpPacket(src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	b := make([]byte, 40)
	b[0], b[8], b[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(b[2:], 40)
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	b[32], b[33] = 5<<4, flags
	return b
}

func TestGate(t *testing.T) {
	self, peer, other := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("10.77.0.9")
	g := newGate(self, 0)
	if g.allowOut(udpPacket(self, peer, 1, "")) || g.allowIn(udpPacket(peer, self, 1, "")) {
		t.Fatal("空规则放行了包")
	}
	// 本机可以访问 peer 的 tcp/22；peer 可以访问本机的 udp/53。
	g.state.Store(&gateState{self: self, peers: map[netip.Addr]struct{}{peer: {}},
		out: ruleKeys(self, []Rule{{Peer: peer, Proto: "tcp", Port: 22, Until: far}, {Peer: self, Proto: "tcp", Port: 22, Until: far}}),
		in:  ruleKeys(self, []Rule{{Peer: peer, Proto: "udp", Port: 53, Until: far}})})
	const syn, synack, ack = 0x02, 0x12, 0x10
	frag := tcpPacket(self, peer, 40000, 22, ack)
	frag[6] = 0x20 // MF：分片
	udpFrom := func(src, dst netip.Addr, sport, dport uint16) []byte {
		p := udpPacket(src, dst, dport, "")
		binary.BigEndian.PutUint16(p[20:], sport)
		return p
	}
	icmp := udpPacket(self, peer, 1, "")
	icmp[9] = 1
	cases := []struct {
		name string
		out  bool
		pkt  []byte
		want bool
	}{
		{"出站：到对端的放行端口", true, tcpPacket(self, peer, 40000, 22, syn), true},
		{"出站：到对端的其他端口", true, tcpPacket(self, peer, 40000, 23, syn), false},
		{"出站：同端口但协议不同", true, udpFrom(self, peer, 40000, 22), false},
		{"出站：到未获准地址", true, tcpPacket(self, other, 40000, 22, syn), false},
		{"出站：伪造源", true, tcpPacket(other, peer, 40000, 22, syn), false},
		{"出站：到自己", true, tcpPacket(self, self, 40000, 22, syn), false},
		{"出站：分片", true, frag, false},
		{"出站：ICMP", true, icmp, false},
		{"出站：本机服务的回程", true, udpFrom(self, peer, 53, 40000), true},
		{"出站：不是服务端口的 UDP", true, udpFrom(self, peer, 54, 40000), false},
		{"出站 IPv6", true, append([]byte{0x60}, make([]byte, 40)...), false},
		{"出站截断", true, []byte{0x45, 0, 0}, false},
		{"出站头长非法", true, append([]byte{0x41}, make([]byte, 30)...), false},
		{"出站：TCP 头不完整", true, tcpPacket(self, peer, 40000, 22, syn)[:30], false},
		{"入站：到本机的放行端口", false, udpFrom(peer, self, 40000, 53), true},
		{"入站：到本机的其他端口", false, udpFrom(peer, self, 40000, 54), false},
		{"入站：本机发起连接的回程", false, tcpPacket(peer, self, 22, 40000, synack), true},
		{"入站：回程方向的后续数据", false, tcpPacket(peer, self, 22, 40000, ack), true},
		{"入站：对端借服务端口向本机新建连接", false, tcpPacket(peer, self, 22, 8080, syn), false},
		{"入站：对端访问本机 22（规则只是本机 → 对端）", false, tcpPacket(peer, self, 40000, 22, syn), false},
		{"入站：来自未获准地址", false, udpFrom(other, self, 40000, 53), false},
		{"入站：目的不是本机", false, udpFrom(peer, other, 40000, 53), false},
		{"入站空包", false, nil, false},
	}
	for _, c := range cases {
		got := g.allowIn(c.pkt)
		if c.out {
			got = g.allowOut(c.pkt)
		}
		if got != c.want {
			t.Errorf("%s: 得到 %v", c.name, got)
		}
	}
}

// 收紧立即生效、放宽在规则就位之后；Block 只动闸门。
func TestSetRulesOrderAndBlock(t *testing.T) {
	ca := newLoopCA(t)
	gk, gcrt := ca.issue("gateway", "10.77.0.1")
	gwAddr := freePort(t)
	g, err := Start(Config{Gateway: true, CAPEM: ca.pem, CertPEM: gcrt, Key: gk, Self: netip.MustParseAddr("10.77.0.1"), Overlay: overlayNet, Listen: gwAddr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Stop)
	a := startEndpoint(t, ca, "dev-a", "10.77.0.2", gwAddr)
	b := netip.MustParseAddr("10.77.0.3")
	r22, r80 := Rule{Peer: b, Proto: "tcp", Port: 22, Until: far}, Rule{Peer: b, Proto: "tcp", Port: 80, Until: far}
	if err := a.tun.SetRules([]netip.Addr{b}, []Rule{r22}, []Rule{r22, r80}); err != nil {
		t.Fatal(err)
	}
	if !a.tun.IsOpen(true, r22) || !a.tun.IsOpen(false, r22) || !a.tun.IsOpen(false, r80) || a.tun.IsOpen(true, r80) {
		t.Fatal("读回的闸门状态与下发的规则不符")
	}
	a.tun.Block(true, r22)
	if a.tun.IsOpen(true, r22) || !a.tun.IsOpen(false, r22) {
		t.Fatal("Block 应当只封住指定方向的指定范围")
	}
	// 下一次下发不含 r80：下发后只剩 out r22。
	if err := a.tun.SetRules([]netip.Addr{b}, nil, []Rule{r22}); err != nil {
		t.Fatal(err)
	}
	if a.tun.IsOpen(false, r80) || a.tun.IsOpen(true, r22) || !a.tun.IsOpen(false, r22) {
		t.Fatal("收紧后的闸门状态不对")
	}
	// 全部端口与具体端口并存：各自读回、各自封。封掉具体端口后它读回“已关”（流量仍由全部端口放行）。
	all := Rule{Peer: b, Proto: "any", Until: far}
	if err := a.tun.SetRules([]netip.Addr{b}, []Rule{all, r22}, nil); err != nil {
		t.Fatal(err)
	}
	if !a.tun.IsOpen(true, all) || !a.tun.IsOpen(true, r22) || a.tun.IsOpen(false, all) || a.tun.IsOpen(true, Rule{Peer: b, Proto: "any", Port: 22, Until: far}) {
		t.Fatal("全部端口的读回不对")
	}
	a.tun.Block(true, r22)
	if a.tun.IsOpen(true, r22) || !a.tun.IsOpen(true, all) {
		t.Fatal("封具体端口不应动全部端口的键，且具体端口应读回已关")
	}
	a.tun.Block(true, all)
	if a.tun.IsOpen(true, all) {
		t.Fatal("全部端口封不住")
	}
	// 对端从许可集里移除：一切关闭。
	if err := a.tun.SetRules(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if a.tun.IsOpen(false, r22) {
		t.Fatal("清空规则后仍放行")
	}
	// 截止：已过截止的规则读回“已关”；同一规则续上新截止（证明续签）后闸门换成新截止。
	old := r22
	old.Until = time.Now().Add(-time.Second).Unix()
	if err := a.tun.SetRules([]netip.Addr{b}, nil, []Rule{old}); err != nil {
		t.Fatal(err)
	}
	if a.tun.IsOpen(false, r22) {
		t.Fatal("已过截止的规则读回放行")
	}
	renewed := r22
	renewed.Until = far + 100
	for _, r := range []Rule{r22, renewed} {
		if err := a.tun.SetRules([]netip.Addr{b}, nil, []Rule{r}); err != nil {
			t.Fatal(err)
		}
	}
	if u := a.tun.gate.state.Load().out[flowKey{b, protoTCP, 22}]; u != far+100 || !a.tun.IsOpen(false, r22) {
		t.Fatalf("续签后闸门的截止 = %d，预期 %d", u, far+100)
	}
}

func TestStartRejectsWrongRole(t *testing.T) {
	ca := newLoopCA(t)
	k, crt := ca.issue("dev-a", "10.77.0.2")
	if _, err := Start(Config{Gateway: true, CAPEM: ca.pem, CertPEM: crt, Key: k, Self: netip.MustParseAddr("10.77.0.2"), Overlay: overlayNet, Listen: freePort(t)}); err == nil {
		t.Error("非网关地址以网关角色启动")
	}
	if _, err := Start(Config{CAPEM: ca.pem, CertPEM: crt, Key: k, Self: netip.MustParseAddr("10.77.0.1"), Overlay: overlayNet, Listen: freePort(t), Tun: newPipeTun(), TunName: "x", GatewayUnderlay: "127.0.0.1:1"}); err == nil {
		t.Error("端点使用了网关地址")
	}
	var _ io.ReadWriteCloser = newPipeTun()
}

// X02：套件不一致的节点握手失败。产品里套件是常量、没有选择项；这里用包内测试字段造出一个不一致的节点。
// 对照：同一张网里套件一致的节点能连上网关。
func TestCipherMismatchFails(t *testing.T) {
	ca := newLoopCA(t)
	gk, gcrt := ca.issue("gateway", "10.77.0.1")
	gwAddr := freePort(t)
	g, err := Start(Config{Gateway: true, CAPEM: ca.pem, CertPEM: gcrt, Key: gk, Self: netip.MustParseAddr("10.77.0.1"), Overlay: overlayNet, Listen: gwAddr, Relay: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Stop)
	good := startEndpoint(t, ca, "dev-a", "10.77.0.2", gwAddr)

	k, crt := ca.issue("dev-x", "10.77.0.9")
	bad, err := Start(Config{CAPEM: ca.pem, CertPEM: crt, Key: k, Self: netip.MustParseAddr("10.77.0.9"), Overlay: overlayNet,
		Listen: freePort(t), GatewayUnderlay: gwAddr.String(), TunName: "qiaotest", Tun: newPipeTun(), testCipher: "chachapoly"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bad.Stop)

	gw := netip.MustParseAddr("10.77.0.1")
	deadline := time.Now().Add(10 * time.Second)
	for good.tun.Path(gw).State == PathNone && time.Now().Before(deadline) {
		good.tun.Probe(gw)
		time.Sleep(100 * time.Millisecond)
	}
	if good.tun.Path(gw).State == PathNone {
		t.Fatal("对照：套件一致的节点没有连上网关")
	}
	for i := 0; i < 30; i++ {
		bad.Probe(gw)
		time.Sleep(100 * time.Millisecond)
	}
	if s := bad.Path(gw).State; s != PathNone {
		t.Fatalf("套件不一致的节点与网关建立了会话: %v", s)
	}
	// 响应方在收到第一条握手消息时就登记了会话（握手首条消息不加密，这是上游 IX 模式的行为），
	// 但发起方解不开应答，握手完不成，双方没有可用密钥。响应方的失效检测随后把这条会话清掉。
	x := netip.MustParseAddr("10.77.0.9")
	has := func() bool {
		for _, a := range g.Established() {
			if a == x {
				return true
			}
		}
		return false
	}
	deadline = time.Now().Add(30 * time.Second)
	for has() && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if has() {
		t.Fatal("网关一侧残留了套件不一致节点的半开会话")
	}
}

// reissue 用同一把隧道密钥、同一地址再签一张证书（续证）。
func (c *loopCA) reissue(id, ip string, k *keystore.TunnelKey, start time.Time) []byte {
	ca, _ := nebcert.ParseCA(c.pem)
	crt, err := nebcert.Issue(ca, c.sign, nebcert.Request{DeviceID: id, VirtualIP: netip.MustParseAddr(ip), TunnelPublicKey: k.Public(), NotBefore: start, NotAfter: start.Add(2 * time.Hour)})
	if err != nil {
		c.t.Fatal(err)
	}
	p, _ := crt.MarshalPEM()
	return p
}

func (c *loopCA) fp(crt []byte) string {
	info, err := nebcert.VerifyDevice(c.pem, crt, time.Now())
	if err != nil {
		c.t.Fatal(err)
	}
	return info.Fingerprint
}

// 续证热换（T19）：A 换上同钥同址的新证书，不重启数据面；B 在重叠窗口内新旧都接受，会话重新握手换上新证书，
// 流量不断；窗口结束后只认新证书。地址或密钥不同的证书不能热换。
func TestSetCertRenewal(t *testing.T) {
	ca := newLoopCA(t)
	gk, gcrt := ca.issue("gateway", "10.77.0.1")
	gwAddr := freePort(t)
	g, err := Start(Config{Gateway: true, CAPEM: ca.pem, CertPEM: gcrt, Key: gk, Self: netip.MustParseAddr("10.77.0.1"), Overlay: overlayNet, Listen: gwAddr, Relay: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Stop)
	ak, acrt := ca.issue("dev-a", "10.77.0.2")
	ap := newPipeTun()
	atn, err := Start(Config{CAPEM: ca.pem, CertPEM: acrt, Key: ak, Self: netip.MustParseAddr("10.77.0.2"), Overlay: overlayNet,
		Listen: freePort(t), GatewayUnderlay: gwAddr.String(), TunName: "qiaotest", Tun: ap})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(atn.Stop)
	a := &node{tun: atn, pipe: ap, ip: netip.MustParseAddr("10.77.0.2")}
	b := startEndpoint(t, ca, "dev-b", "10.77.0.3", gwAddr)
	g.SetQueryFilter(func(q, target netip.Addr) bool { return q != target })
	if err := a.tun.SetRules([]netip.Addr{b.ip}, []Rule{{Peer: b.ip, Proto: "udp", Port: 5000, Until: far}}, []Rule{{Peer: b.ip, Proto: "udp", Port: 5000, Until: far}}); err != nil {
		t.Fatal(err)
	}
	if err := b.tun.SetRules([]netip.Addr{a.ip}, []Rule{{Peer: a.ip, Proto: "udp", Port: 5000, Until: far}}, []Rule{{Peer: a.ip, Proto: "udp", Port: 5000, Until: far}}); err != nil {
		t.Fatal(err)
	}
	oldFP := ca.fp(acrt)
	b.tun.SetPeerCerts(map[netip.Addr][]string{a.ip: {oldFP}})
	ping := func(what string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			a.pipe.toTunnel <- udpPacket(a.ip, b.ip, 5000, what)
			if recv(b.pipe, 300*time.Millisecond) == what {
				b.pipe.toTunnel <- udpPacket(b.ip, a.ip, 5000, what)
				if recv(a.pipe, 300*time.Millisecond) == what {
					return
				}
			}
		}
		t.Fatalf("%s：流量未双向送达", what)
	}
	ping("before")

	// 地址或密钥不对的证书不能热换。
	_, other := ca.issue("dev-a", "10.77.0.2")
	if err := a.tun.SetCert(other); err == nil {
		t.Error("换了隧道公钥的证书被热换上了")
	}
	if err := a.tun.SetCert(ca.reissue("dev-a", "10.77.0.9", ak, time.Now().Add(-time.Minute))); err == nil {
		t.Error("换了地址的证书被热换上了")
	}

	newCrt := ca.reissue("dev-a", "10.77.0.2", ak, time.Now().Add(-30*time.Second))
	newFP := ca.fp(newCrt)
	if newFP == oldFP {
		t.Fatal("新证书与旧证书相同")
	}
	b.tun.SetPeerCerts(map[netip.Addr][]string{a.ip: {newFP, oldFP}}) // 重叠窗口
	if err := a.tun.SetCert(newCrt); err != nil {
		t.Fatal(err)
	}
	// 有流量时上游发现本机证书已换，重新握手；B 看到的会话证书变成新的。
	deadline := time.Now().Add(20 * time.Second)
	seen := ""
	for time.Now().Before(deadline) && seen != newFP {
		ping("during")
		if h := b.tun.ctrl.GetHostInfoByVpnAddr(a.ip, false); h != nil {
			seen, _ = h.Cert.Fingerprint()
		}
	}
	if seen != newFP {
		t.Fatalf("B 看到的 A 证书仍是 %s", seen)
	}
	// 窗口结束：只认新证书，会话保留。
	b.tun.SetPeerCerts(map[netip.Addr][]string{a.ip: {newFP}})
	if p := b.tun.Path(a.ip); p.State == PathNone {
		t.Fatal("只认新证书后会话被拆了")
	}
	// 续证前用旧证书建的那条会话可能还并存着，它不是主会话，Path 看不到。逐条核对把它拆掉，新证书的会话不动。
	stale := 0
	for _, h := range b.tun.ctrl.ListHostmapIndexes(false) {
		if fp, _ := h.Cert.Fingerprint(); len(h.VpnAddrs) == 1 && h.VpnAddrs[0] == a.ip && strings.EqualFold(fp, oldFP) {
			stale++
		}
	}
	t.Logf("逐条核对之前，出示旧证书的并存会话 %d 条", stale)
	b.tun.SweepSessions()
	for _, h := range b.tun.ctrl.ListHostmapIndexes(false) {
		if fp, _ := h.Cert.Fingerprint(); len(h.VpnAddrs) == 1 && h.VpnAddrs[0] == a.ip && !strings.EqualFold(fp, newFP) {
			t.Fatalf("逐条核对后仍留着出示旧证书的会话（索引 %d）", h.LocalIndex)
		}
	}
	if p := b.tun.Path(a.ip); p.State == PathNone {
		t.Fatal("逐条核对把新证书的会话也拆了")
	}
	ping("after")
	// 登记的换成另一张（例如这台设备已换机）：会话出示的不是登记的那张，拆除并给出原因（OPS-04）。
	b.tun.SetPeerCerts(map[netip.Addr][]string{a.ip: {strings.Repeat("0", 64)}})
	if p := b.tun.Path(a.ip); p.State != PathNone || p.CertOK || p.Mismatch != MismatchUnregistered {
		t.Fatalf("会话证书不是登记的那张时: %+v", p)
	}
	// 续证换证书时两端可能各留一条会话；每次 Path 拆掉当前那条，剩下的下一次照样拆。
	for i := 0; i < 5 && b.tun.ctrl.GetHostInfoByVpnAddr(a.ip, false) != nil; i++ {
		if p := b.tun.Path(a.ip); p.State != PathNone {
			t.Fatalf("剩下的会话没有拆除: %+v", p)
		}
	}
	if b.tun.ctrl.GetHostInfoByVpnAddr(a.ip, false) != nil {
		t.Fatal("证书不是登记的那张，会话没有拆除")
	}
	// 拆掉之后对方立刻用同一张证书再握手：已记进握手阻断名单，建不起新会话，不留“每个探测周期放行一段”的窗口。
	for i := 0; i < 10; i++ {
		a.pipe.toTunnel <- udpPacket(a.ip, b.ip, 5000, "again")
		if recv(b.pipe, 200*time.Millisecond) == "again" {
			t.Fatal("被拆的会话用同一张证书重新握手后又送达了流量")
		}
	}
	if b.tun.ctrl.GetHostInfoByVpnAddr(a.ip, false) != nil {
		t.Fatal("不是登记的那张证书重新握手成功了")
	}
	// 这张证书重新成为登记的那张（绑定晚于新证书到达的情形）：阻断随之解除。
	b.tun.SetPeerCerts(map[netip.Addr][]string{a.ip: {newFP}})
	ping("restored")
	// 撤销名单里的证书：已有会话由上游拆除，握手被拒。
	if err := b.tun.SetRevokedCerts([]string{strings.ToUpper(newFP), "不是指纹"}); err != nil {
		t.Fatal(err)
	}
	b.tun.SetPeerCerts(map[netip.Addr][]string{}) // 被撤销的设备不再是对端
	b.tun.closePeer(a.ip)
	for i := 0; i < 10; i++ {
		a.pipe.toTunnel <- udpPacket(a.ip, b.ip, 5000, "revoked")
		if recv(b.pipe, 200*time.Millisecond) == "revoked" {
			t.Fatal("已撤销的证书仍送达了流量")
		}
	}
	if b.tun.ctrl.GetHostInfoByVpnAddr(a.ip, false) != nil {
		t.Fatal("已撤销的证书握手成功了")
	}
	// Apply：名单、对端证书与规则一次下发，效果与分三步相同。先放开，再撤销（规则仍在，挡住它的只有阻断名单）。
	bRules := []Rule{{Peer: a.ip, Proto: "udp", Port: 5000, Until: far}}
	if err := b.tun.Apply(nil, map[netip.Addr][]string{a.ip: {newFP}}, []netip.Addr{a.ip}, bRules, bRules); err != nil {
		t.Fatal(err)
	}
	ping("applied")
	if err := b.tun.Apply([]string{newFP}, map[netip.Addr][]string{}, []netip.Addr{a.ip}, bRules, bRules); err != nil {
		t.Fatal(err)
	}
	if got := b.tun.base.blocklist; !slices.Contains(got, newFP) { // 名单里还有前面记下的那张“不是登记的”旧证书
		t.Fatalf("Apply 之后上游配置里的阻断名单是 %v", got)
	}
	b.tun.closePeer(a.ip)
	for i := 0; i < 10; i++ {
		a.pipe.toTunnel <- udpPacket(a.ip, b.ip, 5000, "revoked2")
		if recv(b.pipe, 200*time.Millisecond) == "revoked2" {
			t.Fatal("Apply 下发撤销名单后，已撤销的证书仍送达了流量")
		}
	}
	if b.tun.ctrl.GetHostInfoByVpnAddr(a.ip, false) != nil {
		t.Fatal("Apply 下发撤销名单后，已撤销的证书握手成功了")
	}
}

// far 是测试里规则的截止：远在测试结束之后。
var far = time.Now().Add(24 * time.Hour).Unix()

// 截止（POL-05）：闸门按包比对每条规则的绝对截止，过了截止或截止为 0 的规则不放行；
// 对端控制端口单独判断，不受截止约束，只对与本机有中央规则的对端、只走 TCP（规格 L387：证明过期后仍要送达阻断通知）。
func TestGateDeadlineAndControlPort(t *testing.T) {
	self, peer, other := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("10.77.0.9")
	const ctl, syn, ack = 4243, 0x02, 0x10
	past := time.Now().Add(-time.Second).Unix()
	g := newGate(self, ctl)
	g.state.Store(&gateState{self: self, peers: map[netip.Addr]struct{}{peer: {}}, ctl: ctl,
		in: ruleKeys(self, []Rule{{Peer: peer, Proto: "tcp", Port: 22, Until: past}, {Peer: peer, Proto: "udp", Port: 53, Until: far},
			{Peer: peer, Proto: "tcp", Port: 80}}),
		out: ruleKeys(self, []Rule{{Peer: peer, Proto: "tcp", Port: 443, Until: past}})})
	udpTo := func(src, dst netip.Addr, dport uint16) []byte { return udpPacket(src, dst, dport, "") }
	for _, c := range []struct {
		name string
		out  bool
		pkt  []byte
		want bool
	}{
		{"入站：已过截止", false, tcpPacket(peer, self, 40000, 22, syn), false},
		{"入站：截止未到", false, udpTo(peer, self, 53), true},
		{"入站：没有截止（0）", false, tcpPacket(peer, self, 40000, 80, syn), false},
		{"出站：已过截止", true, tcpPacket(self, peer, 40000, 443, syn), false},
		{"出站：已过截止的服务回程", true, tcpPacket(self, peer, 22, 40000, ack), false},
		{"入站：对端连本机控制端口", false, tcpPacket(peer, self, 40000, ctl, syn), true},
		{"出站：本机连对端控制端口", true, tcpPacket(self, peer, 40000, ctl, syn), true},
		{"入站：控制端口的回程", false, tcpPacket(peer, self, ctl, 40000, ack), true},
		{"出站：本机控制端口的回程", true, tcpPacket(self, peer, ctl, 40000, ack), true},
		{"入站：控制端口来自没有规则的地址", false, tcpPacket(other, self, 40000, ctl, syn), false},
		{"出站：到没有规则的地址的控制端口", true, tcpPacket(self, other, 40000, ctl, syn), false},
		{"入站：控制端口号但走 UDP", false, udpTo(peer, self, ctl), false},
	} {
		got := g.allowIn(c.pkt)
		if c.out {
			got = g.allowOut(c.pkt)
		}
		if got != c.want {
			t.Errorf("%s: 得到 %v", c.name, got)
		}
	}
	// 截止为 0 的规则不进表；同一个键取最晚的截止；收紧时取较早的截止。
	k := flowKey{peer, protoTCP, 22}
	if m := ruleKeys(self, []Rule{{Peer: peer, Proto: "tcp", Port: 22, Until: 100}, {Peer: peer, Proto: "tcp", Port: 22, Until: 300}, {Peer: peer, Proto: "tcp", Port: 23}}); len(m) != 1 || m[k] != 300 {
		t.Errorf("ruleKeys = %v", m)
	}
	if m := intersect(map[flowKey]int64{k: 300}, map[flowKey]int64{k: 200}); m[k] != 200 {
		t.Errorf("intersect 没取较早的截止: %v", m)
	}
	// 截止为 0 的规则仍写进上游配置、只在闸门上封住：qiaod 用它表示“只差与对端核对”或“只差可用状态证明”的行，
	// 上游的规则不变，已建连接的状态跟踪就不会在这段时间被删掉（grants.Book.Evaluate 的 keepIn、keepOut）。
	kin, kout := []Rule{{Peer: peer, Proto: "tcp", Port: 2222}}, []Rule{{Peer: peer, Proto: "tcp", Port: 23}}
	raw, err := render(renderInput{ca: "CA", cert: "CERT", key: "KEY", listen: netip.MustParseAddrPort("0.0.0.0:4242"),
		gwVIP: netip.MustParseAddr("10.77.0.1"), gwUnderlay: "192.0.2.1:4242", mtu: 1300, in: kin, out: kout})
	if err != nil || !strings.Contains(raw, `"outbound":[{"cidr":"10.77.0.3/32","port":23,"proto":"tcp"}]`) ||
		!strings.Contains(raw, `{"cidr":"10.77.0.3/32","port":2222,"proto":"tcp"}`) {
		t.Errorf("截止为 0 的规则没有写进上游配置（%v）: %s", err, raw)
	}
	g.state.Store(&gateState{self: self, peers: map[netip.Addr]struct{}{peer: {}}, ctl: ctl, in: ruleKeys(self, kin), out: ruleKeys(self, kout)})
	if g.allowOut(tcpPacket(self, peer, 40000, 23, ack)) || g.allowIn(tcpPacket(peer, self, 23, 40000, ack)) {
		t.Error("截止为 0 的出口在闸门上放行了已建连接的包")
	}
	if g.allowIn(tcpPacket(peer, self, 40001, 2222, ack)) || g.allowOut(tcpPacket(self, peer, 2222, 40001, ack)) {
		t.Error("截止为 0 的入口在闸门上放行了已建连接的包")
	}
}

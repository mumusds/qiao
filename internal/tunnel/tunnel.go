package tunnel

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
	"github.com/mumusds/qiao/internal/version"
	nebula "github.com/mumusds/qiao/third_party/nebula"
	"github.com/mumusds/qiao/third_party/nebula/cert"
	"github.com/mumusds/qiao/third_party/nebula/config"
	"github.com/mumusds/qiao/third_party/nebula/overlay"
)

// DefaultPort 是隧道的默认 UDP 端口。
const DefaultPort = 4242

// Config 是启动一个隧道节点需要的全部输入。
type Config struct {
	Gateway bool // 真：网关（灯塔 + 中继，无接口）；假：端点

	CAPEM, CertPEM []byte
	Key            *keystore.TunnelKey
	Self           netip.Addr   // 本节点的组网地址，须与证书一致
	Overlay        netip.Prefix // 组网网段
	Listen         netip.AddrPort

	// 端点：
	GatewayUnderlay string             // 网关隧道的底层地址 host:port
	TunName         string             // 已由 hostnet 创建并配置的接口名
	Tun             io.ReadWriteCloser // 该接口的文件
	MTU             int

	// ControlPort 非零时，SetRules 自动为每个许可对端放行这个 TCP 端口（双向），供对端控制消息使用。
	ControlPort uint16

	// 网关：
	Relay bool

	Tuning Tuning
	Logger *slog.Logger // 只给上游用，只收警告及以上（upstreamLogLevel）

	testCipher string // 仅包内测试可设，用来证明套件不一致时握手失败（X02）
}

// Tunnel 是一个运行中的隧道节点。
type Tunnel struct {
	cfg  Config
	ctrl *nebula.Control
	conf *config.C
	gate *gate
	base renderInput

	// certs：每个对端此刻接受的隧道证书指纹（续证的重叠窗口内新旧两张都接受，T19）。
	certs atomic.Pointer[map[netip.Addr][]string]

	mu      sync.Mutex
	lastRaw string // 最近一次交给上游的配置；相同就不重载
}

// Start 启动隧道。端点起来时闸门与防火墙都是空的：SetRules 之前不收不发任何业务包。
func Start(cfg Config) (*Tunnel, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	cfg.Logger = upstreamLogger(cfg.Logger)
	if cfg.Key == nil || !cfg.Self.Is4() || !cfg.Overlay.Contains(cfg.Self) {
		return nil, errors.New("tunnel: 缺少隧道密钥，或本机地址不在组网网段内")
	}
	gwVIP := cfg.Overlay.Masked().Addr().Next()
	if cfg.Gateway != (cfg.Self == gwVIP) {
		return nil, fmt.Errorf("tunnel: 网关地址只能由网关使用（本机 %s，网关 %s）", cfg.Self, gwVIP)
	}
	if err := cfg.Tuning.withDefaults().check(); err != nil {
		return nil, err
	}
	t := &Tunnel{cfg: cfg, gate: newGate(cfg.Self, cfg.ControlPort)}
	t.base = renderInput{
		gateway: cfg.Gateway,
		ca:      string(cfg.CAPEM), cert: string(cfg.CertPEM),
		key:    string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, cfg.Key.PrivateForTunnel())),
		listen: cfg.Listen, gwVIP: gwVIP, gwUnderlay: cfg.GatewayUnderlay,
		relay: cfg.Relay, mtu: cfg.MTU, tun: cfg.Tuning, cipher: cfg.testCipher,
	}
	if t.base.mtu == 0 {
		t.base.mtu = 1300
	}
	raw, err := render(t.base)
	if err != nil {
		return nil, err
	}
	t.lastRaw = raw
	t.conf = config.NewC(cfg.Logger)
	if err := t.conf.LoadString(raw); err != nil {
		return nil, fmt.Errorf("tunnel: 载入配置: %w", err)
	}
	var factory overlay.DeviceFactory
	if cfg.Gateway {
		factory = func(_ *config.C, _ *slog.Logger, nets []netip.Prefix, _ int) (overlay.Device, error) {
			return newNullDevice(nets), nil
		}
	} else {
		if cfg.Tun == nil || cfg.TunName == "" {
			return nil, errors.New("tunnel: 端点需要已创建的隧道接口")
		}
		factory = func(_ *config.C, _ *slog.Logger, nets []netip.Prefix, _ int) (overlay.Device, error) {
			return &gatedDevice{name: cfg.TunName, networks: nets, file: cfg.Tun, gate: t.gate, buf: make([]byte, 65535)}, nil
		}
	}
	ctrl, err := nebula.Main(t.conf, false, version.Version, cfg.Logger, factory)
	if err != nil {
		return nil, fmt.Errorf("tunnel: 启动数据面: %w", err)
	}
	if cfg.Gateway {
		// 起来就默认拒绝一切查询；SetQueryFilter 之后才按许可关系应答。
		ctrl.SetLighthouseQueryFilter(func(netip.Addr, netip.Addr) bool { return false })
	}
	if err := ctrl.Start(); err != nil {
		return nil, fmt.Errorf("tunnel: 启动数据面: %w", err)
	}
	t.ctrl = ctrl
	return t, nil
}

// SetRules 换上新的许可集与放行规则（仅端点）。
//
// peers 是与本机有中央规则的对端地址：只有它们可以被探测与建连（差距 G1），
// 并自动获得双向的控制端口（Config.ControlPort）；in 是放行的入站（对端 → 本机端口），
// out 是放行的出站（本机 → 对端端口）。每条规则的 Until 是它在闸门上的截止；只有截止变化时不重载上游配置。
//
// 顺序（POL-04、差距 G5）：先把闸门收到“旧规则 ∩ 新规则”——被移除的范围立即停止交付，
// 包括已建立的流；再重载上游规则；成功后才把闸门换成新规则，新增的范围此时才开放。
// 重载失败时闸门停在交集上（只紧不松）并返回错误，调用方不得签发生效回执。
func (t *Tunnel) SetRules(peers []netip.Addr, in, out []Rule) error {
	if t.cfg.Gateway {
		return errors.New("tunnel: 网关没有放行规则")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	self := t.cfg.Self
	want := &gateState{self: self, peers: map[netip.Addr]struct{}{}, ctl: t.cfg.ControlPort, in: ruleKeys(self, in), out: ruleKeys(self, out)}
	for _, p := range peers {
		if p.Is4() && p != self {
			want.peers[p] = struct{}{}
		}
	}
	if t.cfg.ControlPort != 0 { // 上游防火墙也要放行控制端口；闸门上它单独判断（gateState.ctl）
		in, out = append([]Rule(nil), in...), append([]Rule(nil), out...)
		for _, p := range peers {
			c := Rule{Peer: p, Proto: "tcp", Port: t.cfg.ControlPort}
			in, out = append(in, c), append(out, c)
		}
	}
	old := t.gate.state.Load()
	tight := &gateState{self: self, peers: map[netip.Addr]struct{}{}, ctl: want.ctl, in: intersect(old.in, want.in), out: intersect(old.out, want.out)}
	for p := range old.peers {
		if _, ok := want.peers[p]; ok {
			tight.peers[p] = struct{}{}
		}
	}
	t.gate.state.Store(tight) // 收紧立即生效

	next := t.base
	next.in, next.out = in, out
	raw, err := render(next)
	if err != nil {
		return err
	}
	if raw != t.lastRaw {
		if res := t.conf.ReloadConfigString(raw); res.Err != nil {
			return fmt.Errorf("tunnel: 重载规则: %w", res.Err)
		}
		t.lastRaw = raw
	}
	t.base = next
	t.gate.state.Store(want) // 放宽在规则就位之后
	t.gate.keepHeld(want.peers)
	for p := range old.peers {
		if _, ok := want.peers[p]; !ok {
			t.ctrl.CloseTunnel(p, false)
		}
	}
	return nil
}

// Block 立即在闸门上封住一个范围：此后该范围的新旧流都不再交付。它不落盘、不重载规则，
// 只是“先封”这一步；调用方随后持久化决定并用 SetRules 下发完整规则。
func (t *Tunnel) Block(inbound bool, r Rule) {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.gate.state.Load()
	k, _ := keyOf(r)
	cp := *old // 整体复制：以后加的字段不会被漏掉
	nw := &cp
	src := old.out
	if inbound {
		src = old.in
	}
	m := make(map[flowKey]int64, len(src))
	for key, u := range src {
		if key != k {
			m[key] = u
		}
	}
	if inbound {
		nw.in = m
	} else {
		nw.out = m
	}
	t.gate.state.Store(nw)
}

// IsOpen 读回闸门的实际状态：某个范围此刻是否放行。签发生效回执之前用它核实。
// 它按这条规则自己的键查：具体端口的规则被撤回后，即使同一对端另有“全部端口”的授权仍在放行，这里也回答“已关”。
func (t *Tunnel) IsOpen(inbound bool, r Rule) bool {
	return time.Now().Unix() < t.OpenUntil(inbound, r)
}

// OpenUntil 读回闸门上这个范围的截止（Unix 秒；0 = 不在表里，即不放行）。缩短之后用它核实新截止已经生效。
func (t *Tunnel) OpenUntil(inbound bool, r Rule) int64 {
	st := t.gate.state.Load()
	k, valid := keyOf(r)
	if !valid {
		return 0
	}
	m := st.out
	if inbound {
		m = st.in
	}
	return m[k]
}

// SetPeerCerts 给出每个对端此刻接受的隧道证书指纹（来自已验证的设备绑定；续证的重叠窗口内是新旧两张）。
// Path 发现某个会话出示的证书不在其中时拆除会话（差距 G3；ID-01、CRY-02）。
func (t *Tunnel) SetPeerCerts(fp map[netip.Addr][]string) {
	m := make(map[netip.Addr][]string, len(fp))
	for k, v := range fp {
		m[k] = append([]string(nil), v...)
	}
	t.certs.Store(&m)
}

// SetCert 把本机的隧道证书换成续证后的新证书（T19），不重启数据面。新证书必须由同一根证书签发、
// 地址与隧道公钥不变（调用方已按续证规则复核；上游在地址不同时拒绝热换）。已有会话随后由上游重新握手换上新证书。
func (t *Tunnel) SetCert(certPEM []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	info, err := nebcert.VerifyDevice([]byte(t.base.ca), certPEM, time.Now())
	if err != nil {
		return fmt.Errorf("tunnel: 新证书验证失败: %w", err)
	}
	if info.IP != t.cfg.Self || !bytes.Equal(info.TunnelPublicKey, t.cfg.Key.Public()) {
		return errors.New("tunnel: 新证书的地址或隧道公钥与本机不符")
	}
	next := t.base
	next.cert = string(certPEM)
	raw, err := render(next)
	if err != nil {
		return err
	}
	if raw != t.lastRaw {
		res := t.conf.ReloadConfigString(raw)
		switch {
		case res.Err != nil:
			return fmt.Errorf("tunnel: 换证书: %w", res.Err)
		case res.Failed || res.RestartRequired:
			return errors.New("tunnel: 上游未能热换证书，需重启 qiaod")
		}
		t.lastRaw = raw
	}
	t.base = next
	return nil
}

// SetQueryFilter 设置网关按许可关系应答候选地址查询的判定函数（仅网关）。nil 表示全部拒绝。
func (t *Tunnel) SetQueryFilter(allow func(querier, target netip.Addr) bool) {
	if allow == nil {
		allow = func(netip.Addr, netip.Addr) bool { return false }
	}
	t.ctrl.SetLighthouseQueryFilter(allow)
}

// PathState 是到某个对端的数据路径状态。
type PathState string

const (
	PathDirect PathState = "direct" // 直连
	PathRelay  PathState = "relay"  // 经自有网关中继
	PathNone   PathState = "none"   // 没有已建立的会话
)

// PathInfo 描述到某个对端的当前路径。Remote 是直连时对端的底层地址。
type PathInfo struct {
	State  PathState
	Remote netip.AddrPort
	// CertOK 为假表示对端出示的证书不符合本项目的签发约束（多地址、带不安全网络等），
	// 或不是该设备登记的那张；这种会话已被拆除。Mismatch 给出是哪一种。
	CertOK   bool
	Mismatch string
}

// 会话证书不符的原因（PathInfo.Mismatch；OPS-04 身份不符提醒按设备与原因合并）。
const (
	MismatchNonconforming = "nonconforming" // 不符合本项目的签发约束：多地址、地址不是这个对端、带额外网段等
	MismatchUnregistered  = "unregistered"  // 不是该设备已验证绑定里的那张（例如已被替换或撤销的旧证书）
)

// RelayDrops 取出并清零各节点自上次调用以来因中继限速被丢弃的包数，按节点的组网地址（网关用，GW-02）。
func (t *Tunnel) RelayDrops() map[netip.Addr]uint64 { return t.ctrl.QiaoRelayDrops() }

// Path 给出到 peer 的当前路径，并核对会话证书（ADR 0011 的 G3：轮询核对，不在握手那一刻）。
//
// 会话证书不符时拆除会话，并在闸门上扣住这个对端：此后与它之间的包双向都不交付，直到某次核对看到它出示
// 登记的证书。只拆不扣的话，对方立刻重新握手，到下一次核对之前照常交付，可以一直持续（M3-A 第十九批）。
// 没有会话时不放开：否则拿着不符证书的一方每次重连都能得到一个核对周期。网关不扣（它不经指纹名单核对，
// 且扣住它等于断开中继）。仍有的窗口：第一次出现不符，以及持登记证书的一方与持不符证书的一方交替握手时，
// 各至多一个核对周期。
func (t *Tunnel) Path(peer netip.Addr) PathInfo {
	h := t.ctrl.GetHostInfoByVpnAddr(peer, false)
	if h == nil {
		return PathInfo{State: PathNone, CertOK: true}
	}
	if err := nebcert.Conforms(h.Cert); err != nil || len(h.VpnAddrs) != 1 || h.VpnAddrs[0] != peer {
		if peer != t.base.gwVIP {
			t.gate.setHeld(peer, true)
		}
		t.ctrl.CloseTunnel(peer, false)
		return PathInfo{State: PathNone, Mismatch: MismatchNonconforming}
	}
	if certs := t.certs.Load(); certs != nil && peer != t.base.gwVIP {
		fp, err := h.Cert.Fingerprint()
		if want, ok := (*certs)[peer]; !ok || err != nil || !slices.ContainsFunc(want, func(w string) bool { return strings.EqualFold(fp, w) }) {
			// 会话出示的不是登记的那张证书（例如已被替换或撤销的旧证书）：扣住，拆除，不放行。
			t.gate.setHeld(peer, true)
			t.ctrl.CloseTunnel(peer, false)
			return PathInfo{State: PathNone, Mismatch: MismatchUnregistered}
		}
	}
	t.gate.setHeld(peer, false)
	switch {
	case h.CurrentRemote.IsValid():
		return PathInfo{State: PathDirect, Remote: h.CurrentRemote, CertOK: true}
	case len(h.CurrentRelaysToMe) > 0:
		return PathInfo{State: PathRelay, CertOK: true}
	}
	return PathInfo{State: PathNone, CertOK: true}
}

// Probe 对一个获准的对端发起建连（若尚无会话）；已有会话时请上游核对它是否还活着，
// 这样空闲会话的路径断了也能在几秒内反映到路径状态上。只对闸门许可集内的地址与网关有效。
func (t *Tunnel) Probe(peer netip.Addr) {
	if _, ok := t.gate.state.Load().peers[peer]; !ok && peer != t.base.gwVIP {
		return
	}
	if !t.ctrl.QiaoRequestLivenessCheck(peer) {
		t.ctrl.CreateTunnel(peer)
	}
}

// Rebind 在本机网络变化后调用：重新绑定底层 UDP 套接字（只有部分平台需要）、立即向网关重新通告本机地址，
// 并让已有隧道在下一个包时重新打洞（上游 Control.RebindUDPServer）。
func (t *Tunnel) Rebind() { t.ctrl.RebindUDPServer() }

// GatewayVIP 是网关的组网地址。
func (t *Tunnel) GatewayVIP() netip.Addr { return t.base.gwVIP }

// Drops 给出闸门的丢弃计数：出站目的未获准、出站源地址不是本机、入站源未获准、入站目的不是本机。
func (t *Tunnel) Drops() (outDst, outSrc, inSrc, inDst uint64) {
	return t.gate.DropOutDst.Load(), t.gate.DropOutSrc.Load(), t.gate.DropInSrc.Load(), t.gate.DropInDst.Load()
}

// Established 返回当前已建立会话的对端地址（网关用它知道谁在线）。
func (t *Tunnel) Established() []netip.Addr {
	var out []netip.Addr
	for _, h := range t.ctrl.ListHostmapHosts(false) {
		out = append(out, h.VpnAddrs...)
	}
	return out
}

// Stop 停止隧道并等待数据面退出。隧道接口文件随之关闭。
func (t *Tunnel) Stop() {
	t.ctrl.Stop()
}

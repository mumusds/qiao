package tunnel

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"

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

	// 网关：
	Relay bool

	Tuning Tuning
	Logger *slog.Logger

	testCipher string // 仅包内测试可设，用来证明套件不一致时握手失败（X02）
}

// Tunnel 是一个运行中的隧道节点。
type Tunnel struct {
	cfg  Config
	ctrl *nebula.Control
	conf *config.C
	gate *gate
	base renderInput

	mu      sync.Mutex
	lastRaw string // 最近一次交给上游的配置；相同就不重载
}

// Start 启动隧道。端点起来时闸门与防火墙都是空的：SetRules 之前不收不发任何业务包。
func Start(cfg Config) (*Tunnel, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Key == nil || !cfg.Self.Is4() || !cfg.Overlay.Contains(cfg.Self) {
		return nil, errors.New("tunnel: 缺少隧道密钥，或本机地址不在组网网段内")
	}
	gwVIP := cfg.Overlay.Masked().Addr().Next()
	if cfg.Gateway != (cfg.Self == gwVIP) {
		return nil, fmt.Errorf("tunnel: 网关地址只能由网关使用（本机 %s，网关 %s）", cfg.Self, gwVIP)
	}
	t := &Tunnel{cfg: cfg, gate: newGate(cfg.Self)}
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
// peers 是可以互相发包的对端地址（网关地址自动排除：端点与网关之间没有业务流量）；
// in 是放行的入站（对端 → 本机端口），out 是放行的出站（本机 → 对端端口）。
// 收紧与放宽的先后顺序由调用方通过两次调用来安排；M1-C 的授权状态机会用到。
func (t *Tunnel) SetRules(peers []netip.Addr, in, out []Rule) error {
	if t.cfg.Gateway {
		return errors.New("tunnel: 网关没有放行规则")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	next := t.base
	next.in, next.out = in, out
	raw, err := render(next)
	if err != nil {
		return err
	}
	if raw == t.lastRaw {
		// 规则没变：不重载。闸门许可集仍然照常更新（见下）。
		return t.swapGate(peers, next)
	}
	// 先把闸门收到新旧许可集的交集之内是不必要的：闸门只按地址，规则才是精确判定。
	// 这里先换规则再换闸门；被移除的对端另由 CloseTunnel 拆除会话。
	if res := t.conf.ReloadConfigString(raw); res.Err != nil {
		return fmt.Errorf("tunnel: 重载规则: %w", res.Err)
	}
	t.lastRaw = raw
	return t.swapGate(peers, next)
}

func (t *Tunnel) swapGate(peers []netip.Addr, next renderInput) error {
	old := t.gate.state.Load().peers
	t.gate.set(t.cfg.Self, peers)
	cur := t.gate.state.Load().peers
	for p := range old {
		if _, ok := cur[p]; !ok {
			t.ctrl.CloseTunnel(p, false)
		}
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
	// CertOK 为假表示对端出示的证书不符合本项目的签发约束（多地址、带不安全网络等）；
	// 这种会话已被拆除。
	CertOK bool
}

// Path 给出到 peer 的当前路径。
func (t *Tunnel) Path(peer netip.Addr) PathInfo {
	h := t.ctrl.GetHostInfoByVpnAddr(peer, false)
	if h == nil {
		return PathInfo{State: PathNone, CertOK: true}
	}
	if err := nebcert.Conforms(h.Cert); err != nil || len(h.VpnAddrs) != 1 || h.VpnAddrs[0] != peer {
		t.ctrl.CloseTunnel(peer, false)
		return PathInfo{State: PathNone}
	}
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

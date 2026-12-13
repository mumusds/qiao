package tunnel

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"time"
)

// Rule 是一条放行规则：与某个对端之间、某协议、某目的端口。
type Rule struct {
	Peer  netip.Addr
	Proto string // "tcp" 或 "udp"
	Port  uint16
	// Until 是这条规则在闸门上的绝对截止（Unix 秒）。不大于 0 时闸门不放行；只影响闸门，不写进上游配置。
	Until int64
}

// Tuning 是可调的时间与计数参数。零值取默认。默认值见 docs/dev/10。
type Tuning struct {
	// PromoteEvery：每发这么多个包，向对端的直连地址探测一次，用于从中继切回直连（NET-01）。
	PromoteEvery uint32
	// AliveInterval：多久没有收到对端的包就开始探测；PendingDeletion：探测无果后多久拆除会话。
	// 两者之和决定直连失效后多久转入中继。
	AliveInterval, PendingDeletion time.Duration
	// HandshakeInterval 与 HandshakeRetries 决定一次建连尝试持续多久。
	HandshakeInterval time.Duration
	HandshakeRetries  int
	// PromoteCooldown：直连失效（或被中继顶替）后这么久之内不向对端的候选地址探测直连；
	// PromoteInterval、PromoteIntervalMax：之后（以及一开始就只走中继时）探测直连的起始间隔与上限，每次翻倍。
	// 只约束本端发起的探测；收到一次经认证的直连应答仍会切回（NET-01，补充与勘误第 2 节）。端点用。
	PromoteCooldown, PromoteInterval, PromoteIntervalMax time.Duration
	// IdleTimeout：会话这么久没有任何经认证的包就回收，连同网关记下的候选地址（GW-02“空闲超时”）。网关用。
	IdleTimeout time.Duration
	// RelayRate：每个节点每秒可经网关中继转发的字节数，超出的包丢弃（GW-02“中继按已认证节点设置速率”）。网关用。
	RelayRate int64
	// SocketBuffer：隧道 UDP 套接字的收、发缓冲各多少字节（上游 listen.read_buffer、write_buffer）。
	// 系统默认（net.core.rmem_default，通常约 208 KiB）放不下突发，多出的包在套接字上就丢了（NFR-05 突发）。
	// 有 CAP_NET_ADMIN（qiaod）时不受 net.core.rmem_max 限制；没有（网关）时内核按 rmem_max、wmem_max 截断，上游记一条警告。
	// 0 取默认值；负数表示不设、用系统默认。
	SocketBuffer int
}

// 默认值（docs/dev/10）。
const (
	DefaultPromoteCooldown    = 30 * time.Second
	DefaultPromoteInterval    = 5 * time.Second
	DefaultPromoteIntervalMax = 20 * time.Second
	DefaultIdleTimeout        = 10 * time.Minute
	DefaultRelayRate          = 100_000_000 / 8 // 每节点 100 Mbit/s，高于 NFR-04 的中继目标 50 Mbit/s
	MinRelayRate              = 1_000_000 / 8   // 1 Mbit/s
	// DefaultSocketBuffer 取值见 M3-A 第十三批的突发丢包对比（dev/10）。
	DefaultSocketBuffer = 4 << 20
	MaxSocketBuffer     = 64 << 20
)

func (t Tuning) withDefaults() Tuning {
	if t.PromoteEvery == 0 {
		t.PromoteEvery = 16
	}
	if t.AliveInterval == 0 {
		t.AliveInterval = 3 * time.Second
	}
	if t.PendingDeletion == 0 {
		t.PendingDeletion = 3 * time.Second
	}
	if t.HandshakeInterval == 0 {
		t.HandshakeInterval = 100 * time.Millisecond
	}
	if t.HandshakeRetries == 0 {
		t.HandshakeRetries = 10
	}
	if t.PromoteCooldown == 0 {
		t.PromoteCooldown = DefaultPromoteCooldown
	}
	if t.PromoteInterval == 0 {
		t.PromoteInterval = DefaultPromoteInterval
	}
	if t.PromoteIntervalMax == 0 {
		t.PromoteIntervalMax = DefaultPromoteIntervalMax
	}
	if t.IdleTimeout == 0 {
		t.IdleTimeout = DefaultIdleTimeout
	}
	if t.RelayRate == 0 {
		t.RelayRate = DefaultRelayRate
	}
	if t.SocketBuffer == 0 {
		t.SocketBuffer = DefaultSocketBuffer
	}
	return t
}

// check 拒绝超出范围的值，不静默截断：上游按整秒读的两项必须是整秒且不少于 1 秒；
// 探测间隔不少于 1 秒、上限不小于起始；空闲回收不少于 1 分钟（端点每 30 秒问一次网关，短了会把在线的端点也回收掉）。
func (t Tuning) check() error {
	for _, d := range []struct {
		name string
		v    time.Duration
	}{{"存活检查间隔", t.AliveInterval}, {"失效判定等待", t.PendingDeletion}} {
		if d.v < time.Second || d.v%time.Second != 0 {
			return fmt.Errorf("tunnel: %s须为不少于 1 秒的整秒数：%s", d.name, d.v)
		}
	}
	switch {
	case t.HandshakeInterval <= 0 || t.HandshakeRetries <= 0:
		return fmt.Errorf("tunnel: 握手间隔与次数须为正数")
	case t.PromoteCooldown < time.Second || t.PromoteInterval < time.Second:
		return fmt.Errorf("tunnel: 回切冷却与直连探测间隔不能少于 1 秒（%s、%s）", t.PromoteCooldown, t.PromoteInterval)
	case t.PromoteIntervalMax < t.PromoteInterval:
		return fmt.Errorf("tunnel: 直连探测间隔上限 %s 小于起始间隔 %s", t.PromoteIntervalMax, t.PromoteInterval)
	case t.IdleTimeout < time.Minute:
		return fmt.Errorf("tunnel: 空闲回收不能少于 1 分钟：%s", t.IdleTimeout)
	case t.RelayRate < MinRelayRate:
		return fmt.Errorf("tunnel: 中继限速不能低于 1 Mbit/s：%d 字节/秒", t.RelayRate)
	case t.SocketBuffer > MaxSocketBuffer:
		return fmt.Errorf("tunnel: 套接字缓冲不能超过 %d MiB：%d 字节", MaxSocketBuffer>>20, t.SocketBuffer)
	}
	return nil
}

// Cipher 是唯一支持的数据面套件（CRY-01、CRY-03、X02）。两端不一致时握手失败。
const Cipher = "aes"

type renderInput struct {
	gateway    bool
	ca, cert   string
	key        string
	listen     netip.AddrPort
	gwVIP      netip.Addr // 端点：网关的组网地址
	gwUnderlay string     // 端点：网关隧道的底层地址 host:port
	relay      bool       // 网关：是否提供中继
	mtu        int
	tun        Tuning
	in, out    []Rule
	// blocklist 是握手时一律拒绝的证书指纹（小写十六进制，已排序）：已验证撤销名单里的，加上本机见过的、
	// 不是登记那张的会话证书。用的是上游已有的 pki.blocklist 检查，握手文件不动。
	blocklist []string
	cipher    string // 仅测试用：空值即 Cipher。没有任何导出入口能设置它。
}

// render 生成交给上游的配置。上游读 YAML；JSON 是 YAML 的子集，这里直接生成 JSON，
// 键的顺序固定，同样的输入得到同样的字节。
//
// 配置完全由代码生成，不读用户文件。这里没有出现的键就是不启用的功能（差距 G6）：
// 调试 SSH、DNS 应答、统计上报、本机信息接口在裁剪时已删除，写了也不存在。
func render(in renderInput) (string, error) {
	t := in.tun.withDefaults()
	listen := map[string]any{"host": in.listen.Addr().String(), "port": int(in.listen.Port())}
	if t.SocketBuffer > 0 {
		listen["read_buffer"], listen["write_buffer"] = t.SocketBuffer, t.SocketBuffer
	}
	pki := map[string]any{"ca": in.ca, "cert": in.cert, "key": in.key}
	if len(in.blocklist) > 0 {
		pki["blocklist"] = in.blocklist
	}
	cfg := map[string]any{
		"pki":    pki,
		"cipher": cipherOr(in.cipher),
		"listen": listen,
		"tun": map[string]any{
			"drop_local_broadcast": true,
			"drop_multicast":       true,
			"mtu":                  in.mtu,
		},
		"logging": map[string]any{"level": upstreamLogLevel, "format": "text"},
		"handshakes": map[string]any{
			"try_interval": t.HandshakeInterval.String(),
			"retries":      t.HandshakeRetries,
		},
		"timers": map[string]any{
			"connection_alive_interval": int(t.AliveInterval.Seconds()),
			"pending_deletion_interval": int(t.PendingDeletion.Seconds()),
		},
		"counters": map[string]any{"try_promote": t.PromoteEvery},
	}
	fw := map[string]any{"inbound_action": "drop", "outbound_action": "drop"}
	if in.gateway {
		// 网关不收发任何组网明文：两个方向都没有规则。
		cfg["lighthouse"] = map[string]any{"am_lighthouse": true}
		cfg["relay"] = map[string]any{"am_relay": in.relay, "use_relays": false}
		cfg["punchy"] = map[string]any{"punch": false, "respond": false}
		// 离开的端点按空闲超时回收，网关也不再给出它过时的候选地址（GW-02）。在线的端点每 30 秒问一次网关，不会被回收。
		cfg["tunnels"] = map[string]any{"drop_inactive": true, "inactivity_timeout": t.IdleTimeout.String()}
		// 中继按节点限速（GW-02；third_party/nebula/qiao_relaylimit.go）。不转发时不需要。
		if in.relay {
			cfg["qiao"] = map[string]any{"relay_rate_bytes": t.RelayRate}
		}
		fw["inbound"], fw["outbound"] = []any{}, []any{}
	} else {
		if !in.gwVIP.IsValid() || in.gwUnderlay == "" {
			return "", fmt.Errorf("tunnel: 端点配置缺少网关地址")
		}
		gw := in.gwVIP.String()
		cfg["static_host_map"] = map[string]any{gw: []string{in.gwUnderlay}}
		// 候选地址只从自己的网关拿；网关按许可关系过滤（GW-02）。
		cfg["lighthouse"] = map[string]any{"am_lighthouse": false, "hosts": []string{gw}, "interval": 30}
		// 中继只有自己的网关这一个，没有手动开关，也没有别的中继可回退（发布阻断项“回退到非自有中继”）。
		// relays 是本机向网关报告的“经谁可以找到我”；去连别人时用的是对方报告、经网关应答传来的中继，
		// relay_allow 把它也限定为自己的网关（third_party/nebula/qiao_relayallow.go）。
		cfg["relay"] = map[string]any{"am_relay": false, "use_relays": true, "relays": []string{gw}}
		cfg["punchy"] = map[string]any{"punch": true, "respond": true}
		// 回切冷却与直连探测频率上限（NET-01；third_party/nebula/qiao_promote.go）。
		cfg["qiao"] = map[string]any{
			"relay_allow":          []string{gw},
			"promote_cooldown":     t.PromoteCooldown.String(),
			"promote_interval":     t.PromoteInterval.String(),
			"promote_interval_max": t.PromoteIntervalMax.String(),
		}
		fw["inbound"], fw["outbound"] = renderRules(in.in), renderRules(in.out)
	}
	cfg["firewall"] = fw
	b, err := json.Marshal(cfg)
	return string(b), err
}

func renderRules(rs []Rule) []any {
	type key struct {
		peer  netip.Addr
		proto string
		port  uint16
	}
	seen := map[key]bool{}
	var ks []key
	add := func(k key) {
		if !seen[k] {
			seen[k] = true
			ks = append(ks, k)
		}
	}
	for _, r := range rs {
		switch {
		case !r.Peer.Is4():
		case r.Proto == protoAnyName && r.Port == 0:
			// 全部端口（ADR 0016）：拆成 tcp、udp 两条任意端口。不用上游的 proto any，那会连 ICMP 一起放行。
			add(key{r.Peer, "tcp", 0})
			add(key{r.Peer, "udp", 0})
		case r.Port != 0 && (r.Proto == "tcp" || r.Proto == "udp"):
			add(key{r.Peer, r.Proto, r.Port})
		}
		// 其余不合规的规则不生成，等于拒绝
	}
	sort.Slice(ks, func(i, j int) bool {
		if c := ks[i].peer.Compare(ks[j].peer); c != 0 {
			return c < 0
		}
		if ks[i].proto != ks[j].proto {
			return ks[i].proto < ks[j].proto
		}
		return ks[i].port < ks[j].port
	})
	out := make([]any, 0, len(ks))
	for _, k := range ks {
		// 端口 0 在上游就是任意端口（firewall.PortAny）。
		out = append(out, map[string]any{"cidr": netip.PrefixFrom(k.peer, 32).String(), "proto": k.proto, "port": int(k.port)})
	}
	return out
}

func cipherOr(c string) string {
	if c == "" {
		return Cipher
	}
	return c
}

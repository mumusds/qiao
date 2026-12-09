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
}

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
	return t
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
	cipher     string // 仅测试用：空值即 Cipher。没有任何导出入口能设置它。
}

// render 生成交给上游的配置。上游读 YAML；JSON 是 YAML 的子集，这里直接生成 JSON，
// 键的顺序固定，同样的输入得到同样的字节。
//
// 配置完全由代码生成，不读用户文件。这里没有出现的键就是不启用的功能（差距 G6）：
// 调试 SSH、DNS 应答、统计上报、本机信息接口在裁剪时已删除，写了也不存在。
func render(in renderInput) (string, error) {
	t := in.tun.withDefaults()
	cfg := map[string]any{
		"pki":    map[string]any{"ca": in.ca, "cert": in.cert, "key": in.key},
		"cipher": cipherOr(in.cipher),
		"listen": map[string]any{"host": in.listen.Addr().String(), "port": int(in.listen.Port())},
		"tun": map[string]any{
			"drop_local_broadcast": true,
			"drop_multicast":       true,
			"mtu":                  in.mtu,
		},
		"logging": map[string]any{"level": "warning", "format": "text"},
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
		cfg["relay"] = map[string]any{"am_relay": false, "use_relays": true, "relays": []string{gw}}
		cfg["punchy"] = map[string]any{"punch": true, "respond": true}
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

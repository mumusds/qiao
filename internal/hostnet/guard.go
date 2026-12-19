package hostnet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// 出站保护（CL-04、发布阻断项“客户端崩溃导致已登记业务从普通接口明文发出”）：
// 发往组网网段的包只允许从隧道接口出去。隧道接口不存在或守护进程崩溃时，
// 内核路由会把这些包改走默认路由；本表在 output 与 forward 钩子上把它们丢弃。
//
// 同一张表的 input 钩子管反方向：目的或来源是组网地址的包只允许从隧道接口（与本机回环）进来。
// Linux 默认按“弱主机”收包，同一网段的主机把目的写成本机组网地址的包直接发到物理网卡，内核照样交给
// 监听在该地址上的服务，不经过隧道里的放行判定；来源冒充成对端组网地址的包同理。这两种都在这里丢弃。
//
// 表的寿命独立于守护进程：qiaod 装入后，它崩溃、被杀、重启或升级时停服务都不会移除这张表；
// qiaod 同时把规则写进状态目录的 guard.nft，由 qiao-guard.service 在开机时、网络上线之前装入（L140）。
// 只有退网流程调用 RemoveGuard。

// GuardTable 是保护规则所在的表名。
const GuardTable = "qiao_guard"

var (
	ErrBadIfName     = errors.New("hostnet: 接口名不合规")
	ErrBadPrefix     = errors.New("hostnet: 组网网段不合规")
	ErrGuardMismatch = errors.New("hostnet: 内核中的保护规则与预期不符")
)

var ifNameRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`)

// GuardConfig 描述一份出站保护。
type GuardConfig struct {
	TunName string       // 隧道接口名，如 qiao0
	Overlay netip.Prefix // 组网 IPv4 网段，如 10.77.0.0/24
}

func (c GuardConfig) validate() error {
	if !ifNameRE.MatchString(c.TunName) {
		return fmt.Errorf("%w: %q", ErrBadIfName, c.TunName)
	}
	if !c.Overlay.IsValid() || !c.Overlay.Addr().Is4() || c.Overlay != c.Overlay.Masked() || c.Overlay.Bits() < 8 {
		return fmt.Errorf("%w: %s", ErrBadPrefix, c.Overlay)
	}
	return nil
}

// RenderGuard 生成 nft 脚本。脚本在一个事务内替换整张表，不存在“旧表已删、新表未建”的窗口。
func RenderGuard(c GuardConfig) (string, error) {
	if err := c.validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\n", GuardTable) // 确保存在，下一行的 delete 才不会失败
	fmt.Fprintf(&b, "delete table inet %s\n", GuardTable)
	fmt.Fprintf(&b, "table inet %s {\n", GuardTable)
	for _, hook := range []string{"output", "forward"} {
		fmt.Fprintf(&b, "\tchain %s {\n", hook)
		fmt.Fprintf(&b, "\t\ttype filter hook %s priority filter - 10; policy accept;\n", hook)
		fmt.Fprintf(&b, "\t\toifname != \"%s\" ip daddr %s counter drop comment \"qiao: overlay traffic must leave via tunnel\"\n", c.TunName, c.Overlay)
		fmt.Fprintf(&b, "\t}\n")
	}
	fmt.Fprintf(&b, "\tchain input {\n")
	fmt.Fprintf(&b, "\t\ttype filter hook input priority filter - 10; policy accept;\n")
	for _, dir := range []string{"daddr", "saddr"} {
		fmt.Fprintf(&b, "\t\tiifname != { \"%s\", \"lo\" } ip %s %s counter drop comment \"qiao: overlay traffic must arrive via tunnel\"\n", c.TunName, dir, c.Overlay)
	}
	fmt.Fprintf(&b, "\t}\n")
	fmt.Fprintf(&b, "}\n")
	return b.String(), nil
}

// Runner 执行 nft。测试中可替换；生产中为 ExecNft。
type Runner func(ctx context.Context, stdin string, args ...string) ([]byte, error)

// ExecNft 调用系统的 nft。
func ExecNft(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// ApplyGuard 原子地装入保护规则，然后从内核读回核验。读回不符视为失败。
func ApplyGuard(ctx context.Context, run Runner, c GuardConfig) error {
	script, err := RenderGuard(c)
	if err != nil {
		return err
	}
	if _, err := run(ctx, script, "-f", "-"); err != nil {
		return err
	}
	return VerifyGuard(ctx, run, c)
}

// VerifyGuard 从内核读回规则，确认 output、forward 的丢弃规则与 input 的两条丢弃规则都在且内容与配置一致。
func VerifyGuard(ctx context.Context, run Runner, c GuardConfig) error {
	if err := c.validate(); err != nil {
		return err
	}
	out, err := run(ctx, "", "-j", "list", "table", "inet", GuardTable)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrGuardMismatch, err)
	}
	var doc struct {
		Nftables []struct {
			Chain *struct {
				Name, Hook, Policy string
			} `json:"chain"`
			Rule *struct {
				Chain string            `json:"chain"`
				Expr  []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return fmt.Errorf("%w: 无法解析 nft 输出: %v", ErrGuardMismatch, err)
	}
	hooks := map[string]bool{}
	rules := map[string]bool{}
	for _, e := range doc.Nftables {
		if e.Chain != nil {
			hooks[e.Chain.Name] = e.Chain.Hook == e.Chain.Name
		}
		if e.Rule == nil {
			continue
		}
		switch r := parseGuardRule(e.Rule.Expr); {
		case !r.drop || r.prefix != c.Overlay:
		case e.Rule.Chain != "input" && r.ifKey == "oifname" && r.addrKey == "daddr" && len(r.ifNames) == 1 && r.ifNames[0] == c.TunName:
			rules[e.Rule.Chain] = true
		case e.Rule.Chain == "input" && r.ifKey == "iifname" && len(r.ifNames) == 2 && slices.Contains(r.ifNames, c.TunName) && slices.Contains(r.ifNames, "lo"):
			rules["input "+r.addrKey] = true
		}
	}
	for _, h := range []string{"output", "forward", "input"} {
		if !hooks[h] {
			return fmt.Errorf("%w: 缺少链 %s 或它的钩子", ErrGuardMismatch, h)
		}
	}
	for _, r := range []string{"output", "forward", "input daddr", "input saddr"} {
		if !rules[r] {
			return fmt.Errorf("%w: 缺少丢弃规则 %s", ErrGuardMismatch, r)
		}
	}
	return nil
}

// guardRule 是从 nft 的 JSON 里读出的一条规则的要点：接口条件（须为“不等于”）、地址条件（须为“属于某网段”）、是否丢弃。
type guardRule struct {
	ifKey   string // oifname / iifname
	ifNames []string
	addrKey string // daddr / saddr
	prefix  netip.Prefix
	drop    bool
}

func parseGuardRule(expr []json.RawMessage) (g guardRule) {
	for _, raw := range expr {
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		if _, ok := m["drop"]; ok {
			g.drop = true
		}
		mr, ok := m["match"]
		if !ok {
			continue
		}
		var match struct {
			Op   string `json:"op"`
			Left struct {
				Meta struct {
					Key string `json:"key"`
				} `json:"meta"`
				Payload struct {
					Protocol string `json:"protocol"`
					Field    string `json:"field"`
				} `json:"payload"`
			} `json:"left"`
			Right json.RawMessage `json:"right"`
		}
		if json.Unmarshal(mr, &match) != nil {
			continue
		}
		switch {
		case match.Left.Meta.Key == "oifname" || match.Left.Meta.Key == "iifname":
			if match.Op != "!=" {
				return guardRule{}
			}
			var one string
			var set struct {
				Set []string `json:"set"`
			}
			switch {
			case json.Unmarshal(match.Right, &one) == nil:
				g.ifKey, g.ifNames = match.Left.Meta.Key, []string{one}
			case json.Unmarshal(match.Right, &set) == nil:
				g.ifKey, g.ifNames = match.Left.Meta.Key, set.Set
			}
		case match.Left.Payload.Protocol == "ip" && (match.Left.Payload.Field == "daddr" || match.Left.Payload.Field == "saddr"):
			var r struct {
				Prefix struct {
					Addr string `json:"addr"`
					Len  int    `json:"len"`
				} `json:"prefix"`
			}
			if match.Op != "==" || json.Unmarshal(match.Right, &r) != nil {
				return guardRule{}
			}
			if a, err := netip.ParseAddr(r.Prefix.Addr); err == nil {
				g.addrKey, g.prefix = match.Left.Payload.Field, netip.PrefixFrom(a, r.Prefix.Len)
			}
		}
	}
	return g
}

// GuardFileName 是状态目录里开机加载的保护规则文件（L140）。qiaod 每次装好并核验保护之后写入；
// qiao-guard.service 在网络上线之前用 nft -f 装入它，重启后 qiaod 启动之前的这段时间也有保护。
const GuardFileName = "guard.nft"

// PersistGuard 把与 ApplyGuard 相同的规则写成开机加载的文件：先写临时文件、落盘，再改名替换，
// 断电时要么是旧文件、要么是新文件。权限 0644（只是规则，不含秘密）。
func PersistGuard(path string, c GuardConfig) error {
	script, err := RenderGuard(c)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil && string(old) == script {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".guard-*.nft")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(script); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// ShowGuard 读出出站保护表的现状（nft 文本），供诊断包使用。需要 root。
func ShowGuard(ctx context.Context, run Runner) (string, error) {
	out, err := run(ctx, "", "list", "table", "inet", GuardTable)
	return string(out), err
}

// RemoveGuard 移除保护。仅卸载流程使用。
func RemoveGuard(ctx context.Context, run Runner) error {
	_, err := run(ctx, fmt.Sprintf("table inet %s\ndelete table inet %s\n", GuardTable, GuardTable), "-f", "-")
	return err
}

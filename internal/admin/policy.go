package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
)

// GatewayName 是网关隧道证书的名称。设备的 device_id 一律以 "dev-" 开头，不会与它相同。
const GatewayName = "gateway"

var (
	ErrGatewayKey = errors.New("admin: 网关已登记了另一把隧道公钥；更换须显式指定")
	ErrPolicy     = errors.New("admin: 策略文件无效")
)

var migrationsV2 = `
-- 网关的隧道身份：全网只有一个，地址固定为网段的第一个地址。
create table gateway(
  id         integer primary key check(id = 1),
  tunnel_key blob not null,
  cert_pem   text not null,
  not_after  integer not null
) strict;
-- 已签署的策略快照，按版本递增。
create table policies(
  version    integer primary key,
  raw        blob not null,
  created_at integer not null
) strict;
`

// GatewayCert 为网关的隧道公钥签发证书（地址为网关地址，名称固定）。
// 同一把公钥重复调用返回同一张证书，除非它的剩余有效期已不足三分之一。
// 登记了另一把公钥时须 replace 为真才更换：网关隧道身份被替换意味着全网的中继节点换了人。
func (a *Admin) GatewayCert(ctx context.Context, tunnelPub []byte, replace bool) ([]byte, error) {
	if len(tunnelPub) != 32 {
		return nil, fmt.Errorf("admin: 隧道公钥长度不对")
	}
	var out []byte
	err := a.db.Update(ctx, func(tx *sql.Tx) error {
		if err := notRecovering(ctx, tx); err != nil {
			return err
		}
		now := a.now()
		var key []byte
		var pem string
		var notAfter int64
		err := tx.QueryRowContext(ctx, `select tunnel_key, cert_pem, not_after from gateway where id = 1`).Scan(&key, &pem, &notAfter)
		switch {
		case err == nil && bytes.Equal(key, tunnelPub):
			if time.Unix(notAfter, 0).Sub(now) > nebcert.MaxDeviceCertLifetime/3 {
				out = []byte(pem)
				return nil
			}
		case err == nil && !replace:
			return ErrGatewayKey
		case err != nil && !errors.Is(err, sql.ErrNoRows):
			return err
		}
		var owner string
		if err := tx.QueryRowContext(ctx, `select device_id from used_keys where pubkey = ?`, tunnelPub).Scan(&owner); err == nil && owner != GatewayName {
			return fmt.Errorf("%w: 已登记于 %s", identity.ErrKeyReuse, owner)
		}
		ca, err := nebcert.ParseCA([]byte(a.Trust.CACertPEM))
		if err != nil {
			return err
		}
		start := now.Add(-time.Minute).Truncate(time.Second)
		c, err := nebcert.Issue(ca, a.issuer.Sign, nebcert.Request{DeviceID: GatewayName, VirtualIP: preflight.GatewayAddr(a.Trust.Prefix()),
			TunnelPublicKey: tunnelPub, NotBefore: start, NotAfter: start.Add(nebcert.MaxDeviceCertLifetime)})
		if err != nil {
			return err
		}
		p, err := c.MarshalPEM()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `insert into gateway(id, tunnel_key, cert_pem, not_after) values(1,?,?,?)
			on conflict(id) do update set tunnel_key=excluded.tunnel_key, cert_pem=excluded.cert_pem, not_after=excluded.not_after`,
			tunnelPub, string(p), c.NotAfter().Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `insert or ignore into used_keys(pubkey, device_id) values(?,?)`, tunnelPub, GatewayName); err != nil {
			return err
		}
		out = p
		return nil
	})
	return out, err
}

// PolicyRule 是策略文件里的一条规则：src 可以申请访问 dst 的某协议端口。
// src、dst 写设备编号或登记的设备名称，或 "*"（任意已入网设备）。
// port 写 "*" 表示该协议的任意单个端口；proto 写 "any"（port 须为 "*"）表示什么都可以申请，含“全部端口”（ADR 0016）。
type PolicyRule struct {
	Src   string        `json:"src"`
	Dst   string        `json:"dst"`
	Proto string        `json:"proto"`
	Port  core.RulePort `json:"port"`
	// Max 是这条规则下单次批准的最长时长（如 1h、8h、24h、30m）；空或 permanent 表示不设上限（UX-06）。
	Max string `json:"max,omitempty"`
}

// PolicyFile 是 qiao-admin policy publish 读取的文件。
type PolicyFile struct {
	Rules []PolicyRule `json:"rules"`
}

// ParsePolicyFile 严格解析策略文件。
func ParsePolicyFile(data []byte) (*PolicyFile, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f PolicyFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: 尾部有多余内容", ErrPolicy)
	}
	return &f, nil
}

// SignPolicy 把规则解析为设备编号、签成新版本的策略快照并存入本地。返回快照原文与版本号。
//
// 规则只能指向登记簿里活跃的设备或写 "*"；同一设备不能访问自己；协议为 tcp、udp 或 any。
// 规则集与当前版本相同时不产生新版本，返回当前版本。
func (a *Admin) SignPolicy(ctx context.Context, f *PolicyFile) (raw []byte, version uint64, err error) {
	if a.policy == nil {
		return nil, 0, errors.New("admin: 策略密钥未载入")
	}
	devs, err := a.Devices(ctx)
	if err != nil {
		return nil, 0, err
	}
	resolve := func(s string) (string, error) {
		if s == core.AnyDevice {
			return s, nil
		}
		// 先按设备编号精确匹配：编号唯一，别的设备取了同样的显示名也不影响按编号写的规则。
		for _, d := range devs {
			if d.State == "active" && d.DeviceID == s {
				return s, nil
			}
		}
		var hit []string
		for _, d := range devs {
			if d.State == "active" && d.Name == s {
				hit = append(hit, d.DeviceID)
			}
		}
		switch len(hit) {
		case 1:
			return hit[0], nil
		case 0:
			return "", fmt.Errorf("%w: 没有名为 %q 的活跃设备", ErrPolicy, s)
		}
		return "", fmt.Errorf("%w: %q 对应多台设备，请改用设备编号", ErrPolicy, s)
	}
	seen := map[string]string{}
	var rules []core.Rule
	for i, r := range f.Rules {
		src, err := resolve(r.Src)
		if err != nil {
			return nil, 0, fmt.Errorf("第 %d 条: %w", i+1, err)
		}
		dst, err := resolve(r.Dst)
		if err != nil {
			return nil, 0, fmt.Errorf("第 %d 条: %w", i+1, err)
		}
		port, ok := r.Port.Wire()
		if (src == dst && src != core.AnyDevice) || !ok || !core.ValidRuleScope(r.Proto, port) {
			return nil, 0, fmt.Errorf("%w: 第 %d 条的设备、协议或端口不合规（proto 为 any 时 port 须写 \"*\"）", ErrPolicy, i+1)
		}
		id := ruleID(src, dst, r.Proto, port)
		if prev, dup := seen[id]; dup {
			// 完全相同的重复行照旧合并；只有 max 不同时报错：悄悄丢掉后一条的话，操作者会以为它生效了。
			if prev != r.Max {
				return nil, 0, fmt.Errorf("%w: 第 %d 条与前面的规则重复（来源、目的、协议、端口都相同）而 max 不同", ErrPolicy, i+1)
			}
			continue
		}
		seen[id] = r.Max
		maxSec, ok := map[string]uint64{"": 0, "permanent": 0}[r.Max]
		if !ok {
			// 中央上限只会把批准截短，所以除常用的 1h、8h、24h 外也接受任意不短于一秒的时长（如 30m、90s）。
			d, perr := time.ParseDuration(r.Max)
			if perr != nil || d < time.Second || d%time.Second != 0 {
				return nil, 0, fmt.Errorf("%w: 第 %d 条的 max 须为 permanent 或整秒的时长（如 1h、8h、24h、30m）", ErrPolicy, i+1)
			}
			maxSec = uint64(d / time.Second)
		}
		rules = append(rules, core.Rule{RuleID: id, SrcDeviceID: src, DstDeviceID: dst, Proto: r.Proto, DstPort: port, MaxSeconds: maxSec})
	}
	err = a.db.Update(ctx, func(tx *sql.Tx) error {
		if err := notRecovering(ctx, tx); err != nil {
			return err
		}
		var err error
		raw, version, err = a.signState(ctx, tx, &rules)
		return err
	})
	return raw, version, err
}

func ruleID(src, dst, proto string, port uint16) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", src, dst, proto, port)))
	return "r-" + hex.EncodeToString(h[:8])
}

// DefaultRule 是默认规则：任意已入网设备之间都可以申请任意端口（含全部端口），不限时长（ADR 0016）。
func DefaultRule() core.Rule {
	return core.Rule{RuleID: ruleID(core.AnyDevice, core.AnyDevice, core.ProtoAny, 0),
		SrcDeviceID: core.AnyDevice, DstDeviceID: core.AnyDevice, Proto: core.ProtoAny}
}

func rulesEqual(a, b []core.Rule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// CurrentPolicy 返回本地保存的最新策略快照原文；没有时返回 nil。
func (a *Admin) CurrentPolicy(ctx context.Context) (raw []byte, err error) {
	err = a.db.View(ctx, func(tx *sql.Tx) error {
		e := tx.QueryRowContext(ctx, `select raw from policies order by version desc limit 1`).Scan(&raw)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		return e
	})
	return raw, err
}

// DeviceIP 返回一台活跃设备的组网地址，供显示。
func (a *Admin) DeviceIP(ctx context.Context, deviceID string) (netip.Addr, error) {
	devs, err := a.Devices(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, d := range devs {
		if d.DeviceID == deviceID && d.State == "active" {
			return netip.ParseAddr(d.VirtualIP)
		}
	}
	return netip.Addr{}, fmt.Errorf("admin: 没有活跃设备 %s", deviceID)
}

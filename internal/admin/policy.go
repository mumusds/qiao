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
	"net/netip"
	"sort"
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

// PolicyRule 是策略文件里的一条规则：src 可以访问 dst 的某协议端口。
// src、dst 写设备编号或登记的设备名称。
type PolicyRule struct {
	Src   string `json:"src"`
	Dst   string `json:"dst"`
	Proto string `json:"proto"`
	Port  int    `json:"port"`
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
	return &f, nil
}

// SignPolicy 把规则解析为设备编号、签成新版本的策略快照并存入本地。返回快照原文与版本号。
//
// 规则只能指向登记簿里活跃的设备；同一设备不能访问自己；协议只有 tcp、udp。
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
		var hit []string
		for _, d := range devs {
			if d.State == "active" && (d.DeviceID == s || d.Name == s) {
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
	seen := map[string]bool{}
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
		if src == dst || (r.Proto != "tcp" && r.Proto != "udp") || r.Port < 1 || r.Port > 65535 {
			return nil, 0, fmt.Errorf("%w: 第 %d 条的设备、协议或端口不合规", ErrPolicy, i+1)
		}
		h := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", src, dst, r.Proto, r.Port)))
		id := "r-" + hex.EncodeToString(h[:8])
		if seen[id] {
			continue
		}
		seen[id] = true
		rules = append(rules, core.Rule{RuleID: id, GrantGeneration: 1, SrcDeviceID: src, DstDeviceID: dst, Proto: r.Proto, DstPort: uint16(r.Port)})
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].RuleID < rules[j].RuleID })

	err = a.db.Update(ctx, func(tx *sql.Tx) error {
		var curVer uint64
		var cur []byte
		qerr := tx.QueryRowContext(ctx, `select version, raw from policies order by version desc limit 1`).Scan(&curVer, &cur)
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			return qerr
		}
		var parent []byte
		if cur != nil {
			var p core.PolicySnapshot
			if err := core.Verify(cur, a.Trust.NetworkID, a.Trust.Resolver(), &p); err != nil {
				return fmt.Errorf("admin: 本地保存的当前策略验证失败: %w", err)
			}
			if rulesEqual(p.Rules, rules) {
				raw, version = cur, curVer
				return nil
			}
			d := core.Digest(cur)
			parent = d[:]
		}
		snap := core.PolicySnapshot{StateHeader: core.StateHeader{NetworkID: a.Trust.NetworkID, Generation: a.Trust.Generation,
			Version: curVer + 1, ParentDigest: parent, IssuedAt: a.now().Unix()}, Rules: rules}
		signed, err := core.Sign(a.policy, snap)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `insert into policies(version, raw, created_at) values(?,?,?)`, snap.Version, signed, a.now().Unix()); err != nil {
			return err
		}
		raw, version = signed, snap.Version
		return nil
	})
	return raw, version, err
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

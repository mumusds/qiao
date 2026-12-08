package endpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/keystore"
)

const (
	filePolicy     = "policy.cbor"
	filePeers      = "peers.cbor"
	fileLocalAllow = "local-allow.json"
)

var (
	ErrPolicyCorrupt  = errors.New("endpoint: 本机保存的策略损坏，拒绝更新以免版本回退；需重新入网或由操作者清理")
	ErrPolicyRollback = errors.New("endpoint: 网关给出的策略版本低于本机已接受的版本")
	ErrPolicyFork     = errors.New("endpoint: 同一版本号出现了不同内容的策略")
)

// Rule 是一条已换算成地址的放行规则。
type Rule struct {
	Peer  netip.Addr `json:"peer"`
	Proto string     `json:"proto"`
	Port  uint16     `json:"port"`
}

// Peer 是与本机之间存在策略规则的一台对端。
type Peer struct {
	DeviceID    string     `json:"device_id"`
	IP          netip.Addr `json:"ip"`
	Fingerprint string     `json:"fingerprint"` // 对端授权公钥指纹
}

// View 是本机当前应当执行的规则，全部由本机验证过的签名对象算出。
type View struct {
	PolicyVersion uint64 `json:"policy_version"`
	Peers         []Peer `json:"peers"`
	// Out：本机可以向对端发起的。In：对端可以向本机发起、且本机已在本地允许清单里同意的。
	Out []Rule `json:"out"`
	In  []Rule `json:"in"`
	// Pending：策略允许、但本机还没有在本地同意的入站规则。它们不生效。
	Pending []Rule `json:"pending"`
}

// Syncer 是同步需要的网关接口。
type Syncer interface {
	Sync(ctx context.Context, auth []byte) (*control.SyncResponse, error)
}

// LocalAllow 是本机允许清单：操作者在这台机器上亲自同意的入站访问。
//
// 这是“本地批准”在 M1-C 授权状态机到位之前的替身。中央策略只是上限：
// 不在这份清单里的入站规则不会生效（规格 3.1；发布阻断项“未被本地批准的端口可达”）。
type LocalAllow struct {
	Allow []LocalAllowEntry `json:"allow"`
}

type LocalAllowEntry struct {
	From  string `json:"from"` // 对端设备编号
	Proto string `json:"proto"`
	Port  uint16 `json:"port"`
}

// LoadLocalAllow 读取本机允许清单。文件不存在等于空清单。
// 文件必须属于 root（或当前用户）且不能被其他用户写：否则本机普通进程就能替操作者“同意”。
func LoadLocalAllow(dir string) (*LocalAllow, error) {
	p := filepath.Join(dir, fileLocalAllow)
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return &LocalAllow{}, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("endpoint: %s 可被其他用户写入，已忽略", p)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("endpoint: %s 的属主不对，已忽略", p)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var a LocalAllow
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("endpoint: %s 无法解析: %w", p, err)
	}
	return &a, nil
}

// SaveLocalAllow 原子地写回本机允许清单。
func SaveLocalAllow(dir string, a *LocalAllow) error {
	data, _ := json.MarshalIndent(a, "", "  ")
	return writeAtomic(filepath.Join(dir, fileLocalAllow), data, 0o600)
}

// SignSync 生成一次同步调用的凭据。
func SignSync(auth *keystore.Key, network, deviceID string, now time.Time) ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return core.Sign(auth, core.DeviceRequest{NetworkID: network, DeviceID: deviceID, Action: control.ActionSync, Nonce: nonce, IssuedAt: now.Unix()})
}

// Sync 向网关拉取同步数据、逐项验证并落盘。验证不过的数据不落盘；本机已接受的状态保持不变。
func Sync(ctx context.Context, dir string, en *Enrolled, auth *keystore.Key, gw Syncer, now time.Time) error {
	raw, err := SignSync(auth, en.Binding.NetworkID, en.Binding.DeviceID, now)
	if err != nil {
		return err
	}
	resp, err := gw.Sync(ctx, raw)
	if err != nil {
		return err
	}
	return Accept(dir, en, resp, now)
}

// Accept 验证一份同步数据并落盘。网关不受信：策略必须由策略密钥签署且版本不回退，
// 每个对端绑定必须由签发密钥签署。
func Accept(dir string, en *Enrolled, resp *control.SyncResponse, now time.Time) error {
	trust := &en.Bootstrap.Trust
	curRaw, _ := os.ReadFile(filepath.Join(dir, filePolicy))
	var cur core.PolicySnapshot
	haveCur := curRaw != nil
	if haveCur && core.Verify(curRaw, trust.NetworkID, trust.Resolver(), &cur) != nil {
		// 本机保存的策略验证不过：不能据此当作“从未有过策略”而接受任意旧版本。
		// 拒绝更新，规则保持为空（LoadView 同样拒绝这份文件），等操作者处理。
		return ErrPolicyCorrupt
	}
	if resp.Policy == nil {
		if haveCur {
			return ErrPolicyRollback // 已经有过策略，网关却说没有
		}
		return nil
	}
	var p core.PolicySnapshot
	if err := core.Verify(resp.Policy, trust.NetworkID, trust.Resolver(), &p); err != nil {
		return fmt.Errorf("endpoint: 策略快照验证失败: %w", err)
	}
	if p.Generation != trust.Generation {
		return fmt.Errorf("endpoint: 策略快照的信任世代不符")
	}
	if haveCur {
		switch {
		case p.Version < cur.Version:
			return ErrPolicyRollback
		case p.Version == cur.Version && !bytes.Equal(curRaw, resp.Policy):
			return ErrPolicyFork
		}
	}
	var peers [][]byte
	for _, b := range resp.Peers {
		if _, err := verifyPeer(trust, b, now); err != nil {
			continue // 验不过的绑定不采用；对应的规则因找不到对端而不生效
		}
		peers = append(peers, b)
	}
	enc, err := cbor.Marshal(peers)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, filePeers), enc, 0o600); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, filePolicy), resp.Policy, 0o600)
}

func verifyPeer(trust *core.TrustBundle, raw []byte, now time.Time) (*core.DeviceBinding, error) {
	var b core.DeviceBinding
	if err := core.Verify(raw, trust.NetworkID, trust.Resolver(), &b); err != nil {
		return nil, err
	}
	if err := identity.CheckBinding(trust.NetworkID, trust.Prefix(), b); err != nil {
		return nil, err
	}
	if now.Unix() >= b.NotAfter || now.Unix() < b.NotBefore-60 {
		return nil, fmt.Errorf("endpoint: 对端绑定不在有效期内")
	}
	return &b, nil
}

// LoadView 从本机落盘的、重新验证过的对象算出当前应执行的规则。
// 任何一步失败都返回空规则（拒绝一切）与错误。
func LoadView(dir string, en *Enrolled, now time.Time) (*View, error) {
	v := &View{Peers: []Peer{}, Out: []Rule{}, In: []Rule{}, Pending: []Rule{}}
	trust := &en.Bootstrap.Trust
	raw, err := os.ReadFile(filepath.Join(dir, filePolicy))
	if errors.Is(err, os.ErrNotExist) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	var p core.PolicySnapshot
	if err := core.Verify(raw, trust.NetworkID, trust.Resolver(), &p); err != nil {
		return v, fmt.Errorf("endpoint: 本机保存的策略验证失败: %w", err)
	}
	var peersRaw [][]byte
	if data, err := os.ReadFile(filepath.Join(dir, filePeers)); err == nil {
		if err := cbor.Unmarshal(data, &peersRaw); err != nil {
			return v, fmt.Errorf("endpoint: 本机保存的对端表损坏")
		}
	}
	byID := map[string]Peer{}
	ipSeen := map[netip.Addr]bool{}
	for _, b := range peersRaw {
		pb, err := verifyPeer(trust, b, now)
		if err != nil || pb.DeviceID == en.Binding.DeviceID {
			continue
		}
		ip, err := netip.ParseAddr(pb.VirtualIP)
		if err != nil || ipSeen[ip] || pb.VirtualIP == en.Binding.VirtualIP {
			continue // 同一地址出现两个绑定：都不采用后来的
		}
		ipSeen[ip] = true
		byID[pb.DeviceID] = Peer{DeviceID: pb.DeviceID, IP: ip, Fingerprint: core.KeyFingerprint(pb.AuthPublicKey)}
	}
	allow, allowErr := LoadLocalAllow(dir)
	if allowErr != nil {
		allow = &LocalAllow{}
	}
	agreed := map[LocalAllowEntry]bool{}
	for _, e := range allow.Allow {
		agreed[e] = true
	}
	self := en.Binding.DeviceID
	used := map[string]bool{}
	for _, r := range p.Rules {
		if r.Proto != "tcp" && r.Proto != "udp" || r.DstPort == 0 {
			continue
		}
		switch {
		case r.SrcDeviceID == self:
			if peer, ok := byID[r.DstDeviceID]; ok {
				v.Out = append(v.Out, Rule{Peer: peer.IP, Proto: r.Proto, Port: r.DstPort})
				used[peer.DeviceID] = true
			}
		case r.DstDeviceID == self:
			if peer, ok := byID[r.SrcDeviceID]; ok {
				rule := Rule{Peer: peer.IP, Proto: r.Proto, Port: r.DstPort}
				used[peer.DeviceID] = true
				if agreed[LocalAllowEntry{From: peer.DeviceID, Proto: r.Proto, Port: r.DstPort}] {
					v.In = append(v.In, rule)
				} else {
					v.Pending = append(v.Pending, rule)
				}
			}
		}
	}
	for id := range used {
		v.Peers = append(v.Peers, byID[id])
	}
	sort.Slice(v.Peers, func(i, j int) bool { return v.Peers[i].IP.Less(v.Peers[j].IP) })
	for _, rs := range [][]Rule{v.Out, v.In, v.Pending} { // 顺序固定：同样的策略得到同样的规则与显示
		sort.Slice(rs, func(i, j int) bool {
			if c := rs[i].Peer.Compare(rs[j].Peer); c != 0 {
				return c < 0
			}
			if rs[i].Proto != rs[j].Proto {
				return rs[i].Proto < rs[j].Proto
			}
			return rs[i].Port < rs[j].Port
		})
	}
	v.PolicyVersion = p.Version
	return v, allowErr
}

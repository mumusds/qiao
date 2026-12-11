package endpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/keystore"
)

const (
	filePolicy     = "policy.cbor" // 本机的策略视图（core.PolicyView，ADR 0026），不是全网策略
	filePeers      = "peers.cbor"
	fileDirectory  = "directory.cbor" // 成员目录、显示名对象与网关上报的在线提示（ADR 0008）
	fileProof      = "proof.cbor"
	fileMembership = "membership.cbor"
	fileRevocation = "revocation.cbor"
	fileHighWater  = "highwater.cbor"
)

var (
	ErrPolicyCorrupt  = errors.New("endpoint: 本机保存的策略损坏，拒绝更新以免版本回退；需重新入网或由操作者清理")
	ErrPolicyRollback = errors.New("endpoint: 网关给出的策略版本低于本机已接受的版本")
	// ErrGatewayRecovering：网关处于恢复模式（ADR 0020），什么都没给。本机不改动任何状态。
	ErrGatewayRecovering = errors.New("endpoint: 网关处于恢复模式，本机沿用已接受的状态")
	ErrPolicyFork        = errors.New("endpoint: 同一版本号出现了不同内容的策略")
	// ErrNoState：本机已有过策略，网关这次却没有给出本机的证明与策略视图（例如签名器没有本机的视图）。本机不改动任何状态。
	ErrNoState = errors.New("endpoint: 网关没有给出本机的状态证明与策略视图，本机沿用已接受的状态")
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
	// CertFingerprint 是对端当前隧道证书的指纹，用来核对隧道会话出示的证书（差距 G3）。
	CertFingerprint string `json:"-"`
	// Wide：与本机的联系只来自写了 "*" 的规则（ADR 0016）。这样的对端可以申请，但没有授权往来时不主动探测。
	Wide bool `json:"-"`
}

// Syncer 是同步需要的网关接口。
type Syncer interface {
	SyncAck(ctx context.Context, auth, ack []byte) (*control.SyncResponse, error)
}

// signRequest 生成一次设备调用的凭据：授权密钥签署，绑定到一个动作，带一次性随机数与签发时刻。
func signRequest(auth *keystore.Key, network, deviceID, action string, now time.Time) ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return core.Sign(auth, core.DeviceRequest{NetworkID: network, DeviceID: deviceID, Action: action, Nonce: nonce, IssuedAt: now.Unix()})
}

// SignSync 生成一次同步调用的凭据。
func SignSync(auth *keystore.Key, network, deviceID string, now time.Time) ([]byte, error) {
	return signRequest(auth, network, deviceID, control.ActionSync, now)
}

// SignWatch 生成一次状态提示（长轮询）调用的凭据。
func SignWatch(auth *keystore.Key, network, deviceID string, now time.Time) ([]byte, error) {
	return signRequest(auth, network, deviceID, control.ActionWatch, now)
}

// SignAuditUpload 生成一次审计上传调用的凭据。凭据仍由授权密钥签；批次本身由日志签名密钥签。
func SignAuditUpload(auth *keystore.Key, network, deviceID string, now time.Time) ([]byte, error) {
	return signRequest(auth, network, deviceID, control.ActionAuditUpload, now)
}

// SignLeave 生成退网申请的凭据（CL-06）。
func SignLeave(auth *keystore.Key, network, deviceID string, now time.Time) ([]byte, error) {
	return signRequest(auth, network, deviceID, control.ActionLeave, now)
}

// Sync 向网关拉取同步数据、逐项验证并落盘。验证不过的数据不落盘；本机已接受的状态保持不变。
func Sync(ctx context.Context, dir string, en *Enrolled, auth *keystore.Key, gw Syncer, ack []byte, now time.Time) error {
	raw, err := SignSync(auth, en.Binding.NetworkID, en.Binding.DeviceID, now)
	if err != nil {
		return err
	}
	resp, err := gw.SyncAck(ctx, raw, ack)
	if err != nil {
		return err
	}
	return Accept(dir, en, resp, now)
}

// Accept 验证一份同步数据并落盘。网关不受信：策略视图必须由策略密钥签署、是本机的那份、随附只适用于本机的证明，
// 整组验证且版本不回退（ADR 0026）；每个对端绑定必须由签发密钥签署。
func Accept(dir string, en *Enrolled, resp *control.SyncResponse, now time.Time) error {
	if resp.Recovering {
		// 网关的库落后：它给的任何东西都不用，对端也不清空（ADR 0020）。已有业务照常，直到证明截止。
		return ErrGatewayRecovering
	}
	trust := &en.Bootstrap.Trust
	self := en.Binding.DeviceID
	curRaw, _ := os.ReadFile(filepath.Join(dir, filePolicy))
	var cur core.PolicyView
	haveCur := curRaw != nil
	if haveCur && (core.Verify(curRaw, trust.NetworkID, trust.Resolver(), &cur) != nil || cur.DeviceID != self) {
		// 本机保存的策略验证不过：不能据此当作“从未有过策略”而接受任意旧版本。
		// 拒绝更新，规则保持为空（LoadView 同样拒绝这份文件），等操作者处理。
		return ErrPolicyCorrupt
	}
	// 已见高水位：本机策略文件被删时也不能退回旧版本（没有证明的一路同样要查，M1-C 遗留）。
	hw0, err := loadHighWater(dir)
	if err != nil {
		return err
	}
	if resp.Policy == nil {
		if haveCur || hw0.Policy.Version != 0 {
			return ErrNoState // 已经有过策略，网关却没有给
		}
		return nil
	}
	if resp.Proof == nil {
		// 没有证明的策略不用：端点只按证明绑定的整组对象执行（POL-05）。
		return fmt.Errorf("endpoint: 策略视图没有附状态证明，不用")
	}
	var p core.PolicyView
	if err := core.Verify(resp.Policy, trust.NetworkID, trust.Resolver(), &p); err != nil {
		return fmt.Errorf("endpoint: 策略视图验证失败: %w", err)
	}
	if p.Generation != trust.Generation || p.DeviceID != self {
		return fmt.Errorf("endpoint: 策略视图的信任世代或适用设备不符")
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
	// 状态证明：整组验证（证明、策略、成员、撤销互相匹配，序号与版本不回退）。
	// 验不过时什么都不写：本机继续按上一份已接受的状态执行，直到它的截止时间（POL-03、POL-05）。
	v, err := newVerifier(dir, en, now)
	if err != nil {
		return err
	}
	st, err := v.Accept(freshness.Bundle{Proof: resp.Proof, Policy: resp.Policy, Membership: resp.Membership, Revocation: resp.Revocation})
	if err != nil {
		if errors.Is(err, freshness.ErrEquivocation) {
			saveHighWater(dir, v.HighWater()) // 隔离标志必须留下
		}
		return fmt.Errorf("endpoint: 状态证明验证失败: %w", err)
	}
	// 高水位先落盘，再使用新状态。
	if err := saveHighWater(dir, v.HighWater()); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, filePeers), enc, 0o600); err != nil {
		return err
	}
	// 成员目录原样存下，使用时（LoadWorld）逐项验签并对照成员快照。它只影响显示，不影响任何判定；
	// 写失败不妨碍策略更新。网关不再下发目录时，这里写入的就是空目录。
	if denc, err := cbor.Marshal(directoryFile{Bindings: capList(resp.Directory), Names: capList(resp.Names), Presence: capPresence(resp.Presence), At: now.Unix()}); err == nil {
		writeAtomic(filepath.Join(dir, fileDirectory), denc, 0o600)
	}
	for name, raw := range map[string][]byte{fileMembership: resp.Membership, fileRevocation: resp.Revocation} {
		if err := writeAtomic(filepath.Join(dir, name), raw, 0o600); err != nil {
			return err
		}
	}
	if err := writeAtomic(filepath.Join(dir, filePolicy), resp.Policy, 0o600); err != nil {
		return err
	}
	// 证明最后写：崩溃在中途时，磁盘上是“旧证明 + 新内容”，摘要对不上，按没有证明处理（只紧不松）。
	if err := writeAtomic(filepath.Join(dir, fileProof), resp.Proof, 0o600); err != nil {
		return err
	}
	// 本机的续证结果：复核通过才落盘（T19）。
	_, err = acceptSelf(dir, trust, resp, st, now)
	return err
}

func loadHighWater(dir string) (freshness.HighWater, error) {
	var hw freshness.HighWater
	data, err := os.ReadFile(filepath.Join(dir, fileHighWater))
	if errors.Is(err, os.ErrNotExist) {
		return hw, nil
	}
	if err != nil {
		return hw, err
	}
	if err := cbor.Unmarshal(data, &hw); err != nil {
		// 高水位读不出来就无法判断回退：隔离，等操作者处理。
		return freshness.HighWater{Quarantined: true}, fmt.Errorf("endpoint: 高水位文件损坏: %w", err)
	}
	return hw, nil
}

func saveHighWater(dir string, hw freshness.HighWater) error {
	data, err := cbor.Marshal(hw)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, fileHighWater), data, 0o600)
}

func newVerifier(dir string, en *Enrolled, now time.Time) (*freshness.Verifier, error) {
	hw, err := loadHighWater(dir)
	if err != nil {
		return nil, err
	}
	trust := &en.Bootstrap.Trust
	return freshness.NewVerifier(freshness.Config{NetworkID: trust.NetworkID, Generation: trust.Generation,
		DeviceID: en.Binding.DeviceID, Keys: trust.Resolver(), Now: func() time.Time { return now }}, hw)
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

// maxDirectory 是本机保存的成员目录条数上限。
const maxDirectory = 4096

// directoryFile 是 directory.cbor 的内容。
type directoryFile struct {
	Bindings [][]byte           `cbor:"1,keyasint"`
	Names    [][]byte           `cbor:"2,keyasint"`
	Presence []control.Presence `cbor:"3,keyasint"`
	At       int64              `cbor:"4,keyasint"` // 本机收到的时间
}

func capList(in [][]byte) [][]byte {
	if len(in) > maxDirectory {
		return in[:maxDirectory]
	}
	return in
}

func capPresence(in []control.Presence) []control.Presence {
	if len(in) > maxDirectory {
		return in[:maxDirectory]
	}
	return in
}

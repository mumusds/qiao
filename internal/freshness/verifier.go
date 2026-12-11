package freshness

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/mumusds/qiao/internal/core"
)

var (
	ErrWrongGeneration = errors.New("freshness: 网络信任世代不符")
	ErrWrongScope      = errors.New("freshness: 证明不适用于本端点")
	ErrNotYetValid     = errors.New("freshness: 证明的签发时间在未来")
	ErrExpired         = errors.New("freshness: 证明或内容已过期")
	ErrLifetime        = errors.New("freshness: 证明有效期超过本机允许的上限")
	ErrMismatch        = errors.New("freshness: 内容对象与证明绑定的版本或摘要不符")
	ErrInconsistent    = errors.New("freshness: 策略与成员版本互不匹配")
	ErrRollback        = errors.New("freshness: 低于已见过的权威版本")
	ErrEquivocation    = errors.New("freshness: 同一版本出现不同内容")
	ErrQuarantined     = errors.New("freshness: 已因同版本不同内容进入隔离，需人工处理")
)

// 默认值取规格 POL-05 的建议值；可由配置调短，见 docs/dev/10。
const (
	DefaultMaxProofLifetime = 15 * time.Minute
	DefaultClockSkew        = 30 * time.Second
)

// Bundle 是端点一次收到的整组签名对象的原始字节。缺任何一份都不接受（POL-07）。
type Bundle struct {
	Proof, Policy, Membership, Revocation []byte
}

// ViewProof 是签名器为一台设备签出的一份证明，与它绑定的那台设备的策略视图（ADR 0026）。
// 成员快照与撤销状态与全网的那一组相同。
type ViewProof struct {
	DeviceID      string
	Proof, Policy []byte
}

// Mark 是对一份内容已见到的最高版本及其摘要。
type Mark struct {
	Version uint64
	Digest  [32]byte
}

// HighWater 是端点须持久保存的已见高水位。重启后原样载入，不得清零。
type HighWater struct {
	Sequence                       uint64
	ProofDigest                    [32]byte
	Policy, Membership, Revocation Mark
	Quarantined                    bool
}

// State 是一次成功校验的结果：已验签、整组匹配、当前有效的状态。
// 端点模式下 View 是本机的策略视图，Policy 是由它换算的规则与版本（不是签名对象）；
// 全网模式下 View 为 nil，Policy 是全量策略。
type State struct {
	Proof      core.FreshnessProof
	Policy     core.PolicySnapshot
	View       *core.PolicyView
	Membership core.MembershipSnapshot
	Revocation core.RevocationState
	ValidUntil time.Time // 到此时刻后必须停止依据本状态放行
}

// Config 是端点侧校验所需的本地配置。
type Config struct {
	NetworkID  string
	Generation uint64
	// DeviceID 是本端点：只接受适用于它的证明与它的策略视图（ADR 0026）。
	// 写 "*" 是全网模式（网关）：只接受全网证明与全量策略。
	DeviceID         string
	Keys             core.KeyResolver
	Now              func() time.Time
	MaxProofLifetime time.Duration
	ClockSkew        time.Duration
	// Memo 可选：网关核对一组状态时，各台设备的成员快照、撤销状态是同样的字节，只验一次（见 Memo）。
	Memo *Memo
}

// Memo 记下一批核对里已经验过签、解过码的内容对象（策略、视图、成员、撤销；不含证明）。
// 同样的字节在同一个网络编号、同一组公钥下验签与解码的结果必然相同，所以只验一次不放宽任何检查；
// 版本、摘要、世代、到期与高水位的核对每次照做。只在一次调用里用（例如网关的 PushState），
// 共用它的各个校验器须配同一个网络编号与公钥；不跨批保留，不能并发使用。
type Memo struct {
	m map[memoKey]core.Payload
}

type memoKey struct {
	digest [32]byte
	typ    reflect.Type
}

// NewMemo 返回一个空的 Memo。
func NewMemo() *Memo { return &Memo{m: map[memoKey]core.Payload{}} }

// verify 等同 core.Verify；有 Memo 时，同样的字节、同样的类型第二次起直接给出第一次的结果（浅拷贝，调用方只读）。
func (c *Config) verify(raw []byte, out core.Payload) error {
	if c.Memo == nil {
		return core.Verify(raw, c.NetworkID, c.Keys, out)
	}
	k := memoKey{core.Digest(raw), reflect.TypeOf(out)}
	if v, ok := c.Memo.m[k]; ok {
		reflect.ValueOf(out).Elem().Set(reflect.ValueOf(v).Elem())
		return nil
	}
	if err := core.Verify(raw, c.NetworkID, c.Keys, out); err != nil {
		return err
	}
	cp := reflect.New(k.typ.Elem())
	cp.Elem().Set(reflect.ValueOf(out).Elem())
	c.Memo.m[k] = cp.Interface().(core.Payload)
	return nil
}

// Verifier 是端点侧的状态证明校验器。
type Verifier struct {
	cfg Config
	mu  sync.Mutex
	hw  HighWater
}

// NewVerifier 用已持久化的高水位创建校验器。首次入网时传零值。
func NewVerifier(cfg Config, saved HighWater) (*Verifier, error) {
	if cfg.NetworkID == "" || cfg.DeviceID == "" || cfg.Keys == nil {
		return nil, errors.New("freshness: 配置不完整")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxProofLifetime <= 0 || cfg.MaxProofLifetime > DefaultMaxProofLifetime {
		cfg.MaxProofLifetime = DefaultMaxProofLifetime // 只可调短
	}
	if cfg.ClockSkew <= 0 || cfg.ClockSkew > DefaultClockSkew {
		cfg.ClockSkew = DefaultClockSkew
	}
	return &Verifier{cfg: cfg, hw: saved}, nil
}

// HighWater 返回当前高水位，供调用方在使用新状态之前落盘。
func (v *Verifier) HighWater() HighWater {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.hw
}

// Accept 校验一整组对象。成功时推进高水位并返回可用状态；任何失败都不改变高水位，
// 只有检测到同版本不同内容时会置隔离标志。
func (v *Verifier) Accept(b Bundle) (*State, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.hw.Quarantined {
		return nil, ErrQuarantined
	}
	c := v.cfg
	st := &State{}

	// 1. 先验证明本身。
	if err := core.Verify(b.Proof, c.NetworkID, c.Keys, &st.Proof); err != nil {
		return nil, fmt.Errorf("状态证明: %w", err)
	}
	p := st.Proof
	if p.Generation != c.Generation {
		return nil, ErrWrongGeneration
	}
	if p.Scope != c.DeviceID {
		return nil, ErrWrongScope
	}
	now := c.Now()
	issued, expires := time.Unix(p.IssuedAt, 0), time.Unix(p.ExpiresAt, 0)
	if issued.After(now.Add(c.ClockSkew)) {
		return nil, ErrNotYetValid
	}
	if !now.Before(expires) {
		return nil, ErrExpired
	}
	if !expires.After(issued) || expires.Sub(issued) > c.MaxProofLifetime {
		return nil, ErrLifetime
	}

	// 2. 逐份验内容对象，并核对它就是证明所绑定的那一份。
	type item struct {
		name string
		raw  []byte
		out  core.Payload
		hdr  *core.StateHeader
		ref  core.ContentRef
		seen *Mark
	}
	full := c.DeviceID == core.AnyDevice
	pol := item{"策略", b.Policy, &st.Policy, &st.Policy.StateHeader, p.Policy, &v.hw.Policy}
	if !full {
		st.View = &core.PolicyView{}
		pol = item{"策略视图", b.Policy, st.View, &st.View.StateHeader, p.Policy, &v.hw.Policy}
	}
	items := []item{
		pol,
		{"成员", b.Membership, &st.Membership, &st.Membership.StateHeader, p.Membership, &v.hw.Membership},
		{"撤销", b.Revocation, &st.Revocation, &st.Revocation.StateHeader, p.Revocation, &v.hw.Revocation},
	}
	digests := make([][32]byte, len(items))
	for i, it := range items {
		if len(it.raw) == 0 {
			return nil, fmt.Errorf("%w: 缺少%s对象", ErrMismatch, it.name)
		}
		if err := c.verify(it.raw, it.out); err != nil {
			return nil, fmt.Errorf("%s对象: %w", it.name, err)
		}
		d := core.Digest(it.raw)
		digests[i] = d
		if it.hdr.Version != it.ref.Version || !bytes.Equal(d[:], it.ref.Digest) {
			return nil, fmt.Errorf("%w: %s", ErrMismatch, it.name)
		}
		if it.hdr.Generation != c.Generation {
			return nil, fmt.Errorf("%s对象: %w", it.name, ErrWrongGeneration)
		}
		if it.hdr.ExpiresAt != 0 && !now.Before(time.Unix(it.hdr.ExpiresAt, 0)) {
			return nil, fmt.Errorf("%s对象: %w", it.name, ErrExpired)
		}
	}
	if !full {
		if st.View.DeviceID != c.DeviceID {
			return nil, fmt.Errorf("%w: 策略视图适用于另一台设备", ErrWrongScope)
		}
		st.Policy = st.View.Snapshot()
	}
	if st.Policy.MembershipVersion != st.Membership.Version {
		return nil, ErrInconsistent
	}

	// 3. 与已见高水位比较。同版本不同内容先于回退判定：它说明签名方出了两份，须隔离告警。
	pd := core.Digest(b.Proof)
	if p.Sequence == v.hw.Sequence && v.hw.Sequence != 0 && contentOf(p) != contentOfHW(v.hw) {
		v.hw.Quarantined = true
		return nil, fmt.Errorf("%w: 提交序号 %d", ErrEquivocation, p.Sequence)
	}
	for i, it := range items {
		if it.hdr.Version == it.seen.Version && it.seen.Version != 0 && digests[i] != it.seen.Digest {
			v.hw.Quarantined = true
			return nil, fmt.Errorf("%w: %s版本 %d", ErrEquivocation, it.name, it.hdr.Version)
		}
	}
	if p.Sequence < v.hw.Sequence {
		return nil, fmt.Errorf("%w: 提交序号 %d < %d", ErrRollback, p.Sequence, v.hw.Sequence)
	}
	for _, it := range items {
		if it.hdr.Version < it.seen.Version {
			return nil, fmt.Errorf("%w: %s版本 %d < %d", ErrRollback, it.name, it.hdr.Version, it.seen.Version)
		}
	}

	// 4. 全部通过，推进高水位。
	v.hw.Sequence, v.hw.ProofDigest = p.Sequence, pd
	for i, it := range items {
		*it.seen = Mark{Version: it.hdr.Version, Digest: digests[i]}
	}
	st.ValidUntil = expires
	return st, nil
}

type contentKey struct {
	pv, mv, rv uint64
	pd, md, rd [32]byte
}

func contentOf(p core.FreshnessProof) contentKey {
	k := contentKey{pv: p.Policy.Version, mv: p.Membership.Version, rv: p.Revocation.Version}
	copy(k.pd[:], p.Policy.Digest)
	copy(k.md[:], p.Membership.Digest)
	copy(k.rd[:], p.Revocation.Digest)
	return k
}

func contentOfHW(h HighWater) contentKey {
	return contentKey{h.Policy.Version, h.Membership.Version, h.Revocation.Version, h.Policy.Digest, h.Membership.Digest, h.Revocation.Digest}
}

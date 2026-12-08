package freshness

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mumusds/qiao/internal/core"
)

var (
	ErrNothingCommitted = errors.New("freshness: 尚未提交任何状态，不能签发证明")
	ErrBrokenChain      = errors.New("freshness: 新版本没有接在已提交版本之后")
)

// Authority 是状态签名器（POL-05、POL-07）。它只对自己已验签并提交的状态签发证明：
// 没有“对给定摘要签名”的接口，控制了网关的人无法让它为任意内容背书。
// 它必须运行在非网关的可信主机上（docs/dev/10）。
type Authority struct {
	network    string
	generation uint64
	signer     core.Signer
	keys       core.KeyResolver
	now        func() time.Time
	maxLife    time.Duration

	mu        sync.Mutex
	seq       uint64
	committed bool
	policy    committedObj
	member    committedObj
	revoke    committedObj
}

type committedObj struct {
	version uint64
	digest  [32]byte
}

// NewAuthority 创建签名器。signer 必须是 freshness 用途的密钥。
func NewAuthority(network string, generation uint64, signer core.Signer, keys core.KeyResolver, now func() time.Time, maxLife time.Duration) (*Authority, error) {
	if signer == nil || signer.Purpose() != core.PurposeFreshness {
		return nil, errors.New("freshness: 签名器需要 freshness 用途的密钥")
	}
	if network == "" || keys == nil {
		return nil, errors.New("freshness: 配置不完整")
	}
	if now == nil {
		now = time.Now
	}
	if maxLife <= 0 || maxLife > DefaultMaxProofLifetime {
		maxLife = DefaultMaxProofLifetime
	}
	return &Authority{network: network, generation: generation, signer: signer, keys: keys, now: now, maxLife: maxLife}, nil
}

// Commit 独立核验一组内容对象并把它们记为当前权威状态。
// 每份对象须验签通过、世代相符、版本不低于已提交版本；版本相同时内容必须相同；
// 版本升高时 ParentDigest 必须指向已提交的那一份。
func (a *Authority) Commit(policyRaw, memberRaw, revokeRaw []byte) error {
	var (
		pol core.PolicySnapshot
		mem core.MembershipSnapshot
		rev core.RevocationState
	)
	type item struct {
		name string
		raw  []byte
		out  core.Payload
		hdr  *core.StateHeader
		cur  *committedObj
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	items := []item{
		{"策略", policyRaw, &pol, &pol.StateHeader, &a.policy},
		{"成员", memberRaw, &mem, &mem.StateHeader, &a.member},
		{"撤销", revokeRaw, &rev, &rev.StateHeader, &a.revoke},
	}
	next := make([]committedObj, len(items))
	changed := false
	for i, it := range items {
		if err := core.Verify(it.raw, a.network, a.keys, it.out); err != nil {
			return fmt.Errorf("%s对象: %w", it.name, err)
		}
		if it.hdr.Generation != a.generation {
			return fmt.Errorf("%s对象: %w", it.name, ErrWrongGeneration)
		}
		if it.hdr.Version == 0 {
			return fmt.Errorf("%s对象: 版本号不能为 0", it.name)
		}
		d := core.Digest(it.raw)
		switch {
		case it.hdr.Version < it.cur.version:
			return fmt.Errorf("%w: %s版本 %d < %d", ErrRollback, it.name, it.hdr.Version, it.cur.version)
		case it.hdr.Version == it.cur.version:
			if d != it.cur.digest {
				return fmt.Errorf("%w: %s版本 %d", ErrEquivocation, it.name, it.hdr.Version)
			}
		default:
			if a.committed && !bytes.Equal(it.hdr.ParentDigest, it.cur.digest[:]) {
				return fmt.Errorf("%w: %s版本 %d", ErrBrokenChain, it.name, it.hdr.Version)
			}
			changed = true
		}
		next[i] = committedObj{version: it.hdr.Version, digest: d}
	}
	if pol.MembershipVersion != mem.Version {
		return ErrInconsistent
	}
	if !changed && a.committed {
		return nil
	}
	a.policy, a.member, a.revoke = next[0], next[1], next[2]
	a.seq++
	a.committed = true
	return nil
}

// Issue 为已提交的当前状态签发一份证明。scope 是端点的 DeviceID，或 "*"。
// 有效期取 lifetime 与上限中较短者。
func (a *Authority) Issue(scope string, lifetime time.Duration) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.committed {
		return nil, ErrNothingCommitted
	}
	if scope == "" {
		return nil, ErrWrongScope
	}
	if lifetime <= 0 || lifetime > a.maxLife {
		lifetime = a.maxLife
	}
	now := a.now()
	ref := func(c committedObj) core.ContentRef {
		return core.ContentRef{Version: c.version, Digest: bytes.Clone(c.digest[:])}
	}
	return core.Sign(a.signer, core.FreshnessProof{
		NetworkID: a.network, Generation: a.generation, Sequence: a.seq, Scope: scope,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(lifetime).Unix(),
		Policy: ref(a.policy), Membership: ref(a.member), Revocation: ref(a.revoke),
	})
}

// Sequence 返回当前提交序号。
func (a *Authority) Sequence() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seq
}

// Saved 是签名器须持久保存的状态：提交序号与已提交内容的版本和摘要。
// 重启后原样恢复；序号不得回退，否则端点会把新证明当作回退拒绝。
type Saved struct {
	Sequence  uint64    `cbor:"1,keyasint"`
	Committed bool      `cbor:"2,keyasint"`
	Versions  [3]uint64 `cbor:"3,keyasint"` // 策略、成员、撤销
	Digests   [3][]byte `cbor:"4,keyasint"`
}

// Saved 导出当前状态。调用方须在 Commit 成功之后、Issue 之前把它落盘。
func (a *Authority) Saved() Saved {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := Saved{Sequence: a.seq, Committed: a.committed}
	for i, o := range []committedObj{a.policy, a.member, a.revoke} {
		s.Versions[i] = o.version
		s.Digests[i] = append([]byte(nil), o.digest[:]...)
	}
	return s
}

// Restore 载入上次保存的状态。只能在尚未提交任何内容的签名器上调用。
func (a *Authority) Restore(s Saved) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.committed || a.seq != 0 {
		return errors.New("freshness: 只能在全新的签名器上恢复状态")
	}
	objs := []*committedObj{&a.policy, &a.member, &a.revoke}
	for i, o := range objs {
		if s.Committed && len(s.Digests[i]) != 32 {
			return errors.New("freshness: 保存的签名器状态损坏")
		}
		o.version = s.Versions[i]
		copy(o.digest[:], s.Digests[i])
	}
	a.seq, a.committed = s.Sequence, s.Committed
	return nil
}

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
	ErrViewMismatch     = errors.New("freshness: 策略视图与已提交的全量策略不符")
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
	// 已提交策略的内容与原文：按设备签证明前，据此重算每份视图并逐字节比较（ADR 0026）。
	// 不落盘；重启后下一次 Commit 时填上，此前 IssueView 拒签。
	polDoc *core.PolicySnapshot
	polRaw []byte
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
	a.polDoc, a.polRaw = &pol, bytes.Clone(policyRaw)
	if !changed && a.committed {
		return nil
	}
	a.policy, a.member, a.revoke = next[0], next[1], next[2]
	a.seq++
	a.committed = true
	return nil
}

// Issue 为已提交的当前状态签发一份全网证明（适用范围 "*"），绑定全量策略。
// 只给网关、最新提交记录与检查点用；端点只接受按设备签发的证明（IssueView）。
// 有效期取 lifetime 与上限中较短者。
func (a *Authority) Issue(lifetime time.Duration) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.committed {
		return nil, ErrNothingCommitted
	}
	return a.issue(core.AnyDevice, ref(a.policy), lifetime)
}

// IssueView 为一台设备签发证明，绑定这台设备的策略视图（POL-07、ADR 0026）。
// 视图须由策略密钥签署，并与按已提交的全量策略重算的结果逐字节相同；否则拒签。
// 签名器不签视图本身：它只核对、只为已提交的内容背书。
func (a *Authority) IssueView(device string, viewRaw []byte, lifetime time.Duration) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.committed || a.polDoc == nil {
		return nil, ErrNothingCommitted
	}
	if device == "" || device == core.AnyDevice {
		return nil, ErrWrongScope
	}
	var v core.PolicyView
	if err := core.Verify(viewRaw, a.network, a.keys, &v); err != nil {
		return nil, fmt.Errorf("策略视图: %w", err)
	}
	if v.DeviceID != device || !core.SameView(&v, a.polDoc, a.polRaw, device) {
		return nil, fmt.Errorf("%w: %s", ErrViewMismatch, device)
	}
	return a.issue(device, core.ContentRef{Version: v.Version, Digest: digestOf(viewRaw)}, lifetime)
}

func (a *Authority) issue(scope string, policy core.ContentRef, lifetime time.Duration) ([]byte, error) {
	if lifetime <= 0 || lifetime > a.maxLife {
		lifetime = a.maxLife
	}
	now := a.now()
	return core.Sign(a.signer, core.FreshnessProof{
		NetworkID: a.network, Generation: a.generation, Sequence: a.seq, Scope: scope,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(lifetime).Unix(),
		Policy: policy, Membership: ref(a.member), Revocation: ref(a.revoke),
	})
}

func ref(c committedObj) core.ContentRef {
	return core.ContentRef{Version: c.version, Digest: bytes.Clone(c.digest[:])}
}

func digestOf(raw []byte) []byte {
	d := core.Digest(raw)
	return d[:]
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

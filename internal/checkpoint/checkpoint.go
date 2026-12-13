// Package checkpoint 是独立检查点（AUD-03、GW-05、T10；ADR 0020）。
//
// 同一格式也用作签发端核对的证据：网关的状态导出、端点的 qiaoctl export-state 都写成这种文件，只是没有审计链头。
//
// 状态签名器每天把一份检查点写到另一台自控设备（--checkpoint-dir）。检查点里全是已有的签名对象，
// 不新增任何密钥：签名器签的状态证明与三份内容对象、签发密钥签的设备绑定、各设备日志密钥签的
// 每条审计链最新一批。网关从备份恢复后，用它核对：状态有没有落后、审计链在检查点之前有没有缺口或被改动。
//
// 检查点证明历史是否被改动；要还原丢失的细节，须依靠端点留存或完整备份（规格 AUD-03）。
package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/core"
)

// DefaultEvery、DefaultKeep 是写检查点的周期与保留份数（AUD-03“每日至少一次”）。见 docs/dev/10。
const (
	DefaultEvery = 24 * time.Hour
	DefaultKeep  = 30
	// MaxSize 是一份检查点文件的上限。
	MaxSize = 64 << 20
)

// 文件的种类（File.Kind）。
const (
	KindCheckpoint = ""         // 每日的独立检查点（带各审计链的链头）
	KindLatest     = "latest"   // 状态签名器每次提交新状态时写的最新提交记录（LatestName）
	KindGateway    = "gateway"  // 网关导出的当前状态与全部登记
	KindEndpoint   = "endpoint" // 端点导出的本机所见（qiaoctl export-state）
)

// LatestName 是最新提交记录在检查点目录里的文件名。
const LatestName = "latest.json"

// File 是检查点文件的内容（JSON，原文按 base64）。
type File struct {
	Version    int      `json:"version"`
	Kind       string   `json:"kind,omitempty"`
	Recovering bool     `json:"recovering,omitempty"` // 网关导出时网关正处于恢复模式：它手里的不是最新状态
	NetworkID  string   `json:"network_id"`
	Generation uint64   `json:"generation"`
	CreatedAt  int64    `json:"created_at"`
	Proof      []byte   `json:"proof"`
	Policy     []byte   `json:"policy"`
	Membership []byte   `json:"membership"`
	Revocation []byte   `json:"revocation"`
	Bindings   [][]byte `json:"bindings"`    // 设备绑定（签发密钥签署），据此验批次签名；签发端核对时也据此重建登记簿
	AuditHeads [][]byte `json:"audit_heads"` // 每条审计链最新一批的原文（设备的日志密钥签署）
	// 以下两项只供签发端核对（qiao-admin reconcile）：隧道证书（PEM，与绑定里的证书指纹配对）与显示名对象。
	Certs []string `json:"certs,omitempty"`
	Names [][]byte `json:"names,omitempty"`
}

// Head 是检查点记下的一条审计链的链头。
type Head struct {
	DeviceID string
	QueueID  string
	BatchSeq uint64
	Digest   [32]byte
	IssuedAt int64
}

// Verified 是验过签的检查点。
type Verified struct {
	CreatedAt  time.Time
	Proof      core.FreshnessProof
	Revocation core.RevocationState
	Heads      []Head
}

var ErrInvalid = errors.New("checkpoint: 检查点验证不过")

// Verify 逐份验签：证明与三份内容对象互相匹配（不看有效期：检查点本来就是旧的）、绑定由签发密钥签署、
// 每个链头由所属设备绑定里的日志密钥签署。任何一份验不过，整份不用。
func Verify(f *File, trust *core.TrustBundle) (*Verified, error) {
	if f.Version != 1 || f.NetworkID != trust.NetworkID || f.Generation != trust.Generation {
		return nil, fmt.Errorf("%w: 版本、网络或信任世代不符", ErrInvalid)
	}
	v := &Verified{CreatedAt: time.Unix(f.CreatedAt, 0)}
	b, err := VerifyBundle(trust, f.Proof, f.Policy, f.Membership, f.Revocation)
	if err != nil {
		return nil, err
	}
	v.Proof, v.Revocation = b.Proof, b.Revocation
	audit := map[string]core.DeviceBinding{} // 日志公钥的密钥 ID → 绑定
	for _, raw := range f.Bindings {
		var b core.DeviceBinding
		if err := core.Verify(raw, trust.NetworkID, trust.Resolver(), &b); err != nil {
			return nil, fmt.Errorf("%w: 设备绑定: %v", ErrInvalid, err)
		}
		audit[string(core.KeyID(core.PurposeDeviceAudit, b.AuditPublicKey))] = b
	}
	var owner core.DeviceBinding
	resolver := func(id []byte) (core.TrustedKey, bool) {
		b, ok := audit[string(id)]
		owner = b
		return core.TrustedKey{Public: b.AuditPublicKey, Purpose: core.PurposeDeviceAudit}, ok
	}
	for _, raw := range f.AuditHeads {
		var b core.AuditBatch
		if err := core.Verify(raw, trust.NetworkID, resolver, &b); err != nil {
			return nil, fmt.Errorf("%w: 审计批次: %v", ErrInvalid, err)
		}
		if b.DeviceID != owner.DeviceID || b.Generation != trust.Generation || b.Validate() != nil {
			return nil, fmt.Errorf("%w: 审计批次不属于签它的设备", ErrInvalid)
		}
		v.Heads = append(v.Heads, Head{DeviceID: b.DeviceID, QueueID: b.QueueID, BatchSeq: b.BatchSeq, Digest: sha256.Sum256(raw), IssuedAt: b.IssuedAt})
	}
	sort.Slice(v.Heads, func(i, j int) bool {
		if v.Heads[i].DeviceID != v.Heads[j].DeviceID {
			return v.Heads[i].DeviceID < v.Heads[j].DeviceID
		}
		return v.Heads[i].QueueID < v.Heads[j].QueueID
	})
	return v, nil
}

// Bundle 是验过签、互相匹配的一组状态对象。
type Bundle struct {
	Proof      core.FreshnessProof
	Policy     core.PolicySnapshot // 全网证据是全量策略；端点证据是由视图换算的规则与版本
	Membership core.MembershipSnapshot
	Revocation core.RevocationState
	View       *core.PolicyView // 端点证据（证明适用于单台设备）时是它的策略视图；全网证据为 nil
	// PolicyBasis 是全量策略原文的摘要：全网证据取策略原文的摘要，端点证据取视图里写的 PolicyDigest。
	// 同一提交序号的证据据此比较，不论适用范围。
	PolicyBasis [32]byte
}

// VerifyBundle 验一组状态对象：证明由状态签名密钥签署，三份内容对象由策略密钥签署且正是证明绑定的那几份，
// 策略绑定的成员版本与成员快照一致。不看有效期：核对用的证据本来就是旧的。
// 证明适用于 "*" 时策略须是全量策略；适用于单台设备时须是这台设备的策略视图（ADR 0026）。
func VerifyBundle(trust *core.TrustBundle, proof, policy, membership, revocation []byte) (*Bundle, error) {
	b := &Bundle{}
	if err := core.Verify(proof, trust.NetworkID, trust.Resolver(), &b.Proof); err != nil {
		return nil, fmt.Errorf("%w: 状态证明: %v", ErrInvalid, err)
	}
	if b.Proof.Generation != trust.Generation {
		return nil, fmt.Errorf("%w: 状态证明的信任世代", ErrInvalid)
	}
	var polOut core.Payload = &b.Policy
	polHdr := &b.Policy.StateHeader
	if b.Proof.Scope != core.AnyDevice {
		b.View = &core.PolicyView{}
		polOut, polHdr = b.View, &b.View.StateHeader
	}
	for _, it := range []struct {
		name string
		raw  []byte
		out  core.Payload
		hdr  *core.StateHeader
		ref  core.ContentRef
	}{
		{"策略", policy, polOut, polHdr, b.Proof.Policy},
		{"成员", membership, &b.Membership, &b.Membership.StateHeader, b.Proof.Membership},
		{"撤销", revocation, &b.Revocation, &b.Revocation.StateHeader, b.Proof.Revocation},
	} {
		if err := core.Verify(it.raw, trust.NetworkID, trust.Resolver(), it.out); err != nil {
			return nil, fmt.Errorf("%w: %s对象: %v", ErrInvalid, it.name, err)
		}
		d := core.Digest(it.raw)
		if it.hdr.Version != it.ref.Version || !bytes.Equal(d[:], it.ref.Digest) || it.hdr.Generation != trust.Generation {
			return nil, fmt.Errorf("%w: %s对象与证明不匹配", ErrInvalid, it.name)
		}
	}
	if b.View != nil {
		if b.View.DeviceID != b.Proof.Scope || len(b.View.PolicyDigest) != 32 {
			return nil, fmt.Errorf("%w: 策略视图与证明的适用设备不符", ErrInvalid)
		}
		b.Policy = b.View.Snapshot()
		copy(b.PolicyBasis[:], b.View.PolicyDigest)
	} else {
		b.PolicyBasis = core.Digest(policy)
	}
	if b.Policy.MembershipVersion != b.Membership.Version {
		return nil, fmt.Errorf("%w: 策略与成员版本不一致", ErrInvalid)
	}
	return b, nil
}

func readLimited(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > MaxSize {
		return nil, fmt.Errorf("checkpoint: %s 过大", path)
	}
	return os.ReadFile(path)
}

// Read 读出一份检查点文件。
func Read(path string) (*File, error) {
	data, err := readLimited(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("checkpoint: %s 无法解析: %w", path, err)
	}
	return &f, nil
}

const prefix, suffix = "checkpoint-", ".json"

// Write 把检查点写进 dir（不存在时建成 0700），文件名带时间；只保留最新的 keep 份。返回写入的路径。
func Write(dir string, f *File, keep int) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return "", err
	}
	name := prefix + time.Unix(f.CreatedAt, 0).UTC().Format("20060102T150405Z") + suffix
	p := filepath.Join(dir, name)
	if err := writeAtomic(p, data); err != nil {
		return "", err
	}
	if keep <= 0 {
		keep = DefaultKeep
	}
	all, _ := List(dir)
	for i := 0; i+keep < len(all); i++ {
		os.Remove(all[i])
	}
	return p, nil
}

// ErrAhead 表示独立盘上的最新提交记录比要写的这一组新，或同一序号而内容不同：本机登记簿可能是从旧备份恢复的。
var ErrAhead = errors.New("checkpoint: 最新提交记录比本机的状态新")

// BadSuffix 接在被搁置的最新提交记录的文件名后面。
const BadSuffix = ".bad"

// CheckLatest 对照 dir 下已有的最新提交记录：它比 p 新、或同一序号而内容不同时返回 ErrAhead，调用方不得覆盖它。
//
// 只有“没有这个文件”算没有记录。文件在而读不出（权限、I/O 错误、过大）时返回错误：不知道它记的是什么，
// 这一轮不得覆盖、不得发布。读得出但解析不了或验签不过的（文件损坏、别的网络或上一个信任世代留下的）
// 不能当证据：改名为 LatestName+BadSuffix 留着备查（只留最近一份），返回它的路径，调用方记日志后可以继续写新的。
func CheckLatest(dir string, trust *core.TrustBundle, p core.FreshnessProof) (setAside string, err error) {
	path := filepath.Join(dir, LatestName)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	data, err := readLimited(path)
	if err != nil {
		return "", fmt.Errorf("checkpoint: 最新提交记录读不出，不能确认本机状态不落后于它: %w", err)
	}
	var old File
	var b *Bundle
	if err = json.Unmarshal(data, &old); err == nil {
		b, err = VerifyBundle(trust, old.Proof, old.Policy, old.Membership, old.Revocation)
	}
	if err != nil {
		bad := path + BadSuffix
		if rerr := os.Rename(path, bad); rerr != nil {
			return "", fmt.Errorf("checkpoint: 最新提交记录验不过（%v），也挪不开: %w", err, rerr)
		}
		if serr := syncDir(dir); serr != nil {
			return "", serr
		}
		return bad, nil
	}
	same := func(x, y core.ContentRef) bool { return x.Version == y.Version && bytes.Equal(x.Digest, y.Digest) }
	o := b.Proof
	if o.Sequence > p.Sequence || (o.Sequence == p.Sequence && !(same(o.Policy, p.Policy) && same(o.Membership, p.Membership) && same(o.Revocation, p.Revocation))) {
		return "", fmt.Errorf("%w（记录是第 %d 组，本机是第 %d 组）", ErrAhead, o.Sequence, p.Sequence)
	}
	return "", nil
}

// WriteLatest 把最新提交记录原子地写成 dir 下的 LatestName（覆盖上一份）。调用前先用 CheckLatest 核对。
func WriteLatest(dir string, f *File) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, LatestName)
	if err := writeAtomic(p, data); err != nil {
		return "", err
	}
	return p, nil
}

// writeAtomic 写临时文件、fsync、改名、再 fsync 所在目录：返回 nil 时断电后也读得到新内容。
// 这些文件是防回退的证据，改名丢了就等于记录退回旧的一份。
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// List 按时间先后列出 dir 里的检查点文件。
func List(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if n := e.Name(); e.Type().IsRegular() && strings.HasPrefix(n, prefix) && strings.HasSuffix(n, suffix) {
			out = append(out, filepath.Join(dir, n))
		}
	}
	sort.Strings(out) // 文件名里的时间是固定宽度的 UTC
	return out, nil
}

// Latest 返回 dir 里最新一份检查点的时刻；没有时为零值。
func Latest(dir string) time.Time {
	all, err := List(dir)
	if err != nil || len(all) == 0 {
		return time.Time{}
	}
	n := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(all[len(all)-1]), prefix), suffix)
	t, err := time.Parse("20060102T150405Z", n)
	if err != nil {
		return time.Time{}
	}
	return t
}

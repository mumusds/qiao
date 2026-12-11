package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/recovery"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
)

// 可信管理端的本地状态：三把角色密钥、根证书、签发登记簿。它运行在非网关主机上。

var (
	ErrExists       = errors.New("admin: 该目录已初始化为另一个网段的网络")
	ErrFingerprint  = errors.New("admin: 操作者提供的指纹与申请中的公钥不符")
	ErrNotInit      = errors.New("admin: 该目录尚未初始化")
	ErrCandidateIP  = errors.New("admin: 候选地址不可分配")
	ErrAlreadyOther = errors.New("admin: 这把授权公钥已登记为另一台设备且已撤销")
	// ErrRecovering：签发端从备份恢复后处于恢复模式（ADR 0020）。它的登记簿可能落后于真实状态，
	// 在此期间签署、批准、撤销、续证、改名、发布与签发证明一律拒绝，直到 qiao-admin reconcile 核对完成。
	ErrRecovering = errors.New("admin: 签发端处于恢复模式，先运行 qiao-admin reconcile 核对")
)

// notRecovering 在恢复模式期间拒绝一切写操作。
func notRecovering(ctx context.Context, tx *sql.Tx) error {
	rec, err := recovery.Load(ctx, tx)
	if err != nil {
		return err
	}
	if rec.Active {
		return ErrRecovering
	}
	return nil
}

// Recovery 返回恢复模式的记录。
func (a *Admin) Recovery(ctx context.Context) (rec recovery.State, err error) {
	err = a.db.View(ctx, func(tx *sql.Tx) error {
		rec, err = recovery.Load(ctx, tx)
		return err
	})
	return
}

// 默认值见 docs/dev/10。
const (
	CALifetime          = 10 * 365 * 24 * time.Hour
	DefaultCertLifetime = 30 * 24 * time.Hour
	// MinCertLifetime 是设备证书有效期的下限：起点向前留 1 分钟容忍时钟偏差，更短的证书签出来就已过期或只剩几秒。
	MinCertLifetime = 2 * time.Minute
)

const (
	fileTrust     = "trust.json"
	fileIssuer    = "issuer.key"
	filePolicy    = "policy.key"
	fileFreshness = "freshness.key"
	fileDB        = "admin.db"
)

var migrations = []store.Migration{{Version: 1, SQL: `
create table devices(
  device_id   text primary key,
  auth_key    blob not null unique,
  virtual_ip  text not null,
  name        text not null,
  state       text not null check(state in ('active','revoked')),
  binding     blob not null,
  cert_pem    text not null,
  created_at  integer not null,
  revoked_at  integer
) strict;
-- 同一网络同一地址至多一台活跃设备（ID-01、T04）。检查与写入在同一事务内，这个索引兜底。
create unique index devices_active_ip on devices(virtual_ip) where state = 'active';
-- 出现过的全部公钥，永不删除：撤销的设备不能带着旧密钥回来，一把密钥不能属于两台设备或两种用途。
create table used_keys(pubkey blob primary key, device_id text not null) strict;
`}, {Version: 2, SQL: migrationsV2}, {Version: 3, SQL: migrationsV3}, {Version: 4, SQL: `
-- 显示名对象（core.DeviceName，签发密钥签署）。早先登记的设备在下次批准重试或改名时补签。
alter table devices add column name_obj blob;
`}, {Version: 5, SQL: migrationsV5}, {Version: 6, SQL: recovery.Migration}, {Version: 7, SQL: migrationReplace}, {Version: 8, SQL: migrationViews}}

// Admin 是打开后的可信管理端。
type Admin struct {
	Trust  *core.TrustBundle
	issuer *keystore.Key
	policy *keystore.Key
	db     *store.DB
	now    func() time.Time
	// CertLifetime 是签发的设备证书有效期，在 MinCertLifetime 与 nebcert.MaxDeviceCertLifetime 之间；为 0 时取默认值。
	CertLifetime time.Duration
	// DefaultOpen：这个网络从未签过策略时，首次签状态签入默认规则“任意设备之间都可以申请”（ADR 0016）。
	// 放不放行仍由目的设备的所有者决定。取自状态目录里的 default-policy 文件；没有该文件时为真。
	DefaultOpen bool
}

const fileDefaultPolicy = "default-policy"

// SetDefaultPolicy 记下这个网络的默认策略：open 或 closed。它只在从未签过策略时起作用。
func SetDefaultPolicy(dir, v string) error {
	if v != "open" && v != "closed" {
		return fmt.Errorf("admin: default-policy 须为 open 或 closed")
	}
	return writeFileAtomic(filepath.Join(dir, fileDefaultPolicy), []byte(v+"\n"), 0o644)
}

// HasDefaultPolicy 报告是否已经记过默认策略。
func HasDefaultPolicy(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, fileDefaultPolicy))
	return err == nil
}

// Init 创建一个新网络：生成三把角色密钥与根证书，写出信任根。
// 可重入：目录里已有同一网段的网络时原样返回它的信任根，不重新生成任何密钥。
func Init(ctx context.Context, dir string, overlay netip.Prefix, secret []byte, kdf keystore.KDFParams, now func() time.Time) (*core.TrustBundle, error) {
	if now == nil {
		now = time.Now
	}
	if data, err := os.ReadFile(filepath.Join(dir, fileTrust)); err == nil {
		t, err := core.ParseTrustBundle(data)
		if err != nil {
			return nil, err
		}
		if t.Overlay != overlay.String() {
			return nil, fmt.Errorf("%w: 已有 %s，本次要求 %s。更换网段需要新建网络并让设备重新入网", ErrExists, t.Overlay, overlay)
		}
		return t, nil
	}
	if _, err := preflight.ParseOverlay(overlay.String()); err != nil {
		return nil, err
	}
	idRaw := make([]byte, 8)
	if _, err := rand.Read(idRaw); err != nil {
		return nil, err
	}
	return create(dir, &core.TrustBundle{NetworkID: "net-" + hex.EncodeToString(idRaw), Generation: 1, Overlay: overlay.String()}, nil, secret, kdf, now)
}

// ErrSameDir：新世代必须建在另一个目录里，旧目录留作记录。
var ErrSameDir = errors.New("admin: 新世代须建在另一个目录（--dir），旧世代的目录（--from）不改动")

// InitNext 为 from 里的网络建立下一个信任世代（ADR 0022 第 2 条）：网络编号与网段不变，世代加一，
// 三把角色密钥与根证书全部重新生成；登记簿、策略、签名器状态从空开始，只带过去默认策略。
// 旧目录只读不改。可重入：dir 里已是这个网络的下一世代时原样返回。返回旧、新两份信任根。
func InitNext(ctx context.Context, from, dir string, secret []byte, kdf keystore.KDFParams, now func() time.Time) (prev, next *core.TrustBundle, err error) {
	if now == nil {
		now = time.Now
	}
	data, err := os.ReadFile(filepath.Join(from, fileTrust))
	if err != nil {
		return nil, nil, fmt.Errorf("读不到旧世代的信任根：%w", err)
	}
	if prev, err = core.ParseTrustBundle(data); err != nil {
		return nil, nil, err
	}
	if fi, err := os.Stat(from); err == nil {
		if di, err := os.Stat(dir); err == nil && os.SameFile(fi, di) {
			return nil, nil, ErrSameDir
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, fileTrust)); err == nil {
		t, err := core.ParseTrustBundle(data)
		if err != nil {
			return nil, nil, err
		}
		if t.NetworkID != prev.NetworkID || t.Generation != prev.Generation+1 || t.Overlay != prev.Overlay {
			return nil, nil, fmt.Errorf("admin: %s 已初始化为网络 %s 第 %d 世代，不是 %s 第 %d 世代的下一世代", dir, t.NetworkID, t.Generation, prev.NetworkID, prev.Generation)
		}
		return prev, t, nil
	}
	next, err = create(dir, &core.TrustBundle{NetworkID: prev.NetworkID, Generation: prev.Generation + 1, Overlay: prev.Overlay}, prev, secret, kdf, now)
	if err != nil {
		return nil, nil, err
	}
	if !HasDefaultPolicy(dir) {
		v := "open"
		if raw, err := os.ReadFile(filepath.Join(from, fileDefaultPolicy)); err == nil {
			v = strings.TrimSpace(string(raw))
		}
		if err := SetDefaultPolicy(dir, v); err != nil {
			return nil, nil, err
		}
	}
	return prev, next, nil
}

// create 在 dir 里生成（或沿用上次中断留下的）三把角色密钥与根证书，最后写出信任根。
// prev 非空时，新密钥不得与上一世代的任何一把相同：轮换不能沿用旧密钥（比如误把旧目录的密钥文件拷了过来）。
func create(dir string, t *core.TrustBundle, prev *core.TrustBundle, secret []byte, kdf keystore.KDFParams, now func() time.Time) (*core.TrustBundle, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	overlay := t.Prefix()
	keys := map[string]core.Purpose{fileIssuer: core.PurposeIdentityIssue, filePolicy: core.PurposePolicy, fileFreshness: core.PurposeFreshness}
	made := map[core.Purpose]*keystore.Key{}
	for file, purpose := range keys {
		path := filepath.Join(dir, file)
		k, err := keystore.Load(path, secret, purpose) // 上次中断后留下的密钥继续用
		if errors.Is(err, os.ErrNotExist) {
			if k, err = keystore.Generate(purpose); err != nil {
				return nil, err
			}
			blob, err := keystore.Seal(k, secret, kdf)
			if err != nil {
				return nil, err
			}
			if err := keystore.Save(path, blob); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, fmt.Errorf("读取 %s: %w", file, err)
		}
		made[purpose] = k
	}
	issuer := made[core.PurposeIdentityIssue]
	start := now().Add(-time.Minute)
	ca, err := nebcert.NewCA(t.NetworkID, overlay, issuer.Public(), start, start.Add(CALifetime), issuer.Sign)
	if err != nil {
		return nil, err
	}
	caPEM, err := ca.MarshalPEM()
	if err != nil {
		return nil, err
	}
	t.IssuerKey, t.PolicyKey, t.FreshnessKey, t.CACertPEM = issuer.Public(), made[core.PurposePolicy].Public(), made[core.PurposeFreshness].Public(), string(caPEM)
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if prev != nil {
		for _, k := range [][]byte{t.IssuerKey, t.PolicyKey, t.FreshnessKey} {
			for _, o := range [][]byte{prev.IssuerKey, prev.PolicyKey, prev.FreshnessKey} {
				if bytes.Equal(k, o) {
					return nil, fmt.Errorf("admin: %s 里的角色密钥与上一世代相同；新世代须在空目录里生成新密钥", dir)
				}
			}
		}
	}
	data, _ := json.MarshalIndent(t, "", "  ")
	// 信任根最后写：它存在即表示初始化完成。
	if err := writeFileAtomic(filepath.Join(dir, fileTrust), data, 0o644); err != nil {
		return nil, err
	}
	return t, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	return os.Rename(tmp.Name(), path)
}

// Open 打开已初始化的管理端，解锁签发密钥。
func Open(ctx context.Context, dir string, secret []byte, now func() time.Time) (*Admin, error) {
	if now == nil {
		now = time.Now
	}
	data, err := os.ReadFile(filepath.Join(dir, fileTrust))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotInit
	}
	if err != nil {
		return nil, err
	}
	t, err := core.ParseTrustBundle(data)
	if err != nil {
		return nil, err
	}
	issuer, err := keystore.Load(filepath.Join(dir, fileIssuer), secret, core.PurposeIdentityIssue)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(issuer.Public(), t.IssuerKey) {
		return nil, fmt.Errorf("admin: 签发密钥文件与信任根不符")
	}
	db, err := store.Open(ctx, filepath.Join(dir, fileDB), migrations)
	if err != nil {
		return nil, err
	}
	policy, err := keystore.Load(filepath.Join(dir, filePolicy), secret, core.PurposePolicy)
	if err != nil {
		db.Close()
		return nil, err
	}
	if !bytes.Equal(policy.Public(), t.PolicyKey) {
		db.Close()
		return nil, fmt.Errorf("admin: 策略密钥文件与信任根不符")
	}
	open := true
	if v, err := os.ReadFile(filepath.Join(dir, fileDefaultPolicy)); err == nil && strings.TrimSpace(string(v)) != "open" {
		open = false // 写了别的值一律按 closed：默认拒绝
	}
	return &Admin{Trust: t, issuer: issuer, policy: policy, db: db, now: now, CertLifetime: DefaultCertLifetime, DefaultOpen: open}, nil
}

func (a *Admin) Close() error { return a.db.Close() }

// SignRequest 为一次对网关管理接口的调用签发凭据。
func (a *Admin) SignRequest(action string, body []byte) ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	d := core.Digest(body)
	return core.Sign(a.issuer, core.IssuerRequest{NetworkID: a.Trust.NetworkID, Action: action, Nonce: nonce, IssuedAt: a.now().Unix(), BodyDigest: d[:]})
}

// Review 是签发前展示给操作者核对的内容。它全部来自设备签名的申请原文，不取网关的转述。
type Review struct {
	Name        string
	CandidateIP string
	Fingerprint string // 授权公钥完整指纹：与设备屏幕上显示的值逐位核对
	Request     *core.EnrollmentRequest
}

// Inspect 验证申请原文的签名并给出待核对的内容。网关转来的名称、指纹一概不用。
func (a *Admin) Inspect(rawRequest []byte, candidateIP string) (*Review, error) {
	req, err := core.VerifyEnrollment(rawRequest, a.Trust.NetworkID)
	if err != nil {
		return nil, err
	}
	name, _, err := identity.NormalizeName(req.RequestedName)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(candidateIP)
	if err != nil || !preflight.Assignable(a.Trust.Prefix(), ip) {
		return nil, fmt.Errorf("%w: %q", ErrCandidateIP, candidateIP)
	}
	return &Review{Name: name, CandidateIP: ip.String(), Fingerprint: core.KeyFingerprint(req.AuthPublicKey), Request: req}, nil
}

// Issued 是一次签发的结果。
type Issued struct {
	DeviceID string
	Binding  []byte
	CertPEM  []byte
	Name     []byte // 签名的显示名对象
}

// signName 签一份显示名对象。
func (a *Admin) signName(deviceID, name string, version uint64) ([]byte, error) {
	return core.Sign(a.issuer, core.DeviceName{NetworkID: a.Trust.NetworkID, DeviceID: deviceID, Name: name, NameVersion: version, IssuedAt: a.now().Unix()})
}

// Approve 核对指纹后签发设备证书与设备绑定，并在登记簿里原子登记。
// expectFingerprint 是操作者从设备屏幕上带外读到的完整指纹；与申请里的公钥不符则拒绝
// （公钥被网关调包时就在这里失败，ID-01）。同一申请重复批准是幂等的。
func (a *Admin) Approve(ctx context.Context, rawRequest []byte, candidateIP, expectFingerprint string) (*Issued, error) {
	rv, err := a.Inspect(rawRequest, candidateIP)
	if err != nil {
		return nil, err
	}
	if !core.EqualFingerprint(rv.Fingerprint, expectFingerprint) {
		return nil, ErrFingerprint
	}
	var out *Issued
	err = a.db.Update(ctx, func(tx *sql.Tx) error {
		if err := notRecovering(ctx, tx); err != nil {
			return err
		}
		var fresh bool
		if out, fresh, err = a.approveTx(ctx, tx, rv); err != nil || !fresh {
			return err
		}
		_, _, err = a.signState(ctx, tx, nil) // 成员变了：同一事务里更新成员快照与策略
		return err
	})
	return out, err
}

// approveTx 是 Approve 在事务里的部分，不重签状态。fresh 为真表示这次新登记了一台设备；
// 同一授权公钥已登记且仍活跃时原样返回（幂等）。
func (a *Admin) approveTx(ctx context.Context, tx *sql.Tx, rv *Review) (out *Issued, fresh bool, err error) {
	req := rv.Request
	{
		var id, state, ip, certPEM, name string
		var binding, nameObj []byte
		err := tx.QueryRowContext(ctx, `select device_id, state, virtual_ip, binding, cert_pem, name, name_obj from devices where auth_key = ?`, req.AuthPublicKey).Scan(&id, &state, &ip, &binding, &certPEM, &name, &nameObj)
		if err == nil {
			if state != "active" {
				return nil, false, ErrAlreadyOther
			}
			if ip != rv.CandidateIP {
				return nil, false, fmt.Errorf("%w: 该设备已登记在 %s", identity.ErrIPInUse, ip)
			}
			if nameObj == nil { // 本功能之前登记的设备：补签初始名称
				if nameObj, err = a.signName(id, name, 1); err != nil {
					return nil, false, err
				}
				if _, err := tx.ExecContext(ctx, `update devices set name_obj = ? where device_id = ?`, nameObj, id); err != nil {
					return nil, false, err
				}
			}
			return &Issued{DeviceID: id, Binding: binding, CertPEM: []byte(certPEM), Name: nameObj}, false, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, false, err
		}
	}
	var holder string
	if err := tx.QueryRowContext(ctx, `select device_id from devices where virtual_ip = ? and state = 'active'`, rv.CandidateIP).Scan(&holder); err == nil {
		return nil, false, fmt.Errorf("%w: %s 由 %s 持有", identity.ErrIPInUse, rv.CandidateIP, holder)
	}
	for _, k := range [][]byte{req.TunnelPublicKey, req.AuthPublicKey, req.AuditPublicKey} {
		var owner string
		if err := tx.QueryRowContext(ctx, `select device_id from used_keys where pubkey = ?`, k).Scan(&owner); err == nil {
			return nil, false, fmt.Errorf("%w: 已登记于 %s", identity.ErrKeyReuse, owner)
		}
	}
	idRaw := make([]byte, 12)
	if _, err := rand.Read(idRaw); err != nil {
		return nil, false, err
	}
	deviceID := "dev-" + hex.EncodeToString(idRaw)
	now := a.now()
	b := core.DeviceBinding{NetworkID: a.Trust.NetworkID, DeviceID: deviceID, VirtualIP: rv.CandidateIP,
		TunnelPublicKey: req.TunnelPublicKey, AuthPublicKey: req.AuthPublicKey, AuditPublicKey: req.AuditPublicKey,
		BindingVersion: 1, NameVersion: 1}
	pem, err := a.issueCert(&b)
	if err != nil {
		return nil, false, err
	}
	if err := identity.CheckBinding(a.Trust.NetworkID, a.Trust.Prefix(), b); err != nil {
		return nil, false, err
	}
	raw, err := core.Sign(a.issuer, b)
	if err != nil {
		return nil, false, err
	}
	nameObj, err := a.signName(deviceID, rv.Name, b.NameVersion)
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.ExecContext(ctx, `insert into devices(device_id, auth_key, virtual_ip, name, state, binding, cert_pem, created_at, name_obj) values(?,?,?,?,'active',?,?,?,?)`,
		deviceID, req.AuthPublicKey, rv.CandidateIP, rv.Name, raw, string(pem), now.Unix(), nameObj); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "constraint") {
			return nil, false, fmt.Errorf("%w: %v", identity.ErrIPInUse, err)
		}
		return nil, false, err
	}
	for _, k := range [][]byte{req.TunnelPublicKey, req.AuthPublicKey, req.AuditPublicKey} {
		if _, err := tx.ExecContext(ctx, `insert into used_keys(pubkey, device_id) values(?,?)`, k, deviceID); err != nil {
			return nil, false, fmt.Errorf("%w: %v", identity.ErrKeyReuse, err)
		}
	}
	return &Issued{DeviceID: deviceID, Binding: raw, CertPEM: pem, Name: nameObj}, true, nil
}

// issueCert 为绑定 b 签一张隧道证书（设备编号、地址、隧道公钥取自 b），有效期从现在起算，
// 并把证书指纹与有效期填回 b。
func (a *Admin) issueCert(b *core.DeviceBinding) ([]byte, error) {
	life := a.CertLifetime
	if life <= 0 {
		life = DefaultCertLifetime
	}
	if life < MinCertLifetime || life > nebcert.MaxDeviceCertLifetime {
		return nil, fmt.Errorf("admin: 证书有效期 %s 不在 %s 与 %s 之间", life, MinCertLifetime, nebcert.MaxDeviceCertLifetime)
	}
	ca, err := nebcert.ParseCA([]byte(a.Trust.CACertPEM))
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(b.VirtualIP)
	if err != nil {
		return nil, err
	}
	start := a.now().Add(-time.Minute).Truncate(time.Second)
	c, err := nebcert.Issue(ca, a.issuer.Sign, nebcert.Request{DeviceID: b.DeviceID, VirtualIP: ip,
		TunnelPublicKey: b.TunnelPublicKey, NotBefore: start, NotAfter: start.Add(life)})
	if err != nil {
		return nil, err
	}
	pem, err := c.MarshalPEM()
	if err != nil {
		return nil, err
	}
	if b.CertFingerprint, err = c.Fingerprint(); err != nil {
		return nil, err
	}
	b.NotBefore, b.NotAfter = c.NotBefore().Unix(), c.NotAfter().Unix()
	return pem, nil
}

// Revoke 撤销一台活跃设备并释放地址。它的 device_id 与公钥留在已用集合里。
// 撤销状态、成员快照与策略在同一事务里重签；由状态签名器随下一份证明下发。
func (a *Admin) Revoke(ctx context.Context, deviceID string) error {
	return a.db.Update(ctx, func(tx *sql.Tx) error {
		if err := notRecovering(ctx, tx); err != nil {
			return err
		}
		if err := a.revokeTx(ctx, tx, deviceID); err != nil {
			return err
		}
		_, _, err := a.signState(ctx, tx, nil) // 同一事务里更新成员、撤销与策略
		return err
	})
}

// revokeTx 把一台活跃设备记为已撤销，不重签状态。
func (a *Admin) revokeTx(ctx context.Context, tx *sql.Tx, deviceID string) error {
	res, err := tx.ExecContext(ctx, `update devices set state='revoked', revoked_at=? where device_id=? and state='active'`, a.now().Unix(), deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrUnknownDevice
	}
	return nil
}

// Device 是登记簿里的一行。
type Device struct {
	DeviceID, VirtualIP, Name, State, Fingerprint string
	// NotAfter 是当前证书的截止时间；BindingVersion 每续证一次加一。取自登记簿里验过签的绑定。
	NotAfter       time.Time
	BindingVersion uint64
	// Replaces 是这台设备换掉的旧设备编号（qiao-admin replace），没有为空。只作记录。
	Replaces string
}

// Devices 列出登记簿。
func (a *Admin) Devices(ctx context.Context) ([]Device, error) {
	var out []Device
	err := a.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `select device_id, virtual_ip, name, state, auth_key, binding, coalesce(replaces, '') from devices order by created_at, device_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Device
			var key, raw []byte
			if err := rows.Scan(&d.DeviceID, &d.VirtualIP, &d.Name, &d.State, &key, &raw, &d.Replaces); err != nil {
				return err
			}
			d.Fingerprint = core.KeyFingerprint(key)
			var b core.DeviceBinding
			if core.Verify(raw, a.Trust.NetworkID, a.Trust.Resolver(), &b) == nil {
				d.NotAfter, d.BindingVersion = time.Unix(b.NotAfter, 0), b.BindingVersion
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

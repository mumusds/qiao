package enroll

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/preflight"
	"github.com/mumusds/qiao/internal/ratelimit"
	"github.com/mumusds/qiao/internal/store"
)

// 网关侧的入网登记（GW-01、ID-01）。网关在这里做三件事：
// 核验邀请、给出候选地址与名称判重、保存签发端送回并经验证的签发结果。
// 它不能批准任何设备：没有签发密钥，Issue 只接受能用信任根验过的对象。

var (
	ErrInviteInvalid = errors.New("enroll: 邀请码无效、已使用或已过期")
	ErrBadRequest    = errors.New("enroll: 入网申请不合规")
	ErrPoolFull      = errors.New("enroll: 组网网段已没有可分配的地址")
	ErrNotFound      = errors.New("enroll: 没有这条入网申请")
	ErrState         = errors.New("enroll: 申请当前状态不允许此操作")
	ErrAdminAuth     = errors.New("enroll: 管理请求凭据无效")
)

// NameTakenError 表示名称已被占用，并给出一个可用的候选（UX-01：不静默覆盖）。
type NameTakenError struct{ Name, Suggestion string }

func (e *NameTakenError) Error() string {
	return fmt.Sprintf("名称 %q 已被占用，可改用 %q", e.Name, e.Suggestion)
}

// 默认值见 docs/dev/10。
const (
	DefaultInviteTTL  = 24 * time.Hour
	MaxInviteTTL      = 7 * 24 * time.Hour
	MaxRequestAge     = 10 * time.Minute // 入网申请签署时间与网关时钟的最大偏差
	AdminRequestSkew  = 2 * time.Minute  // 管理请求凭据的有效窗口
	inviteRandomBytes = 20               // 160 位
)

// State 是一条入网申请的状态。
type State string

const (
	StatePending  State = "pending"  // 等待签发端核对并签发
	StateIssued   State = "issued"   // 已签发并经网关验证，设备可以领取
	StateRejected State = "rejected" // 签发端拒绝
)

// Migrations 是网关入网相关的表。
var Migrations = []store.Migration{{Version: 1, SQL: `
create table invites(
  token_hash blob primary key,
  created_at integer not null,
  expires_at integer not null,
  used_by    blob            -- 使用它的设备的授权公钥；未使用为 null
) strict;
create table enrollments(
  id           text primary key,
  auth_key     blob not null unique,
  invite_hash  blob not null unique references invites(token_hash),
  request      blob not null,   -- 设备签名的申请原文
  name         text not null,
  name_key     text not null,
  candidate_ip text not null,
  state        text not null check(state in ('pending','issued','rejected')),
  binding      blob,
  cert_pem     text,
  reason       text not null default '',
  created_at   integer not null,
  updated_at   integer not null
) strict;
-- 同一地址、同一名称在未被拒绝的申请里只能出现一次。并发注册由这两个唯一索引兜底。
create unique index enrollments_ip   on enrollments(candidate_ip) where state <> 'rejected';
create unique index enrollments_name on enrollments(name_key)     where state <> 'rejected';
create table admin_nonces(nonce blob primary key, seen_at integer not null) strict;
`}}

// MigrationNames 给入网表加上显示名对象一列。它排在网关库迁移的第 5 版（见 internal/gateway/sync）。
const MigrationNames = `alter table enrollments add column name_obj blob;`

// Enrollment 是返回给调用方的申请视图。
type Enrollment struct {
	ID          string
	State       State
	Name        string
	VirtualIP   string
	AuthKey     []byte
	Request     []byte
	Binding     []byte
	CertPEM     string
	Reason      string
	CreatedAt   time.Time
	Fingerprint string // 授权公钥的完整指纹
}

// Service 是入网登记服务。
type Service struct {
	db      *store.DB
	trust   *core.TrustBundle
	now     func() time.Time
	limiter *ratelimit.Limiter
	limit   atomic.Pointer[ratelimit.Limit] // nil：不限速
}

// SetRateLimit 设置入网接口按来源地址的限速；n<=0 关闭。
func (s *Service) SetRateLimit(n int, window time.Duration) {
	if n <= 0 {
		s.limit.Store(nil)
		return
	}
	s.limit.Store(&ratelimit.Limit{N: n, Window: window})
}

func NewService(db *store.DB, trust *core.TrustBundle, now func() time.Time) (*Service, error) {
	if err := trust.Validate(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, trust: trust, now: now, limiter: ratelimit.New()}, nil
}

func hashInvite(token string) []byte {
	s := sha256.Sum256([]byte("qiao-invite-v1\x00" + token))
	return s[:]
}

// CreateInvite 生成一个一次性邀请码。库里只存它的摘要；明文只在这里返回一次。
func (s *Service) CreateInvite(ctx context.Context, ttl time.Duration) (token string, expires time.Time, err error) {
	if ttl <= 0 {
		ttl = DefaultInviteTTL
	}
	if ttl > MaxInviteTTL {
		ttl = MaxInviteTTL
	}
	raw := make([]byte, inviteRandomBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	token = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	now := s.now()
	expires = now.Add(ttl)
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `insert into invites(token_hash, created_at, expires_at) values(?,?,?)`, hashInvite(token), now.Unix(), expires.Unix())
		return e
	})
	return token, expires, err
}

// Enroll 处理设备提交的入网申请。同一设备用同一邀请重复提交是幂等的，返回当前状态。
func (s *Service) Enroll(ctx context.Context, invite string, rawRequest []byte) (*Enrollment, error) {
	req, err := core.VerifyEnrollment(rawRequest, s.trust.NetworkID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	ih := hashInvite(invite)
	if !bytes.Equal(req.Challenge, core.EnrollChallenge(invite)) {
		return nil, fmt.Errorf("%w: 申请未与该邀请绑定", ErrBadRequest)
	}
	if len(req.TunnelPublicKey) != 32 || len(req.AuditPublicKey) != 32 ||
		bytes.Equal(req.AuthPublicKey, req.AuditPublicKey) || bytes.Equal(req.AuthPublicKey, req.TunnelPublicKey) || bytes.Equal(req.AuditPublicKey, req.TunnelPublicKey) {
		return nil, fmt.Errorf("%w: 三把公钥须齐全且互不相同", ErrBadRequest)
	}
	now := s.now()
	if d := now.Sub(time.Unix(req.CreatedAt, 0)); d > MaxRequestAge || d < -MaxRequestAge {
		return nil, fmt.Errorf("%w: 申请时间与网关时钟相差过大（%s），请检查本机时钟", ErrBadRequest, d.Round(time.Second))
	}
	display, key, err := identity.NormalizeName(req.RequestedName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}

	var out *Enrollment
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		// 幂等：这把授权公钥已有申请，直接返回它（必须是同一个邀请）。
		if e, err := s.get(ctx, tx, `auth_key = ?`, req.AuthPublicKey); err == nil {
			var boundInvite []byte
			if err := tx.QueryRowContext(ctx, `select invite_hash from enrollments where id = ?`, e.ID).Scan(&boundInvite); err != nil {
				return err
			}
			if !bytes.Equal(boundInvite, ih) {
				return ErrInviteInvalid
			}
			out = e
			return nil
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		var expires int64
		var usedBy []byte
		err := tx.QueryRowContext(ctx, `select expires_at, used_by from invites where token_hash = ?`, ih).Scan(&expires, &usedBy)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (usedBy != nil || now.Unix() >= expires)) {
			return ErrInviteInvalid
		}
		if err != nil {
			return err
		}
		taken := func(k string) bool {
			var n int
			tx.QueryRowContext(ctx, `select count(*) from enrollments where name_key = ? and state <> 'rejected'`, k).Scan(&n)
			return n > 0
		}
		if taken(key) {
			sug, _ := identity.SuggestName(display, taken)
			return &NameTakenError{Name: display, Suggestion: sug}
		}
		ip, err := s.nextFreeIP(ctx, tx)
		if err != nil {
			return err
		}
		idRaw := make([]byte, 12)
		if _, err := rand.Read(idRaw); err != nil {
			return err
		}
		id := "enr-" + hex.EncodeToString(idRaw)
		if _, err := tx.ExecContext(ctx, `insert into enrollments(id, auth_key, invite_hash, request, name, name_key, candidate_ip, state, created_at, updated_at)
			values(?,?,?,?,?,?,?,'pending',?,?)`, id, req.AuthPublicKey, ih, rawRequest, display, key, ip.String(), now.Unix(), now.Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update invites set used_by = ? where token_hash = ? and used_by is null`, req.AuthPublicKey, ih); err != nil {
			return err
		}
		out, err = s.get(ctx, tx, `id = ?`, id)
		return err
	})
	return out, err
}

// nextFreeIP 返回最小的未占用可分配地址。地址只是候选：是否真的绑定由签发端的登记簿决定。
func (s *Service) nextFreeIP(ctx context.Context, tx *sql.Tx) (netip.Addr, error) {
	rows, err := tx.QueryContext(ctx, `select candidate_ip from enrollments where state <> 'rejected'`)
	if err != nil {
		return netip.Addr{}, err
	}
	defer rows.Close()
	used := map[netip.Addr]bool{}
	for rows.Next() {
		var sip string
		if err := rows.Scan(&sip); err != nil {
			return netip.Addr{}, err
		}
		if a, err := netip.ParseAddr(sip); err == nil {
			used[a] = true
		}
	}
	p := s.trust.Prefix()
	for a := p.Addr().Next(); p.Contains(a); a = a.Next() {
		if preflight.Assignable(p, a) && !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, ErrPoolFull
}

func (s *Service) get(ctx context.Context, tx *sql.Tx, where string, arg any) (*Enrollment, error) {
	var e Enrollment
	var created int64
	var binding []byte
	var certPEM sql.NullString
	var state string
	err := tx.QueryRowContext(ctx, `select id, state, name, candidate_ip, auth_key, request, binding, cert_pem, reason, created_at from enrollments where `+where, arg).
		Scan(&e.ID, &state, &e.Name, &e.VirtualIP, &e.AuthKey, &e.Request, &binding, &certPEM, &e.Reason, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	e.State, e.Binding, e.CertPEM, e.CreatedAt = State(state), binding, certPEM.String, time.Unix(created, 0)
	e.Fingerprint = core.KeyFingerprint(e.AuthKey)
	return &e, nil
}

// Pending 列出等待签发的申请，供签发端拉取。
func (s *Service) Pending(ctx context.Context) ([]Enrollment, error) {
	var out []Enrollment
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `select id from enrollments where state = 'pending' order by created_at, id`)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		for _, id := range ids {
			e, err := s.get(ctx, tx, `id = ?`, id)
			if err != nil {
				return err
			}
			out = append(out, *e)
		}
		return nil
	})
	return out, err
}

// Issue 保存签发端送回的设备绑定与证书。保存前用信任根完整验证，并核对它们对应这条申请
// 的三把公钥和候选地址。验证不过的对象不会进库，设备也就领不到。
//
// nameRaw 是签发密钥签署的显示名对象，可以为空（旧版管理端）；给了就必须验签通过、指向这台设备、
// 版本不低于绑定里的 NameVersion，且名称与申请时登记的规范化名称一致——网关不接受“签的是另一个名字”。
func (s *Service) Issue(ctx context.Context, id string, bindingRaw, certPEM, nameRaw []byte) error {
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		e, err := s.get(ctx, tx, `id = ?`, id)
		if err != nil {
			return err
		}
		checkName := func(b *core.DeviceBinding) error {
			if nameRaw == nil {
				return nil
			}
			var n core.DeviceName
			if err := core.Verify(nameRaw, s.trust.NetworkID, s.trust.Resolver(), &n); err != nil {
				return fmt.Errorf("%w: 显示名对象验证失败", identity.ErrIssuedMismatch)
			}
			if n.DeviceID != b.DeviceID || n.NameVersion < b.NameVersion || n.Name != e.Name {
				return fmt.Errorf("%w: 显示名对象与这条申请不符", identity.ErrIssuedMismatch)
			}
			return nil
		}
		if e.State == StateIssued && bytes.Equal(e.Binding, bindingRaw) && e.CertPEM == string(certPEM) {
			// 签发端重试，幂等。此前没有名称对象的补上。
			var b core.DeviceBinding
			if nameRaw == nil || core.Verify(bindingRaw, s.trust.NetworkID, s.trust.Resolver(), &b) != nil {
				return nil
			}
			if err := checkName(&b); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `update enrollments set name_obj = ? where id = ? and name_obj is null`, nameRaw, id)
			return err
		}
		if e.State != StatePending {
			return fmt.Errorf("%w: 当前为 %s", ErrState, e.State)
		}
		req, err := core.VerifyEnrollment(e.Request, s.trust.NetworkID)
		if err != nil {
			return err
		}
		b, _, err := identity.VerifyIssued(s.trust, bindingRaw, certPEM,
			identity.DeviceKeys{Tunnel: req.TunnelPublicKey, Auth: req.AuthPublicKey, Audit: req.AuditPublicKey}, s.now())
		if err != nil {
			return err
		}
		if b.VirtualIP != e.VirtualIP {
			return fmt.Errorf("%w: 签发地址 %s 不是候选地址 %s", identity.ErrIssuedMismatch, b.VirtualIP, e.VirtualIP)
		}
		if err := checkName(b); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `update enrollments set state='issued', binding=?, cert_pem=?, name_obj=?, updated_at=? where id=? and state='pending'`,
			bindingRaw, string(certPEM), nameRaw, s.now().Unix(), id)
		return err
	})
}

// Reject 把一条待签发的申请记为拒绝，释放它占用的候选地址与名称。
func (s *Service) Reject(ctx context.Context, id, reason string) error {
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `update enrollments set state='rejected', reason=?, updated_at=? where id=? and state='pending'`, reason, s.now().Unix(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			if _, err := s.get(ctx, tx, `id = ?`, id); err != nil {
				return err
			}
			return ErrState
		}
		return nil
	})
}

// CheckAdmin 验证一次管理调用的凭据：签发密钥签署、动作相符、正文摘要相符、在时间窗口内、未被用过。
func (s *Service) CheckAdmin(ctx context.Context, rawAuth []byte, action string, body []byte) error {
	var r core.IssuerRequest
	if err := core.Verify(rawAuth, s.trust.NetworkID, s.trust.Resolver(), &r); err != nil {
		return fmt.Errorf("%w: %v", ErrAdminAuth, err)
	}
	digest := sha256.Sum256(body)
	now := s.now()
	if r.Action != action || !bytes.Equal(r.BodyDigest, digest[:]) || len(r.Nonce) < 16 {
		return fmt.Errorf("%w: 凭据与本次调用不符", ErrAdminAuth)
	}
	if d := now.Sub(time.Unix(r.IssuedAt, 0)); d > AdminRequestSkew || d < -AdminRequestSkew {
		return fmt.Errorf("%w: 凭据不在有效时间窗口内", ErrAdminAuth)
	}
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `delete from admin_nonces where seen_at < ?`, now.Add(-2*AdminRequestSkew).Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `insert into admin_nonces(nonce, seen_at) values(?,?)`, r.Nonce, now.Unix()); err != nil {
			return fmt.Errorf("%w: 凭据已被使用过", ErrAdminAuth)
		}
		return nil
	})
}

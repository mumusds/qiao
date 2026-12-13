package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// Role 是网站账号的角色（规格 5.3：管理员、只读审计员、受限操作者）。
type Role string

const (
	RoleAdmin    Role = "admin"    // 管理账号、提交策略草稿、查看全部
	RoleOperator Role = "operator" // 提交策略草稿、查看设备与策略；不能管理账号
	RoleAuditor  Role = "auditor"  // 只读：查看设备、策略、操作记录
)

// Valid 报告角色是否是预设之一。
func (r Role) Valid() bool { return r == RoleAdmin || r == RoleOperator || r == RoleAuditor }

// RoleText 是角色的显示名。
var RoleText = map[Role]string{RoleAdmin: "管理员", RoleOperator: "受限操作者", RoleAuditor: "只读审计员"}

// Options 是可调参数。默认取规格建议值（WEB-01、WEB-02、WEB-03；docs/dev/10 第 2 节）。
type Options struct {
	SiteName     string        // 邮件与页面上显示的站点名
	CodeDigits   int           // 验证码位数，默认 8，不得少于 8
	CodeTTL      time.Duration // 验证码有效期，默认 5 分钟，不得超过 10 分钟
	CodeAttempts int           // 同一挑战最多试错次数，默认 5，不得超过 5
	ResendAfter  time.Duration // 同一浏览器重发的最小间隔，默认 60 秒，不得少于 60 秒
	SessionIdle  time.Duration // 会话空闲寿命，默认 30 分钟
	SessionMax   time.Duration // 会话最长寿命，默认 8 小时
	StepUpTTL    time.Duration // 邮件码已过、动态码待验的受限凭据的寿命，默认 5 分钟
	TOTPSkew     int           // 允许的相邻时间步，0 或 1，默认 1
	TOTPAttempts int           // 受限凭据上动态码的试错次数，默认 5
	// 跨挑战限速：同一邮箱、同一来源、全局的发信次数，以及同一来源的验证次数。
	AccountSends, SourceSends, GlobalSends, SourceVerifies Limit
	MaxActive                                              int // 同一账号同时有效的挑战数上限（不同浏览器各一个），默认 5
	// SecondFactorFails 是同一账号跨受限凭据累计的第二步（动态码、恢复码）错误次数上限，默认 15 分钟 10 次。
	// 每张受限凭据另有 TOTPAttempts 次；没有这一项时，控制了邮箱的人可以反复过邮件码换新凭据来猜动态码。
	SecondFactorFails Limit
	// PendingTTL 是换认证器时待确认的新种子的有效期，默认 15 分钟；过期须重新开始。
	PendingTTL time.Duration
}

// DefaultOptions 返回默认参数。
func DefaultOptions() Options {
	return Options{SiteName: "qiao", CodeDigits: 8, CodeTTL: 5 * time.Minute, CodeAttempts: 5, ResendAfter: time.Minute,
		SessionIdle: 30 * time.Minute, SessionMax: 8 * time.Hour, StepUpTTL: 5 * time.Minute, TOTPSkew: 1, TOTPAttempts: 5,
		AccountSends: Limit{N: 5, Window: 15 * time.Minute}, SourceSends: Limit{N: 20, Window: 15 * time.Minute}, GlobalSends: Limit{N: 120, Window: time.Minute},
		SourceVerifies: Limit{N: 30, Window: 15 * time.Minute}, MaxActive: 5,
		SecondFactorFails: Limit{N: 10, Window: 15 * time.Minute}, PendingTTL: 15 * time.Minute}
}

// Validate 检查参数没有低于规格的下限。只允许比建议值更严。
func (o *Options) Validate() error {
	switch {
	case o.CodeDigits < 8 || o.CodeDigits > 12:
		return errors.New("auth: 验证码位数须在 8～12")
	case o.CodeTTL < time.Minute || o.CodeTTL > 10*time.Minute:
		return errors.New("auth: 验证码有效期须在 1～10 分钟")
	case o.CodeAttempts < 1 || o.CodeAttempts > 5:
		return errors.New("auth: 试错次数须在 1～5")
	case o.ResendAfter < time.Minute:
		return errors.New("auth: 重发间隔不得少于 60 秒")
	case o.SessionIdle < time.Minute || o.SessionIdle > time.Hour:
		return errors.New("auth: 会话空闲寿命须在 1～60 分钟")
	case o.SessionMax < o.SessionIdle || o.SessionMax > 12*time.Hour:
		return errors.New("auth: 会话最长寿命须不短于空闲寿命且不超过 12 小时")
	case o.TOTPSkew < 0 || o.TOTPSkew > 1:
		return errors.New("auth: 动态码偏差须为 0 或 1 步")
	case o.StepUpTTL < time.Minute || o.StepUpTTL > 10*time.Minute, o.TOTPAttempts < 1 || o.TOTPAttempts > 5, o.MaxActive < 1:
		return errors.New("auth: 二次验证参数不合法")
	case o.SecondFactorFails.N < 1 || o.SecondFactorFails.N > 10 || o.SecondFactorFails.Window < 15*time.Minute:
		return errors.New("auth: 第二步累计错误上限须为 15 分钟（或更长）内 1～10 次")
	case o.PendingTTL < time.Minute || o.PendingTTL > 15*time.Minute:
		return errors.New("auth: 待确认种子的有效期须在 1～15 分钟")
	}
	return nil
}

// Mailer 把一封邮件放进投递队列（internal/gateway/mail.Queue）。
type Mailer interface {
	Enqueue(tx *sql.Tx, to, subject, body string, expires time.Time) error
}

// Service 是登录与会话服务。
type Service struct {
	db   *store.DB
	keys *keystore.Master
	mail Mailer
	now  func() time.Time
	o    Options
	lim  *limiter

	pmu     sync.Mutex
	pending map[int64]time.Time // 账号 → 待确认种子的生成时刻。只在内存里：重启后一律按过期处理
}

// New 建立服务。keys 是网站服务秘密（验证码摘要、种子加密都由它派生）。
func New(db *store.DB, keys *keystore.Master, mail Mailer, now func() time.Time, o Options) (*Service, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	if keys == nil || mail == nil {
		return nil, errors.New("auth: 缺少服务秘密或邮件队列")
	}
	return &Service{db: db, keys: keys, mail: mail, now: now, o: o, lim: newLimiter(), pending: map[int64]time.Time{}}, nil
}

// Options 返回生效的参数。
func (s *Service) Options() Options { return s.o }

var (
	ErrBadCode      = errors.New("auth: 验证码不正确或已失效")
	ErrNoSession    = errors.New("auth: 未登录或会话已失效")
	ErrBadEmail     = errors.New("auth: 邮箱格式不正确")
	ErrExists       = errors.New("auth: 这个邮箱已在名单里")
	ErrNoAccount    = errors.New("auth: 没有这个账号")
	ErrLastAdmin    = errors.New("auth: 不能停用或降级最后一个可用的管理员")
	ErrBadRole      = errors.New("auth: 角色须为 admin、operator 或 auditor")
	ErrTOTPState    = errors.New("auth: 动态码的当前状态不允许这个操作")
	ErrTooManyTries = errors.New("auth: 尝试次数过多，请稍后再试")
	// ErrPendingExpired 表示换认证器时待确认的新种子已过期（或网关重启过），须重新开始。
	ErrPendingExpired = errors.New("auth: 待确认的新认证器已过期，请重新开始更换")
)

// NormalizeEmail 规范化邮箱：去首尾空白、转小写。不合法返回 ErrBadEmail。
func NormalizeEmail(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at >= len(s)-1 || len(s) > 254 || strings.IndexByte(s, '@') != at || !strings.Contains(s[at+1:], ".") {
		return "", ErrBadEmail
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f || strings.ContainsRune("<>,;:\"()[]\\", r) {
			return "", ErrBadEmail
		}
	}
	return s, nil
}

// MaskEmail 给出页面上显示的掩码邮箱（WEB-01）。只由输入推出，与账号是否存在无关。
func MaskEmail(s string) string {
	at := strings.LastIndexByte(s, '@')
	if at <= 0 {
		return "***"
	}
	local := []rune(s[:at])
	if len(local) <= 2 {
		return string(local[:1]) + "***" + s[at:]
	}
	return string(local[:1]) + "***" + string(local[len(local)-1:]) + s[at:]
}

func randToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// newCode 生成一个均匀分布的十进制短码。
func newCode(digits int) (string, error) {
	max := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", digits, n), nil
}

func hashToken(tok string) []byte { h := sha256.Sum256([]byte(tok)); return h[:] }

// ---------- 账号 ----------

// Account 是一个管理账号。
type Account struct {
	ID        int64  `json:"id"`
	Email     string `json:"email"`
	Role      Role   `json:"role"`
	Disabled  bool   `json:"disabled"`
	TOTP      bool   `json:"totp"` // 已启用动态码
	CreatedAt int64  `json:"created_at"`
}

func scanAccount(sc interface{ Scan(...any) error }) (*Account, int, error) {
	var a Account
	var dis, st int
	if err := sc.Scan(&a.ID, &a.Email, &a.Role, &dis, &st, &a.CreatedAt); err != nil {
		return nil, 0, err
	}
	a.Disabled, a.TOTP = dis != 0, st == 2
	return &a, st, nil
}

const accountCols = `id, email, role, disabled, totp_state, created_at`

// AddAccount 把一个邮箱加入白名单。不开放自注册：只能由控制台或管理员调用（WEB-01）。
func (s *Service) AddAccount(ctx context.Context, email string, role Role) (*Account, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return nil, err
	}
	if !role.Valid() {
		return nil, ErrBadRole
	}
	var a *Account
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`select count(*) from accounts where email = ?`, email).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrExists
		}
		now := s.now().Unix()
		res, err := tx.Exec(`insert into accounts(email, role, created_at, updated_at) values(?,?,?,?)`, email, string(role), now, now)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		a = &Account{ID: id, Email: email, Role: role, CreatedAt: now}
		return nil
	})
	return a, err
}

// Accounts 列出全部账号。
func (s *Service) Accounts(ctx context.Context) (out []Account, err error) {
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query(`select ` + accountCols + ` from accounts order by id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, _, err := scanAccount(rows)
			if err != nil {
				return err
			}
			out = append(out, *a)
		}
		return rows.Err()
	})
	return
}

func otherAdmins(tx *sql.Tx, id int64) (n int, err error) {
	err = tx.QueryRow(`select count(*) from accounts where role = ? and disabled = 0 and id <> ?`, string(RoleAdmin), id).Scan(&n)
	return
}

// SetAccount 修改账号的角色与停用状态。变更后该账号的全部会话立即作废（规格 5.3）。
func (s *Service) SetAccount(ctx context.Context, id int64, role Role, disabled bool) error {
	if !role.Valid() {
		return ErrBadRole
	}
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		a, _, err := scanAccount(tx.QueryRow(`select `+accountCols+` from accounts where id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoAccount
		}
		if err != nil {
			return err
		}
		if a.Role == RoleAdmin && !a.Disabled && (role != RoleAdmin || disabled) {
			if n, err := otherAdmins(tx, id); err != nil {
				return err
			} else if n == 0 {
				return ErrLastAdmin
			}
		}
		dis := 0
		if disabled {
			dis = 1
		}
		if _, err := tx.Exec(`update accounts set role = ?, disabled = ?, updated_at = ? where id = ?`, string(role), dis, s.now().Unix(), id); err != nil {
			return err
		}
		if _, err := tx.Exec(`delete from web_sessions where account_id = ?`, id); err != nil {
			return err
		}
		_, err = tx.Exec(`delete from login_challenges where account_id = ?`, id)
		return err
	})
}

// ---------- 操作记录 ----------

// Op 是一条网站操作记录。
type Op struct {
	ID     int64  `json:"id"`
	At     int64  `json:"at"`
	Actor  string `json:"actor"` // 账号邮箱；未登录时为“-”
	Role   string `json:"role,omitempty"`
	Action string `json:"action"`
	Object string `json:"object,omitempty"`
	Result string `json:"result"` // ok / denied / failed
	Detail string `json:"detail,omitempty"`
	Source string `json:"source,omitempty"` // 来源地址
}

// clipBytes 把 s 截到至多 n 字节，不切断 UTF-8 字符（库里的列按字节设上限）。
func clipBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 { // 不切断 UTF-8 字符
		n--
	}
	return s[:n]
}

// opsKeep 是操作记录的留存条数（有登录身份的与没有的各算各的）。
const opsKeep = 20_000

// Log 写一条操作记录。调用方不得把验证码、动态码、令牌放进任何字段。
func (s *Service) Log(ctx context.Context, op Op) error {
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`insert into web_ops(at, actor, role, action, object, result, detail, source) values(?,?,?,?,?,?,?,?)`,
			s.now().Unix(), clipBytes(op.Actor, 254), op.Role, op.Action, clipBytes(op.Object, 200), op.Result, clipBytes(op.Detail, 300), clipBytes(op.Source, 64))
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		// 各留最近 opsKeep 条：没有登录身份的记录（任何连得上网站的人都能造）单独计数，冲不掉账号的操作记录。
		// 每 256 条清一次，平时只是一次插入。
		if id%256 != 0 {
			return nil
		}
		for _, cond := range []string{`role = ''`, `role <> ''`} {
			if _, err := tx.Exec(`delete from web_ops where `+cond+` and id <= coalesce((select id from web_ops where `+cond+` order by id desc limit 1 offset ?), 0)`, opsKeep); err != nil {
				return err
			}
		}
		return nil
	})
}

// Ops 列出最近的操作记录，新的在前。
func (s *Service) Ops(ctx context.Context, limit int) ([]Op, error) { return s.OpsBy(ctx, "", limit) }

// CountOps 数出 since（Unix 秒）以来结果为 result 的操作记录。
func (s *Service) CountOps(ctx context.Context, since int64, result string) (n int, err error) {
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		return tx.QueryRow(`select count(*) from web_ops where at >= ? and result = ?`, since, result).Scan(&n)
	})
	return
}

// OpsBy 列出最近的操作记录，新的在前；result 非空时只要这种结果的（ok / denied / failed）。
func (s *Service) OpsBy(ctx context.Context, result string, limit int) (out []Op, err error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query(`select id, at, actor, role, action, object, result, detail, source from web_ops where (? = '' or result = ?) order by id desc limit ?`, result, result, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o Op
			if err := rows.Scan(&o.ID, &o.At, &o.Actor, &o.Role, &o.Action, &o.Object, &o.Result, &o.Detail, &o.Source); err != nil {
				return err
			}
			out = append(out, o)
		}
		return rows.Err()
	})
	return
}

// ---------- 独立恢复凭据 ----------

// NewRecoveryCredential 生成独立恢复凭据并只保存其验证值（WEB-03）。返回值只在安装时显示一次，要求离线保存。
// 已有凭据时拒绝，避免被静默替换。
func (s *Service) NewRecoveryCredential(ctx context.Context) (string, error) {
	raw, err := randToken(24)
	if err != nil {
		return "", err
	}
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`select count(*) from recovery_credential`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errors.New("auth: 独立恢复凭据已经生成过")
		}
		_, err := tx.Exec(`insert into recovery_credential(id, mac, created_at) values(1, ?, ?)`, s.keys.MAC("recovery-credential", []byte(raw)), s.now().Unix())
		return err
	})
	if err != nil {
		return "", err
	}
	return raw, nil
}

// NewToken 生成一个不可猜的随机标识（供网站用作登录前的浏览器标识）。
func NewToken() string {
	t, err := randToken(32)
	if err != nil {
		panic("auth: 系统随机源不可用: " + err.Error())
	}
	return t
}

// NewCode 生成一个 digits 位的随机数字码（供安装时的邮件试发使用）。
func NewCode(digits int) (string, error) { return newCode(digits) }

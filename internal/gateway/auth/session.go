package auth

import (
	"context"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"time"

	"github.com/mumusds/qiao/internal/store"
)

// 会话阶段。
const (
	StageTOTP = "totp" // 邮件码已过、动态码待验：只能用来提交动态码，不是管理会话
	StageFull = "full"
)

// Session 是一个网站会话。Role 每次都取自账号的当前状态，不缓存在会话里（WEB-01）。
type Session struct {
	AccountID int64
	Email     string
	Role      Role
	Stage     string
	CSRF      string
	TOTP      bool // 账号已启用动态码
	CreatedAt time.Time
	IdleUntil time.Time
	MaxUntil  time.Time
}

func (s *Service) newSession(tx *sql.Tx, account int64, stage string, now time.Time) (string, error) {
	tok, err := randToken(32)
	if err != nil {
		return "", err
	}
	csrf, err := randToken(24)
	if err != nil {
		return "", err
	}
	max := now.Add(s.o.SessionMax)
	attempts := 0
	if stage == StageTOTP || stage == StageRecover {
		max, attempts = now.Add(s.o.StepUpTTL), s.o.TOTPAttempts
	}
	// 顺手清掉过了最长寿命的会话与受限凭据：它们的令牌不再出现时，别处没有机会删（行里有防伪令牌，不留着）。
	if _, err := tx.Exec(`delete from web_sessions where max_until <= ?`, now.Unix()); err != nil {
		return "", err
	}
	_, err = tx.Exec(`insert into web_sessions(id, account_id, stage, csrf, created_at, last_seen_at, max_until, attempts_left) values(?,?,?,?,?,?,?,?)`,
		hashToken(tok), account, stage, csrf, now.Unix(), now.Unix(), max.Unix(), attempts)
	return tok, err
}

// LoginResult 是邮件验证码通过后的结果。
type LoginResult struct {
	Token string // 新的会话令牌（登录后轮换，不沿用登录前的任何标识）
	Stage string // StageFull：已登录；StageTOTP：还须提交动态码
	Email string
	Role  Role // 写进登录记录：谁以什么角色登录
}

// VerifyLogin 用邮件验证码登录。账号已启用动态码时只发受限临时凭据（Stage 为 totp），
// 两步都通过才有管理会话——邮件验证绕不过已启用的 TOTP（WEB-03，发布阻断项 1）。
func (s *Service) VerifyLogin(ctx context.Context, browser, code, source string) (*LoginResult, error) {
	now := s.now()
	if !s.lim.allow("verify/s/"+source, s.o.SourceVerifies, now) {
		return nil, ErrBadCode
	}
	var res *LoginResult
	err := s.db.Update(ctx, func(tx *sql.Tx) error {
		acct, err := s.consume(tx, PurposeLogin, browser, code, now)
		if errors.Is(err, errCountedBadCode) {
			return nil // 提交失败计数
		}
		if err != nil {
			return err
		}
		a, st, err := scanAccount(tx.QueryRow(`select `+accountCols+` from accounts where id = ?`, acct))
		if err != nil || a.Disabled {
			return ErrBadCode
		}
		stage := StageFull
		if st == 2 {
			stage = StageTOTP
		}
		tok, err := s.newSession(tx, a.ID, stage, now)
		if err != nil {
			return err
		}
		res = &LoginResult{Token: tok, Stage: stage, Email: a.Email, Role: a.Role}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, ErrBadCode
	}
	return res, nil
}

// Session 按令牌取会话。过了空闲或最长寿命、账号被停用的会话当场删除并返回 ErrNoSession。
// 库写不进（存储故障，T12）时改为只读核对同样的条件：仍有效的会话照常可用，只是不顺延空闲期（只会更早失效），
// 管理员因此仍能打开总览、看到存储故障横幅；已失效的会话照样拒绝，只是删不掉。
func (s *Service) Session(ctx context.Context, token string) (*Session, error) {
	if token == "" {
		return nil, ErrNoSession
	}
	now := s.now()
	id := hashToken(token)
	var out *Session
	err := s.db.Update(ctx, func(tx *sql.Tx) error {
		se, seen, ok, err := s.loadSession(tx, id, now)
		if err != nil || se == nil {
			return err
		}
		if !ok {
			_, err := tx.Exec(`delete from web_sessions where id = ?`, id)
			return err
		}
		if se.Stage == StageFull && now.Unix()-seen >= 30 {
			if _, err := tx.Exec(`update web_sessions set last_seen_at = ? where id = ?`, now.Unix(), id); err != nil {
				return err
			}
			se.IdleUntil = now.Add(s.o.SessionIdle)
		}
		out = se
		return nil
	})
	if store.IsStorage(err) {
		out = nil
		err = s.db.View(ctx, func(tx *sql.Tx) error {
			se, _, ok, err := s.loadSession(tx, id, now)
			if ok {
				out = se
			}
			return err
		})
	}
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, ErrNoSession
	}
	return out, nil
}

// loadSession 读出会话并判定是否仍有效：账号未停用、未过最长寿命、完整会话未过空闲期、角色有效。
// 没有这条会话时 se 为 nil；seen 是上次访问的时刻。
func (s *Service) loadSession(tx *sql.Tx, id []byte, now time.Time) (se *Session, seen int64, ok bool, err error) {
	var v Session
	var created, max int64
	var dis, st int
	err = tx.QueryRow(`select s.account_id, s.stage, s.csrf, s.created_at, s.last_seen_at, s.max_until, a.email, a.role, a.disabled, a.totp_state
		from web_sessions s join accounts a on a.id = s.account_id where s.id = ?`, id).
		Scan(&v.AccountID, &v.Stage, &v.CSRF, &created, &seen, &max, &v.Email, &v.Role, &dis, &st)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	idle := time.Unix(seen, 0).Add(s.o.SessionIdle)
	ok = dis == 0 && now.Before(time.Unix(max, 0)) && (v.Stage != StageFull || now.Before(idle)) && v.Role.Valid()
	v.TOTP, v.CreatedAt, v.IdleUntil, v.MaxUntil = st == 2, time.Unix(created, 0), idle, time.Unix(max, 0)
	return &v, seen, ok, nil
}

// Logout 作废会话。服务端立即生效（WEB-01）。
func (s *Service) Logout(ctx context.Context, token string) error {
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`delete from web_sessions where id = ?`, hashToken(token))
		return err
	})
}

// secondKey 是登录第二步（动态码、恢复码）按账号累计错误次数的限速键。
func secondKey(account int64) string { return fmt.Sprintf("second/%d", account) }

func (s *Service) seedAD(account int64) []byte { return []byte(fmt.Sprintf("totp-seed:%d", account)) }

// VerifyTOTP 用受限临时凭据加动态码换取管理会话。同一时间步的码只能用一次；
// 试错次数用尽后受限凭据作废，须从邮件验证码重新开始。
func (s *Service) VerifyTOTP(ctx context.Context, token, code string) (string, error) {
	now := s.now()
	id := hashToken(token)
	var out string
	var fail error
	err := s.db.Update(ctx, func(tx *sql.Tx) error {
		var acct, max int64
		var stage string
		var attempts int
		err := tx.QueryRow(`select account_id, stage, max_until, attempts_left from web_sessions where id = ?`, id).Scan(&acct, &stage, &max, &attempts)
		if errors.Is(err, sql.ErrNoRows) {
			fail = ErrNoSession
			return nil
		}
		if err != nil {
			return err
		}
		if stage != StageTOTP || !now.Before(time.Unix(max, 0)) || attempts <= 0 {
			fail = ErrNoSession
			_, err := tx.Exec(`delete from web_sessions where id = ? and stage = ?`, id, StageTOTP)
			return err
		}
		var sealed []byte
		var last uint64
		var st, dis int
		if err := tx.QueryRow(`select totp_seed, totp_last_step, totp_state, disabled from accounts where id = ?`, acct).Scan(&sealed, &last, &st, &dis); err != nil {
			return err
		}
		if st != 2 || dis != 0 {
			fail = ErrNoSession
			_, err := tx.Exec(`delete from web_sessions where id = ?`, id)
			return err
		}
		if !s.lim.peek(secondKey(acct), s.o.SecondFactorFails, now) {
			// 这个账号跨凭据的错误次数已到上限：这张受限凭据作废，等窗口过去再从邮件验证码开始。
			fail = ErrNoSession
			_, err := tx.Exec(`delete from web_sessions where id = ?`, id)
			return err
		}
		seed, err := s.keys.Box("totp-seed").Open(sealed, s.seedAD(acct))
		if err != nil {
			return errors.New("auth: 动态码种子解不开")
		}
		step, verr := VerifyTOTP(seed, code, now, s.o.TOTPSkew, last)
		if verr != nil {
			fail = ErrBadCode
			s.lim.allow(secondKey(acct), s.o.SecondFactorFails, now)
			if attempts <= 1 {
				_, err := tx.Exec(`delete from web_sessions where id = ?`, id)
				return err
			}
			_, err := tx.Exec(`update web_sessions set attempts_left = attempts_left - 1 where id = ?`, id)
			return err
		}
		if _, err := tx.Exec(`update accounts set totp_last_step = ? where id = ?`, step, acct); err != nil {
			return err
		}
		if _, err := tx.Exec(`delete from web_sessions where id = ?`, id); err != nil {
			return err
		}
		out, err = s.newSession(tx, acct, StageFull, now)
		return err
	})
	if err != nil {
		return "", err
	}
	if fail != nil {
		return "", fail
	}
	return out, nil
}

// TOTPSetup 是开启动态码时只展示一次的配对资料。
type TOTPSetup struct {
	URI    string // otpauth URI，供本站生成二维码
	Secret string // 手填用的 Base32 种子
}

// BeginTOTP 在核验了新鲜的邮件挑战之后生成种子（WEB-03：先核验新鲜邮件挑战，再生成配对资料）。
// 种子加密保存，状态为“待确认”；确认之前登录不要求动态码。已启用的账号不能在这里重新生成
// （换绑走 BeginRebind，须当前动态码；丢了认证器走恢复码，见 recover.go）。
func (s *Service) BeginTOTP(ctx context.Context, sess *Session, browser, emailCode string) (*TOTPSetup, error) {
	if sess == nil || sess.Stage != StageFull {
		return nil, ErrNoSession
	}
	now := s.now()
	if !s.lim.allow(fmt.Sprintf("enroll/%d", sess.AccountID), Limit{N: 10, Window: 15 * time.Minute}, now) {
		return nil, ErrTooManyTries
	}
	seed, err := NewTOTPSecret()
	if err != nil {
		return nil, err
	}
	var bad bool
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		acct, err := s.consume(tx, PurposeTOTPEnroll, browser, emailCode, now)
		if errors.Is(err, errCountedBadCode) {
			bad = true
			return nil
		}
		if err != nil {
			return err
		}
		if acct != sess.AccountID {
			return ErrBadCode
		}
		var st int
		if err := tx.QueryRow(`select totp_state from accounts where id = ?`, acct).Scan(&st); err != nil {
			return err
		}
		if st == 2 {
			return ErrTOTPState
		}
		sealed, err := s.keys.Box("totp-seed").Seal(seed, s.seedAD(acct))
		if err != nil {
			return err
		}
		_, err = tx.Exec(`update accounts set totp_state = 1, totp_seed = ?, totp_last_step = 0, updated_at = ? where id = ?`, sealed, now.Unix(), acct)
		return err
	})
	if err != nil {
		return nil, err
	}
	if bad {
		return nil, ErrBadCode
	}
	return &TOTPSetup{URI: TOTPURI(s.o.SiteName, sess.Email, seed), Secret: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed)}, nil
}

// ConfirmTOTP 用新认证器上的一次正确动态码完成绑定——开启时的种子，或换绑时待确认的新种子——
// 返回只显示一次的恢复码（库里只存其验证值）与当前浏览器的新会话令牌：登录要素变了，
// 本账号原有的会话全部作废，当前会话也轮换。换绑时旧种子与旧恢复码随之作废，并通知本人。
// 受限恢复会话只能确认换绑，确认后得到管理会话。
func (s *Service) ConfirmTOTP(ctx context.Context, sess *Session, code string) ([]string, string, error) {
	if sess == nil || (sess.Stage != StageFull && sess.Stage != StageRecover) {
		return nil, "", ErrNoSession
	}
	now := s.now()
	if !s.lim.allow(fmt.Sprintf("confirm/%d", sess.AccountID), Limit{N: 5, Window: 15 * time.Minute}, now) {
		return nil, "", ErrTooManyTries
	}
	var codes []string
	var tok string
	expired := false
	err := s.db.Update(ctx, func(tx *sql.Tx) error {
		var sealed, pending []byte
		var st int
		if err := tx.QueryRow(`select totp_seed, totp_pending, totp_state from accounts where id = ?`, sess.AccountID).Scan(&sealed, &pending, &st); err != nil {
			return err
		}
		rebind := st == 2 && pending != nil
		if !rebind && (st != 1 || sess.Stage != StageFull) {
			return ErrTOTPState
		}
		if rebind {
			// 待确认的种子只在生成后的一段时间内可确认：否则日后拿到一个会话、又留着当时二维码的人，
			// 不经邮件码和当前动态码就能换掉认证器。
			s.pmu.Lock()
			at, ok := s.pending[sess.AccountID]
			s.pmu.Unlock()
			if !ok || now.Sub(at) > s.o.PendingTTL {
				expired = true
				_, err := tx.Exec(`update accounts set totp_pending = null where id = ?`, sess.AccountID)
				return err
			}
			sealed = pending
		}
		seed, err := s.keys.Box("totp-seed").Open(sealed, s.seedAD(sess.AccountID))
		if err != nil {
			return errors.New("auth: 动态码种子解不开")
		}
		step, verr := VerifyTOTP(seed, code, now, s.o.TOTPSkew, 0)
		if verr != nil {
			return ErrBadCode
		}
		if _, err := tx.Exec(`update accounts set totp_state = 2, totp_seed = ?, totp_pending = null, totp_last_step = ?, updated_at = ? where id = ?`, sealed, step, now.Unix(), sess.AccountID); err != nil {
			return err
		}
		if codes, err = s.newRecoveryCodes(tx, sess.AccountID); err != nil {
			return err
		}
		if tok, err = s.rotate(tx, sess.AccountID, now); err != nil {
			return err
		}
		what := "开启了动态码二次验证"
		switch {
		case rebind && sess.Stage == StageRecover:
			what = "用恢复码更换了认证器，旧认证器与旧恢复码已作废"
		case rebind:
			what = "更换了认证器，旧认证器与旧恢复码已作废"
		}
		return s.notify(tx, sess.Email, what+"；其他浏览器上的会话已退出", now)
	})
	if err != nil {
		return nil, "", err
	}
	if expired {
		return nil, "", ErrPendingExpired
	}
	return codes, tok, nil
}

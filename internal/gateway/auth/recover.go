package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/store"
)

// 账号恢复（WEB-03，ADR 0021）：更换认证器、关闭动态码、重新生成恢复码、更换邮箱、用恢复码登录、
// 控制台凭独立恢复凭据恢复。

// StageRecover 是“新鲜邮件码 + 一枚未用恢复码”换来的受限恢复会话：只能为本账号换绑认证器，
// 不是管理会话。换绑完成后转为管理会话。
const StageRecover = "recover"

// MigrationRecover 给账号加“待确认的新种子”：换绑时新种子先放这里，确认首码之前旧种子照常有效。
var MigrationRecover = store.Migration{Version: 9, SQL: `alter table accounts add column totp_pending blob;`}

var (
	ErrBadCredential = errors.New("auth: 独立恢复凭据不对，或已经用过、已作废")
	ErrSameEmail     = errors.New("auth: 新邮箱与当前邮箱相同")
)

const noticeTTL = 24 * time.Hour // 通知邮件在队列里的寿命（不含任何码，送不到也不重要到要无限重试）

// notify 发一封账号安全通知。不含任何验证码、动态码、恢复码或令牌。
func (s *Service) notify(tx *sql.Tx, to, what string, now time.Time) error {
	subj := fmt.Sprintf("【%s】账号安全通知", s.o.SiteName)
	body := fmt.Sprintf("站点：%s\n账号：%s\n变更：%s\n时间：%s\n\n如果这不是你本人的操作，请立即联系管理员。本邮件不含任何验证码。\n",
		s.o.SiteName, MaskEmail(to), what, now.Format("2006-01-02 15:04:05 -0700"))
	return s.mail.Enqueue(tx, to, subj, body, now.Add(noticeTTL))
}

// rotate 作废本账号的全部会话与挑战（含当前会话），再发一个新的管理会话：改了登录要素之后，
// 旧令牌、旧防伪令牌与绑在旧防伪令牌上的挑战一概不再有效。
func (s *Service) rotate(tx *sql.Tx, acct int64, now time.Time) (string, error) {
	if _, err := tx.Exec(`delete from web_sessions where account_id = ?`, acct); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`delete from login_challenges where account_id = ?`, acct); err != nil {
		return "", err
	}
	return s.newSession(tx, acct, StageFull, now)
}

// newRecoveryCodes 生成 10 个恢复码，替换本账号原有的全部恢复码（用过的、没用过的都删）。
func (s *Service) newRecoveryCodes(tx *sql.Tx, acct int64) ([]string, error) {
	codes := make([]string, 10)
	for i := range codes {
		raw, err := randToken(9)
		if err != nil {
			return nil, err
		}
		raw = strings.ToLower(strings.NewReplacer("-", "x", "_", "y").Replace(raw))
		codes[i] = raw[:4] + "-" + raw[4:8] + "-" + raw[8:12]
	}
	if _, err := tx.Exec(`delete from recovery_codes where account_id = ?`, acct); err != nil {
		return nil, err
	}
	for _, c := range codes {
		if _, err := tx.Exec(`insert into recovery_codes(account_id, code_mac) values(?, ?)`, acct, s.recoveryMAC(acct, c)); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

func (s *Service) recoveryMAC(acct int64, code string) []byte {
	return s.keys.MAC("recovery-code", s.seedAD(acct), []byte(code))
}

// normRecoveryCode 规范化手输的恢复码：去空白、转小写，12 个字符时补上分隔符。
func normRecoveryCode(c string) string {
	c = strings.ToLower(strings.Join(strings.Fields(c), ""))
	if len(c) == 12 && !strings.Contains(c, "-") {
		c = c[:4] + "-" + c[4:8] + "-" + c[8:]
	}
	return c
}

// CodesLeft 返回本账号还没用过的恢复码个数。
func (s *Service) CodesLeft(ctx context.Context, acct int64) (n int, err error) {
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		return tx.QueryRow(`select count(*) from recovery_codes where account_id = ? and used_at = 0`, acct).Scan(&n)
	})
	return
}

// StartSecure 为本会话发起一项账号安全操作的邮件确认。码绑定用途与本会话的防伪令牌：
// 换了会话就得重来。更换邮箱时 newEmail 是新地址，新旧两个地址各收一码。
// 返回的 Challenge.Held 为真表示这一次没有发信（间隔不足或配额用尽）。
func (s *Service) StartSecure(ctx context.Context, sess *Session, purpose, newEmail, source string) (*Challenge, error) {
	if sess == nil || sess.Stage != StageFull {
		return nil, ErrNoSession
	}
	switch purpose {
	case PurposeTOTPRebind, PurposeTOTPDisable, PurposeRecoveryCodes:
		if !sess.TOTP {
			return nil, ErrTOTPState
		}
	case PurposeEmailOld:
		norm, err := NormalizeEmail(newEmail)
		if err != nil {
			return nil, err
		}
		if norm == sess.Email {
			return nil, ErrSameEmail
		}
		// 更换邮箱要发两封信：任何一封这次没发出，都照实报告。
		chNew, err := s.start(ctx, PurposeEmailNew, norm, sess.CSRF, source, sess.AccountID)
		if err != nil {
			return nil, err
		}
		ch, err := s.Start(ctx, purpose, sess.Email, sess.CSRF, source)
		if err == nil && ch != nil && chNew != nil && chNew.Held {
			ch.Held = true
		}
		return ch, err
	default:
		return nil, errors.New("auth: 未知的账号安全操作")
	}
	return s.Start(ctx, purpose, sess.Email, sess.CSRF, source)
}

// mailProof 是 stepUp 要核对的一项邮件挑战。emailMAC 非空时还要求挑战发往的正是这个地址。
type mailProof struct {
	purpose, code string
	emailMAC      []byte
}

// stepUp 在一个事务里核对本会话的邮件挑战与当前动态码（账号已开启动态码时，或 needTOTP 时）。
// 全部成立才消费挑战、记下动态码的时间步；任何一项不成立，所涉挑战各扣一次失败计数并返回
// errCountedBadCode（调用方提交事务、对外报 ErrBadCode）。返回账号的动态码状态。
func (s *Service) stepUp(tx *sql.Tx, sess *Session, mails []mailProof, totp string, needTOTP bool, now time.Time) (int, error) {
	var st, dis int
	var sealed []byte
	var last uint64
	if err := tx.QueryRow(`select totp_state, totp_seed, totp_last_step, disabled from accounts where id = ?`, sess.AccountID).Scan(&st, &sealed, &last, &dis); err != nil {
		return 0, err
	}
	if dis != 0 {
		return 0, ErrNoSession
	}
	if needTOTP && st != 2 {
		return 0, ErrTOTPState
	}
	bkey := hashToken(sess.CSRF)
	ok := true
	var ids []string
	for _, m := range mails {
		cur, err := s.currentChallenge(tx, bkey, m.purpose)
		if err != nil {
			return 0, err
		}
		id, stored := "none", []byte("none")
		if cur != nil {
			id, stored = cur.id, cur.codeMAC
		}
		match := subtle.ConstantTimeCompare(s.codeMAC(id, m.code), stored) == 1
		if cur == nil || cur.consumed != 0 || cur.expires <= now.Unix() || cur.attempts <= 0 {
			ok = false
			continue
		}
		ids = append(ids, cur.id)
		if !match || cur.accountID != sess.AccountID || (m.emailMAC != nil && subtle.ConstantTimeCompare(cur.emailMAC, m.emailMAC) != 1) {
			ok = false
		}
	}
	var step uint64
	if st == 2 {
		// 动态码另有按账号的限速：每个挑战最多 5 次，挑战又可重发，这里再兜一层。
		if !s.lim.allow(fmt.Sprintf("stepup/%d", sess.AccountID), Limit{N: 10, Window: 15 * time.Minute}, now) {
			return 0, ErrTooManyTries
		}
		seed, err := s.keys.Box("totp-seed").Open(sealed, s.seedAD(sess.AccountID))
		if err != nil {
			return 0, errors.New("auth: 动态码种子解不开")
		}
		var verr error
		if step, verr = VerifyTOTP(seed, totp, now, s.o.TOTPSkew, last); verr != nil {
			ok = false
		}
	}
	if !ok {
		for _, id := range ids {
			if _, err := tx.Exec(`update login_challenges set attempts_left = attempts_left - 1 where id = ? and attempts_left > 0`, id); err != nil {
				return 0, err
			}
		}
		return st, errCountedBadCode
	}
	for _, id := range ids {
		res, err := tx.Exec(`update login_challenges set consumed = 1 where id = ? and consumed = 0 and attempts_left > 0 and expires_at > ?`, id, now.Unix())
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return 0, ErrBadCode
		}
	}
	if st == 2 {
		if _, err := tx.Exec(`update accounts set totp_last_step = ? where id = ?`, step, sess.AccountID); err != nil {
			return 0, err
		}
	}
	return st, nil
}

// update 跑一个带 stepUp 的事务：码不对时提交失败计数并返回 ErrBadCode。
func (s *Service) update(ctx context.Context, fn func(tx *sql.Tx) error) error {
	var bad bool
	err := s.db.Update(ctx, func(tx *sql.Tx) error {
		err := fn(tx)
		if errors.Is(err, errCountedBadCode) {
			bad = true
			return nil
		}
		return err
	})
	if err == nil && bad {
		return ErrBadCode
	}
	return err
}

func (s *Service) setup(acct int64, email string, tx *sql.Tx, now time.Time) (*TOTPSetup, error) {
	seed, err := NewTOTPSecret()
	if err != nil {
		return nil, err
	}
	sealed, err := s.keys.Box("totp-seed").Seal(seed, s.seedAD(acct))
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`update accounts set totp_pending = ?, updated_at = ? where id = ?`, sealed, now.Unix(), acct); err != nil {
		return nil, err
	}
	s.pmu.Lock()
	s.pending[acct] = now
	s.pmu.Unlock()
	return &TOTPSetup{URI: TOTPURI(s.o.SiteName, email, seed), Secret: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed)}, nil
}

// BeginRebind 核对“更换认证器”的邮件码与当前动态码，生成新种子。新种子先作待确认，
// 在 ConfirmTOTP 用新认证器上的首码确认之前，旧认证器照常有效。
func (s *Service) BeginRebind(ctx context.Context, sess *Session, emailCode, totp string) (*TOTPSetup, error) {
	if sess == nil || sess.Stage != StageFull {
		return nil, ErrNoSession
	}
	now := s.now()
	var out *TOTPSetup
	err := s.update(ctx, func(tx *sql.Tx) error {
		if _, err := s.stepUp(tx, sess, []mailProof{{purpose: PurposeTOTPRebind, code: emailCode}}, totp, true, now); err != nil {
			return err
		}
		var err error
		out, err = s.setup(sess.AccountID, sess.Email, tx, now)
		return err
	})
	return out, err
}

// RecoverSetup 在受限恢复会话里生成新种子（可重复：二维码丢了就再生成一份，以最后一份为准）。
func (s *Service) RecoverSetup(ctx context.Context, sess *Session) (*TOTPSetup, error) {
	if sess == nil || sess.Stage != StageRecover {
		return nil, ErrNoSession
	}
	now := s.now()
	if !s.lim.allow(fmt.Sprintf("enroll/%d", sess.AccountID), Limit{N: 10, Window: 15 * time.Minute}, now) {
		return nil, ErrTooManyTries
	}
	var out *TOTPSetup
	err := s.db.Update(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = s.setup(sess.AccountID, sess.Email, tx, now)
		return err
	})
	return out, err
}

// DisableTOTP 关闭动态码：须本会话的“关闭”邮件码加当前动态码——单凭邮件关不掉（T17）。
// 关闭后种子与恢复码作废，本账号的全部会话退出，返回当前浏览器的新会话令牌，并通知本人。
func (s *Service) DisableTOTP(ctx context.Context, sess *Session, emailCode, totp string) (string, error) {
	if sess == nil || sess.Stage != StageFull {
		return "", ErrNoSession
	}
	now := s.now()
	var tok string
	err := s.update(ctx, func(tx *sql.Tx) error {
		if _, err := s.stepUp(tx, sess, []mailProof{{purpose: PurposeTOTPDisable, code: emailCode}}, totp, true, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`update accounts set totp_state = 0, totp_seed = null, totp_pending = null, updated_at = ? where id = ?`, now.Unix(), sess.AccountID); err != nil {
			return err
		}
		if _, err := tx.Exec(`delete from recovery_codes where account_id = ?`, sess.AccountID); err != nil {
			return err
		}
		var err error
		if tok, err = s.rotate(tx, sess.AccountID, now); err != nil {
			return err
		}
		return s.notify(tx, sess.Email, "关闭了动态码二次验证，恢复码随之作废；其他浏览器上的会话已退出", now)
	})
	return tok, err
}

// RenewCodes 重新生成恢复码（须邮件码加当前动态码）。旧恢复码全部作废。
func (s *Service) RenewCodes(ctx context.Context, sess *Session, emailCode, totp string) ([]string, error) {
	if sess == nil || sess.Stage != StageFull {
		return nil, ErrNoSession
	}
	now := s.now()
	var codes []string
	err := s.update(ctx, func(tx *sql.Tx) error {
		if _, err := s.stepUp(tx, sess, []mailProof{{purpose: PurposeRecoveryCodes, code: emailCode}}, totp, true, now); err != nil {
			return err
		}
		var err error
		if codes, err = s.newRecoveryCodes(tx, sess.AccountID); err != nil {
			return err
		}
		return s.notify(tx, sess.Email, "重新生成了恢复码，旧的恢复码全部作废", now)
	})
	return codes, err
}

// ChangeEmail 更换登录邮箱：原地址与新地址各一码都要对，账号已开启动态码时还要当前动态码。
// 改完后本账号的全部会话退出，返回当前浏览器的新会话令牌，并通知原地址。
func (s *Service) ChangeEmail(ctx context.Context, sess *Session, newEmail, oldCode, newCode, totp string) (string, error) {
	if sess == nil || sess.Stage != StageFull {
		return "", ErrNoSession
	}
	norm, err := NormalizeEmail(newEmail)
	if err != nil {
		return "", ErrBadCode
	}
	now := s.now()
	var tok string
	err = s.update(ctx, func(tx *sql.Tx) error {
		proofs := []mailProof{{purpose: PurposeEmailOld, code: oldCode}, {purpose: PurposeEmailNew, code: newCode, emailMAC: s.keys.MAC("email", []byte(norm))}}
		if _, err := s.stepUp(tx, sess, proofs, totp, false, now); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`select count(*) from accounts where email = ?`, norm).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrExists
		}
		if _, err := tx.Exec(`update accounts set email = ?, updated_at = ? where id = ?`, norm, now.Unix(), sess.AccountID); err != nil {
			return err
		}
		var err error
		if tok, err = s.rotate(tx, sess.AccountID, now); err != nil {
			return err
		}
		return s.notify(tx, sess.Email, "登录邮箱已改为 "+MaskEmail(norm)+"，此后验证码发往新地址；其他浏览器上的会话已退出", now)
	})
	return tok, err
}

// RecoverWithCode 用一枚未用的恢复码把受限凭据（邮件码刚通过、动态码待验）换成受限恢复会话（WEB-03：
// 丢失认证器时，新鲜邮件验证码加一枚未使用恢复码进入受限恢复流程）。恢复码在条件更新里消费，
// 同一枚码并发提交只有一次成功；码不对扣受限凭据的试错次数。
func (s *Service) RecoverWithCode(ctx context.Context, token, code string) (string, error) {
	now := s.now()
	id := hashToken(token)
	code = normRecoveryCode(code)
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
		var email string
		var st, dis int
		if err := tx.QueryRow(`select email, totp_state, disabled from accounts where id = ?`, acct).Scan(&email, &st, &dis); err != nil {
			return err
		}
		if stage != StageTOTP || !now.Before(time.Unix(max, 0)) || attempts <= 0 || st != 2 || dis != 0 || !s.lim.peek(secondKey(acct), s.o.SecondFactorFails, now) {
			fail = ErrNoSession
			_, err := tx.Exec(`delete from web_sessions where id = ? and stage = ?`, id, StageTOTP)
			return err
		}
		res, err := tx.Exec(`update recovery_codes set used_at = ? where account_id = ? and code_mac = ? and used_at = 0`, now.Unix(), acct, s.recoveryMAC(acct, code))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			fail = ErrBadCode
			s.lim.allow(secondKey(acct), s.o.SecondFactorFails, now)
			if attempts <= 1 {
				_, err := tx.Exec(`delete from web_sessions where id = ?`, id)
				return err
			}
			_, err := tx.Exec(`update web_sessions set attempts_left = attempts_left - 1 where id = ?`, id)
			return err
		}
		if _, err := tx.Exec(`delete from web_sessions where id = ?`, id); err != nil {
			return err
		}
		if out, err = s.newSession(tx, acct, StageRecover, now); err != nil {
			return err
		}
		var left int
		if err := tx.QueryRow(`select count(*) from recovery_codes where account_id = ? and used_at = 0`, acct).Scan(&left); err != nil {
			return err
		}
		return s.notify(tx, email, fmt.Sprintf("用了一枚恢复码进入恢复流程（还剩 %d 枚）", left), now)
	})
	if err != nil {
		return "", err
	}
	if fail != nil {
		return "", fail
	}
	return out, nil
}

// ConsoleRecover 是邮箱与认证器都失去时的恢复（WEB-03），只在网关主机的控制台上用：核验并消费
// 安装时登记的独立恢复凭据，清掉账号的动态码、恢复码、全部会话与挑战；newEmail 非空时同时改登录邮箱。
// 通知原地址（改了邮箱时也通知新地址）。凭据用掉后须重新生成。
func (s *Service) ConsoleRecover(ctx context.Context, email, credential, newEmail string) (*Account, error) {
	norm, err := NormalizeEmail(email)
	if err != nil {
		return nil, err
	}
	var nnorm string
	if newEmail != "" {
		if nnorm, err = NormalizeEmail(newEmail); err != nil {
			return nil, err
		}
		if nnorm == norm {
			return nil, ErrSameEmail
		}
	}
	now := s.now()
	var a *Account
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		var mac []byte
		err := tx.QueryRow(`select mac from recovery_credential where id = 1`).Scan(&mac)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		want := s.keys.MAC("recovery-credential", []byte(strings.TrimSpace(credential)))
		if subtle.ConstantTimeCompare(mac, want) != 1 {
			return ErrBadCredential
		}
		if a, _, err = scanAccount(tx.QueryRow(`select `+accountCols+` from accounts where email = ?`, norm)); errors.Is(err, sql.ErrNoRows) {
			return ErrNoAccount
		} else if err != nil {
			return err
		}
		if nnorm != "" {
			var n int
			if err := tx.QueryRow(`select count(*) from accounts where email = ?`, nnorm).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return ErrExists
			}
		}
		if _, err := tx.Exec(`delete from recovery_credential`); err != nil {
			return err
		}
		to := a.Email
		if nnorm != "" {
			to = nnorm
		}
		if _, err := tx.Exec(`update accounts set email = ?, totp_state = 0, totp_seed = null, totp_pending = null, updated_at = ? where id = ?`, to, now.Unix(), a.ID); err != nil {
			return err
		}
		for _, q := range []string{`delete from recovery_codes where account_id = ?`, `delete from web_sessions where account_id = ?`, `delete from login_challenges where account_id = ?`} {
			if _, err := tx.Exec(q, a.ID); err != nil {
				return err
			}
		}
		what := "管理员在网关控制台用独立恢复凭据清除了动态码与恢复码，全部会话已退出"
		if nnorm != "" {
			what += "；登录邮箱已改为 " + MaskEmail(nnorm)
			if err := s.notify(tx, nnorm, what, now); err != nil {
				return err
			}
		}
		if err := s.notify(tx, a.Email, what, now); err != nil {
			return err
		}
		a.Email, a.TOTP = to, false
		return nil
	})
	if err != nil {
		return nil, err
	}
	return a, nil
}

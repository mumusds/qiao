package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// 挑战的用途。验证码绑定用途：登录用的码不能拿去开启动态码，换绑的码不能拿去关闭（WEB-02、WEB-03）。
const (
	PurposeLogin         = "login"
	PurposeTOTPEnroll    = "totp_enroll"
	PurposeTOTPRebind    = "totp_rebind"    // 更换认证器
	PurposeTOTPDisable   = "totp_disable"   // 关闭动态码
	PurposeRecoveryCodes = "recovery_codes" // 重新生成恢复码
	PurposeEmailOld      = "email_old"      // 更换邮箱：发到原地址的一码
	PurposeEmailNew      = "email_new"      // 更换邮箱：发到新地址的一码
)

var purposeText = map[string]string{PurposeLogin: "登录管理后台", PurposeTOTPEnroll: "开启动态码二次验证",
	PurposeTOTPRebind: "更换认证器", PurposeTOTPDisable: "关闭动态码二次验证", PurposeRecoveryCodes: "重新生成恢复码",
	PurposeEmailOld: "更换登录邮箱（向原地址确认）", PurposeEmailNew: "更换登录邮箱（确认新地址）"}

// Challenge 是给页面显示的挑战信息。它只由“这个浏览器最近一次发起”的记录推出，
// 对白名单、未知、停用、被限流的邮箱完全一样（WEB-02：一致的外部提示）。
type Challenge struct {
	Masked    string
	ExpiresAt time.Time
	ResendAt  time.Time
	// Held：这一次没有发信，因为距上次发送不足重发间隔，或发信配额已用尽。配额对真实与未知的邮箱同样计数，
	// 所以它同样不反映邮箱是否存在。页面据此告诉用户“没有重发”，免得他一直等一封不会来的邮件。
	Held bool
}

type chRow struct {
	id        string
	accountID int64
	emailMAC  []byte
	codeMAC   []byte
	expires   int64
	attempts  int
	sends     int
	lastSent  int64
	consumed  int
	created   int64
}

func (s *Service) currentChallenge(tx *sql.Tx, browser []byte, purpose string) (*chRow, error) {
	var c chRow
	err := tx.QueryRow(`select id, account_id, email_mac, code_mac, expires_at, attempts_left, sends, last_sent_at, consumed, created_at
		from login_challenges where browser = ? and purpose = ? order by created_at desc, id desc limit 1`, browser, purpose).
		Scan(&c.id, &c.accountID, &c.emailMAC, &c.codeMAC, &c.expires, &c.attempts, &c.sends, &c.lastSent, &c.consumed, &c.created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &c, err
}

func (s *Service) codeMAC(id, code string) []byte {
	return s.keys.MAC("login-code", []byte(id), []byte(code))
}

func (s *Service) mailBody(purpose, code string) (subject, body string) {
	subject = fmt.Sprintf("【%s】验证码", s.o.SiteName)
	body = fmt.Sprintf("用途：%s\n站点：%s\n验证码：%s\n\n%d 分钟内有效，只能使用一次。\n如果这不是你本人的操作，无需处理；请不要把验证码告诉任何人。\n",
		purposeText[purpose], s.o.SiteName, code, int(s.o.CodeTTL/time.Minute))
	return
}

// Start 为（邮箱、浏览器）发起或重发一个挑战（WEB-01、WEB-02）。
//
//   - 同一浏览器对同一邮箱在有效期内再次发起，视为重发：间隔不足 ResendAfter 时什么也不做；
//     否则换新码（旧码作废），失败计数不清零。
//   - 不同浏览器各有各的挑战，互不作废：陌生请求不能让别人正在用的挑战失效。
//   - 未知、停用、被限流的邮箱得到一条永远验证不过的占位记录，不发信；返回值与真实账号无法区分。
//
// 返回的错误只表示服务自身出了问题（例如库不可写），不反映邮箱是否存在。
func (s *Service) Start(ctx context.Context, purpose, email, browser, source string) (*Challenge, error) {
	return s.start(ctx, purpose, email, browser, source, 0)
}

// start 是 Start 的实现。owner 为 0 时按邮箱找账号；不为 0 时（更换邮箱的新地址）挑战归 owner，
// 但新地址已被任何账号使用、或 owner 已停用时，只建占位记录、不发信，对外与成功一样。
func (s *Service) start(ctx context.Context, purpose, email, browser, source string, owner int64) (*Challenge, error) {
	now := s.now()
	norm, nerr := NormalizeEmail(email)
	if nerr != nil {
		norm = "invalid:" + clipBytes(email, 200) // 当作未知邮箱处理，对外不区分
	}
	bkey := hashToken(browser)
	emailMAC := s.keys.MAC("email", []byte(norm))
	code, err := newCode(s.o.CodeDigits)
	if err != nil {
		return nil, err
	}
	decoy, err := randToken(32)
	if err != nil {
		return nil, err
	}
	var view Challenge
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		var acct int64
		var dis int
		if nerr == nil {
			switch err := tx.QueryRow(`select id, disabled from accounts where email = ?`, norm).Scan(&acct, &dis); {
			case errors.Is(err, sql.ErrNoRows):
				if owner != 0 {
					if err := tx.QueryRow(`select id, disabled from accounts where id = ?`, owner).Scan(&acct, &dis); err != nil {
						return err
					}
				}
			case err != nil:
				return err
			case owner != 0:
				acct = 0 // 新地址已被占用
			}
		}
		real := acct != 0 && dis == 0
		cur, err := s.currentChallenge(tx, bkey, purpose)
		if err != nil {
			return err
		}
		resend := cur != nil && cur.consumed == 0 && cur.expires > now.Unix() && subtle.ConstantTimeCompare(cur.emailMAC, emailMAC) == 1
		if resend && now.Unix() < cur.lastSent+int64(s.o.ResendAfter/time.Second) {
			view = Challenge{ExpiresAt: time.Unix(cur.expires, 0), ResendAt: time.Unix(cur.lastSent, 0).Add(s.o.ResendAfter), Held: true}
			return nil
		}
		// 配额对真实与未知邮箱同样计数，行为因此一致。先看全部三项都有余量，再各记一次。
		akey, skey := fmt.Sprintf("send/a/%x", emailMAC), "send/s/"+source
		allowed := s.lim.peek(akey, s.o.AccountSends, now) && s.lim.peek(skey, s.o.SourceSends, now) && s.lim.peek("send/g", s.o.GlobalSends, now)
		if allowed {
			s.lim.allow(akey, s.o.AccountSends, now)
			s.lim.allow(skey, s.o.SourceSends, now)
			s.lim.allow("send/g", s.o.GlobalSends, now)
		}
		if resend {
			if !allowed {
				view = Challenge{ExpiresAt: time.Unix(cur.expires, 0), ResendAt: now.Add(s.o.ResendAfter), Held: true}
				return nil
			}
			// 新码有自己的有效期，但整个挑战从创建起不超过两倍有效期；失败计数保持不变。
			exp := min(now.Add(s.o.CodeTTL).Unix(), cur.created+2*int64(s.o.CodeTTL/time.Second))
			mac := []byte(decoy)
			if cur.accountID != 0 && real {
				mac = s.codeMAC(cur.id, code)
			}
			if _, err := tx.Exec(`update login_challenges set code_mac = ?, sends = sends + 1, last_sent_at = ?, expires_at = ? where id = ?`, mac, now.Unix(), exp, cur.id); err != nil {
				return err
			}
			view = Challenge{ExpiresAt: time.Unix(exp, 0), ResendAt: now.Add(s.o.ResendAfter)}
			if cur.accountID != 0 && real {
				subj, body := s.mailBody(purpose, code)
				return s.mail.Enqueue(tx, norm, subj, body, time.Unix(exp, 0))
			}
			return nil
		}
		// 新挑战：本浏览器此前的挑战作废（一个浏览器同一用途同时只有一个）。
		if _, err := tx.Exec(`delete from login_challenges where browser = ? and purpose = ?`, bkey, purpose); err != nil {
			return err
		}
		if _, err := tx.Exec(`delete from login_challenges where expires_at <= ?`, now.Unix()-3600); err != nil {
			return err
		}
		if !allowed {
			// 发信配额已用尽：不发信，也不再建占位记录——否则换着浏览器标识来的请求每个都能在库里留一行。
			// 没有记录与占位记录对外一样：提交什么码都是“不正确或已失效”。
			view = Challenge{ExpiresAt: now.Add(s.o.CodeTTL), ResendAt: now.Add(s.o.ResendAfter), Held: true}
			return nil
		}
		if real {
			var active int
			if err := tx.QueryRow(`select count(*) from login_challenges where account_id = ? and consumed = 0 and expires_at > ?`, acct, now.Unix()).Scan(&active); err != nil {
				return err
			}
			allowed = active < s.o.MaxActive
		}
		id, err := randToken(18)
		if err != nil {
			return err
		}
		owner, mac := int64(0), []byte(decoy)
		if real && allowed {
			owner, mac = acct, s.codeMAC(id, code)
		}
		exp := now.Add(s.o.CodeTTL)
		if _, err := tx.Exec(`insert into login_challenges(id, account_id, purpose, browser, email_mac, code_mac, expires_at, attempts_left, last_sent_at, created_at)
			values(?,?,?,?,?,?,?,?,?,?)`, id, owner, purpose, bkey, emailMAC, mac, exp.Unix(), s.o.CodeAttempts, now.Unix(), now.Unix()); err != nil {
			return err
		}
		view = Challenge{ExpiresAt: exp, ResendAt: now.Add(s.o.ResendAfter)}
		if owner != 0 {
			subj, body := s.mailBody(purpose, code)
			return s.mail.Enqueue(tx, norm, subj, body, exp)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	view.Masked = MaskEmail(clipBytes(email, 254))
	return &view, nil
}

// Pending 给出这个浏览器当前挑战的显示信息；没有时返回 nil。
func (s *Service) Pending(ctx context.Context, purpose, browser string) (c *Challenge, err error) {
	now := s.now().Unix()
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		cur, err := s.currentChallenge(tx, hashToken(browser), purpose)
		if err != nil || cur == nil || cur.consumed != 0 || cur.expires <= now {
			return err
		}
		c = &Challenge{ExpiresAt: time.Unix(cur.expires, 0), ResendAt: time.Unix(cur.lastSent, 0).Add(s.o.ResendAfter)}
		return nil
	})
	return
}

// consume 核对并消费这个浏览器的当前挑战。成功返回所属账号。
// 任何不成立——没有挑战、已消费、已过期、次数用尽、码不对、占位记录——对外都是同一个 ErrBadCode；
// 码不对时扣一次失败计数。同一挑战并发提交正确的码，只有一个事务能消费成功。
func (s *Service) consume(tx *sql.Tx, purpose, browser, code string, now time.Time) (int64, error) {
	cur, err := s.currentChallenge(tx, hashToken(browser), purpose)
	if err != nil {
		return 0, err
	}
	id, stored := "none", []byte("none")
	if cur != nil {
		id, stored = cur.id, cur.codeMAC
	}
	match := subtle.ConstantTimeCompare(s.codeMAC(id, code), stored) == 1 // 没有挑战时也算一遍，耗时相近
	if cur == nil || cur.consumed != 0 || cur.expires <= now.Unix() || cur.attempts <= 0 {
		return 0, ErrBadCode
	}
	if !match || cur.accountID == 0 {
		if _, err := tx.Exec(`update login_challenges set attempts_left = attempts_left - 1 where id = ? and attempts_left > 0`, cur.id); err != nil {
			return 0, err
		}
		return 0, errCountedBadCode
	}
	res, err := tx.Exec(`update login_challenges set consumed = 1 where id = ? and consumed = 0 and attempts_left > 0 and expires_at > ?`, cur.id, now.Unix())
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, ErrBadCode
	}
	return cur.accountID, nil
}

// errCountedBadCode 在事务内表示“码不对，失败计数已扣”：事务要提交，对外仍是 ErrBadCode。
var errCountedBadCode = errors.New("auth: bad code (counted)")

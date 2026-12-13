package auth

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

// WEB-02：控制了邮箱的人反复过邮件码换新的受限凭据，也只能在窗口内错有限次；窗口过去后正确的码照常登录。
func TestSecondFactorLockoutAcrossSessions(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.AccountSends = Limit{N: 100, Window: 15 * time.Minute} // 只看第二步的累计上限
		o.SourceSends = Limit{N: 100, Window: 15 * time.Minute}
	})
	_, seed, _ := e.totpUser("a@x.test", "b")
	wrong := 0
	for i := 0; i < 4 && wrong < 100; i++ {
		lr := e.login("a@x.test", "c")
		for j := 0; j < 5; j++ {
			_, err := e.s.VerifyTOTP(bg, lr.Token, "000000")
			if errors.Is(err, ErrBadCode) {
				wrong++
				continue
			}
			if !errors.Is(err, ErrNoSession) {
				t.Fatalf("第 %d 轮第 %d 次: %v", i, j, err)
			}
			break
		}
		e.advance(61 * time.Second)
	}
	if wrong != 10 {
		t.Fatalf("15 分钟内被当作错码计数的次数 = %d，应为 10", wrong)
	}
	// 上限内：正确的码也不收，受限凭据作废。
	lr := e.login("a@x.test", "d")
	if _, err := e.s.VerifyTOTP(bg, lr.Token, hotp(seed, stepOf(e.clock()))); !errors.Is(err, ErrNoSession) {
		t.Fatalf("到上限后仍可提交: %v", err)
	}
	// 恢复码共用同一个计数。
	e.advance(61 * time.Second)
	lr = e.login("a@x.test", "d")
	if _, err := e.s.RecoverWithCode(bg, lr.Token, "AAAA-BBBB-CCCC"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("到上限后恢复码仍可试: %v", err)
	}
	e.advance(16 * time.Minute)
	if _, err := e.fullLogin("a@x.test", "e", seed); err != nil {
		t.Fatalf("窗口过去后正确的码: %v", err)
	}
}

// WEB-03：换认证器时待确认的新种子过期后不能再确认，旧认证器照常有效；网关重启（另一个 Service）同样按过期处理。
func TestPendingSeedExpires(t *testing.T) {
	e := newEnv(t, nil)
	tok, seed, _ := e.totpUser("a@x.test", "b")
	begin := func() (*Session, []byte) {
		t.Helper()
		se := e.sess(tok)
		if err := e.s.StartSecure(bg, se, PurposeTOTPRebind, "", "s"); err != nil {
			t.Fatal(err)
		}
		setup, err := e.s.BeginRebind(bg, se, e.mail.last(t, "a@x.test"), hotp(seed, stepOf(e.clock())))
		if err != nil {
			t.Fatalf("开始换绑: %v", err)
		}
		ns, _ := decodeSecret(setup.Secret)
		return se, ns
	}
	se, newSeed := begin()
	e.advance(16 * time.Minute)
	se = e.sess(func() string { tk, err := e.fullLogin("a@x.test", "b2", seed); mustNil(t, err); return tk }())
	if _, _, err := e.s.ConfirmTOTP(bg, se, hotp(newSeed, stepOf(e.clock()))); !errors.Is(err, ErrPendingExpired) {
		t.Fatalf("过期后确认: %v", err)
	}
	var pending []byte
	mustNil(t, e.db.View(bg, func(tx *sql.Tx) error {
		return tx.QueryRow(`select totp_pending from accounts where email = 'a@x.test'`).Scan(&pending)
	}))
	if pending != nil {
		t.Error("过期的待确认种子没有清掉")
	}
	e.advance(time.Minute)
	if _, err := e.fullLogin("a@x.test", "b3", seed); err != nil {
		t.Fatalf("旧认证器应照常有效: %v", err)
	}
}

// AUD：没有登录身份的记录再多，也冲不掉账号的操作记录。
func TestOpsRetentionKeepsAccountRecords(t *testing.T) {
	e := newEnv(t, nil)
	mustNil(t, e.s.Log(bg, Op{Actor: "a@x.test", Role: "admin", Action: "account.add", Result: "ok"}))
	mustNil(t, e.db.Update(bg, func(tx *sql.Tx) error {
		_, err := tx.Exec(`with recursive n(i) as (select 1 union all select i+1 from n where i < ?)
			insert into web_ops(at, actor, role, action, object, result, detail, source) select 0, '-', '', 'request.forged', '', 'denied', '', '' from n`, opsKeep+600)
		return err
	}))
	for i := 0; i < 256; i++ { // 至少跨过一次清理
		mustNil(t, e.s.Log(bg, Op{Action: "request.forged", Result: "denied"}))
	}
	var kept, anon int
	mustNil(t, e.db.View(bg, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`select count(*) from web_ops where role <> ''`).Scan(&kept); err != nil {
			return err
		}
		return tx.QueryRow(`select count(*) from web_ops where role = ''`).Scan(&anon)
	}))
	if kept != 1 {
		t.Errorf("账号的操作记录剩 %d 条，应为 1", kept)
	}
	if anon > opsKeep+256 {
		t.Errorf("没有登录身份的记录剩 %d 条，应不超过 %d", anon, opsKeep+256)
	}
}

func mustNil(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

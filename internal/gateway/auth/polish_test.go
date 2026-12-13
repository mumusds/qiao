package auth

import (
	"database/sql"
	"errors"
	"fmt"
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
		if _, err := e.s.StartSecure(bg, se, PurposeTOTPRebind, "", "s"); err != nil {
			t.Fatal(err)
		}
		setup, err := e.s.BeginRebind(bg, se, e.mail.last(t, "a@x.test"), hotp(seed, stepOf(e.clock())))
		if err != nil {
			t.Fatalf("开始换绑: %v", err)
		}
		ns, _ := decodeSecret(setup.Secret)
		return se, ns
	}
	_, newSeed := begin()
	e.advance(16 * time.Minute)
	se := e.sess(func() string { tk, err := e.fullLogin("a@x.test", "b2", seed); mustNil(t, err); return tk }())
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

// WEB-02：发信配额用尽后不再往库里加占位记录；间隔不足或配额用尽时如实说“没有发”，对未知邮箱同样。
func TestQuotaExhaustedLeavesNoRows(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.SourceSends = Limit{N: 2, Window: 15 * time.Minute} })
	e.account("a@x.test", RoleAdmin)
	rows := func() (n int) {
		mustNil(t, e.db.View(bg, func(tx *sql.Tx) error { return tx.QueryRow(`select count(*) from login_challenges`).Scan(&n) }))
		return
	}
	for i, email := range []string{"a@x.test", "nobody@x.test"} {
		if c := e.start(email, fmt.Sprintf("browser-%d", i)); c.Held {
			t.Fatalf("配额内的第 %d 次被说成没有发", i)
		}
	}
	if c := e.start("a@x.test", "browser-0"); !c.Held {
		t.Error("间隔不足的重发应标为没有发")
	}
	before := rows()
	for i := 0; i < 50; i++ {
		for _, email := range []string{"a@x.test", "nobody@x.test"} {
			if c := e.start(email, fmt.Sprintf("fresh-%s-%d", email, i)); !c.Held {
				t.Fatalf("配额用尽后 %s 的第 %d 次没有标为没有发", email, i)
			}
		}
	}
	if after := rows(); after != before {
		t.Errorf("配额用尽后库里的挑战从 %d 行变成 %d 行", before, after)
	}
	if n := e.mail.count(); n != 1 {
		t.Errorf("共发出 %d 封，应只有给真实账号的 1 封", n)
	}
	// 没有记录时提交任何码，与占位记录一样是“不正确或已失效”。
	if _, err := e.s.VerifyLogin(bg, "fresh-a@x.test-0", "00000000", "10.0.0.9"); !errors.Is(err, ErrBadCode) {
		t.Errorf("没有记录时提交验证码: %v", err)
	}
}

// 过了最长寿命的会话与受限凭据，在下一次建会话时清掉（令牌不再出现的也不留在表里）。
func TestExpiredSessionsArePruned(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	e.login("a@x.test", "b1")
	count := func() (n int) {
		mustNil(t, e.db.View(bg, func(tx *sql.Tx) error { return tx.QueryRow(`select count(*) from web_sessions`).Scan(&n) }))
		return
	}
	if count() != 1 {
		t.Fatalf("会话数 %d", count())
	}
	e.advance(9 * time.Hour) // 过了最长寿命 8 小时；旧令牌再也没有出现
	e.login("a@x.test", "b2")
	if n := count(); n != 1 {
		t.Errorf("新登录之后表里有 %d 个会话，过期的那个应已清掉", n)
	}
}

// 按结果数、按结果筛的操作记录直接问库，不受“最近 N 条”的窗口影响。
func TestOpsCountAndFilter(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < 5; i++ {
		mustNil(t, e.s.Log(bg, Op{Actor: "a@x.test", Role: "admin", Action: "access.denied", Result: "denied"}))
	}
	e.advance(25 * time.Hour)
	mustNil(t, e.s.Log(bg, Op{Actor: "a@x.test", Role: "admin", Action: "access.denied", Result: "denied"}))
	for i := 0; i < 300; i++ {
		mustNil(t, e.s.Log(bg, Op{Actor: "a@x.test", Role: "admin", Action: "login", Result: "ok"}))
	}
	if n, err := e.s.CountOps(bg, e.clock().Add(-24*time.Hour).Unix(), "denied"); err != nil || n != 1 {
		t.Errorf("近 24 小时被拒绝 %d 条 %v，应为 1", n, err)
	}
	ops, err := e.s.OpsBy(bg, "denied", 300)
	if err != nil || len(ops) != 6 {
		t.Errorf("按结果筛出 %d 条 %v，应为 6", len(ops), err)
	}
}

package auth

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// totpUser 建一个已开启动态码的账号，返回当前管理会话的令牌、种子与恢复码。
func (e *env) totpUser(email, browser string) (string, []byte, []string) {
	e.t.Helper()
	e.account(email, RoleAdmin)
	r := e.login(email, browser)
	seed, codes, tok := e.enroll(email, browser, r.Token)
	e.advance(16 * time.Minute) // 让发信配额与动态码时间步都走开
	return tok, seed, codes
}

func (e *env) sess(tok string) *Session {
	e.t.Helper()
	se, err := e.s.Session(bg, tok)
	if err != nil {
		e.t.Fatalf("会话: %v", err)
	}
	return se
}

// fullLogin 走邮件码加动态码登录，返回管理会话令牌。
func (e *env) fullLogin(email, browser string, seed []byte) (string, error) {
	e.t.Helper()
	lr := e.login(email, browser)
	if lr.Stage != StageTOTP {
		return lr.Token, nil
	}
	return e.s.VerifyTOTP(bg, lr.Token, hotp(seed, stepOf(e.clock())))
}

// T17：换绑须邮件码加当前动态码；确认新认证器的首码之前旧的照常有效；确认后旧种子、旧恢复码、旧会话作废，并通知本人。
func TestRebind(t *testing.T) {
	e := newEnv(t, nil)
	tok, seed, codes := e.totpUser("a@x.test", "b")
	other, err := e.fullLogin("a@x.test", "b2", seed)
	if err != nil {
		t.Fatal(err)
	}
	e.advance(time.Minute)
	se := e.sess(tok)
	if _, err := e.s.StartSecure(bg, se, PurposeTOTPRebind, "", "s"); err != nil {
		t.Fatal(err)
	}
	mail := e.mail.last(t, "a@x.test")
	// 只有邮件码不够；动态码错也不行，而且两种失败都扣挑战的试错次数。
	for _, bad := range []string{"", "000000"} {
		if _, err := e.s.BeginRebind(bg, se, mail, bad); !errors.Is(err, ErrBadCode) {
			t.Fatalf("动态码 %q: %v", bad, err)
		}
	}
	// 用途绑定：换绑的码不能拿去关闭。
	if _, err := e.s.DisableTOTP(bg, se, mail, hotp(seed, stepOf(e.clock()))); !errors.Is(err, ErrBadCode) {
		t.Fatalf("换绑码用于关闭: %v", err)
	}
	setup, err := e.s.BeginRebind(bg, se, mail, hotp(seed, stepOf(e.clock())))
	if err != nil {
		t.Fatalf("开始换绑: %v", err)
	}
	newSeed, _ := decodeSecret(setup.Secret)
	// 确认之前，旧认证器照常能登录。
	e.advance(time.Minute)
	if _, err := e.fullLogin("a@x.test", "b3", seed); err != nil {
		t.Fatalf("确认前旧认证器: %v", err)
	}
	if _, _, err := e.s.ConfirmTOTP(bg, se, hotp(seed, stepOf(e.clock()))); !errors.Is(err, ErrBadCode) {
		t.Fatalf("用旧认证器的码确认换绑: %v", err)
	}
	newCodes, tok2, err := e.s.ConfirmTOTP(bg, se, hotp(newSeed, stepOf(e.clock())))
	if err != nil || len(newCodes) != 10 {
		t.Fatalf("确认换绑: %v", err)
	}
	for _, old := range []string{tok, other} {
		if _, err := e.s.Session(bg, old); !errors.Is(err, ErrNoSession) {
			t.Errorf("换绑后旧会话仍有效: %v", err)
		}
	}
	if s2 := e.sess(tok2); s2.Stage != StageFull || !s2.TOTP {
		t.Errorf("新会话: %+v", s2)
	}
	// 旧种子不能再登录，新种子可以；旧恢复码不能再用。
	e.advance(time.Minute)
	lr := e.login("a@x.test", "b4")
	if _, err := e.s.VerifyTOTP(bg, lr.Token, hotp(seed, stepOf(e.clock()))); !errors.Is(err, ErrBadCode) {
		t.Errorf("旧种子仍能登录: %v", err)
	}
	if _, err := e.s.RecoverWithCode(bg, lr.Token, codes[0]); !errors.Is(err, ErrBadCode) {
		t.Errorf("旧恢复码仍能用: %v", err)
	}
	if _, err := e.s.VerifyTOTP(bg, lr.Token, hotp(newSeed, stepOf(e.clock()))); err != nil {
		t.Errorf("新种子登录: %v", err)
	}
	if n := e.mail.notices("a@x.test"); len(n) < 2 || !strings.Contains(n[len(n)-1], "更换了认证器") {
		t.Errorf("通知: %q", n)
	}
}

// T17：邮件单独不能关闭已开启的动态码；邮件码加当前动态码才行，关闭后恢复码作废、会话轮换。
func TestDisableNeedsTOTP(t *testing.T) {
	e := newEnv(t, nil)
	tok, seed, codes := e.totpUser("a@x.test", "b")
	se := e.sess(tok)
	if _, err := e.s.StartSecure(bg, se, PurposeTOTPDisable, "", "s"); err != nil {
		t.Fatal(err)
	}
	mail := e.mail.last(t, "a@x.test")
	if _, err := e.s.DisableTOTP(bg, se, mail, ""); !errors.Is(err, ErrBadCode) {
		t.Fatalf("只凭邮件码关闭: %v", err)
	}
	if !e.sess(tok).TOTP {
		t.Fatal("只凭邮件码就关掉了")
	}
	// 恢复码不能代替当前动态码关闭。
	if _, err := e.s.DisableTOTP(bg, se, mail, codes[0]); !errors.Is(err, ErrBadCode) {
		t.Fatalf("恢复码代替动态码: %v", err)
	}
	tok2, err := e.s.DisableTOTP(bg, se, mail, hotp(seed, stepOf(e.clock())))
	if err != nil {
		t.Fatalf("关闭: %v", err)
	}
	if _, err := e.s.Session(bg, tok); !errors.Is(err, ErrNoSession) {
		t.Errorf("关闭后旧令牌仍有效")
	}
	if s2 := e.sess(tok2); s2.TOTP {
		t.Errorf("关闭后仍显示已开启")
	}
	if n, _ := e.s.CodesLeft(bg, se.AccountID); n != 0 {
		t.Errorf("关闭后还剩 %d 个恢复码", n)
	}
	e.advance(time.Minute)
	if lr := e.login("a@x.test", "b2"); lr.Stage != StageFull {
		t.Errorf("关闭后登录仍要动态码")
	}
	// 未开启时这些操作都不能发起。
	if _, err := e.s.StartSecure(bg, e.sess(tok2), PurposeTOTPRebind, "", "s"); !errors.Is(err, ErrTOTPState) {
		t.Errorf("未开启时发起换绑: %v", err)
	}
}

// WEB-03：丢了认证器——新鲜邮件码加一枚未用恢复码进入受限恢复会话，它只能换绑；换绑后旧种子、
// 旧恢复码（含没用过的）、旧会话作废，用过的码不能再用。
func TestRecoveryCodeLogin(t *testing.T) {
	e := newEnv(t, nil)
	tok, seed, codes := e.totpUser("a@x.test", "b")
	lr := e.login("a@x.test", "b2")
	if _, err := e.s.RecoverWithCode(bg, lr.Token, "aaaa-bbbb-cccc"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("错误恢复码: %v", err)
	}
	// 管理会话不能拿来用恢复码（只有刚过邮件码的受限凭据可以）。
	if _, err := e.s.RecoverWithCode(bg, tok, codes[0]); !errors.Is(err, ErrNoSession) {
		t.Fatalf("管理会话用恢复码: %v", err)
	}
	rtok, err := e.s.RecoverWithCode(bg, lr.Token, " "+strings.ToUpper(strings.ReplaceAll(codes[0], "-", ""))+" ")
	if err != nil {
		t.Fatalf("恢复码: %v", err)
	}
	rs := e.sess(rtok)
	if rs.Stage != StageRecover {
		t.Fatalf("阶段 %s", rs.Stage)
	}
	if _, err := e.s.Session(bg, lr.Token); !errors.Is(err, ErrNoSession) {
		t.Error("受限凭据用后仍在")
	}
	// 受限恢复会话不能做管理会话的事。
	if _, err := e.s.StartSecure(bg, rs, PurposeTOTPDisable, "", "s"); !errors.Is(err, ErrNoSession) {
		t.Errorf("恢复会话发起关闭: %v", err)
	}
	// 换绑之前，旧认证器与其他会话照常有效（还没完成恢复）。
	if _, err := e.s.Session(bg, tok); err != nil {
		t.Errorf("换绑前旧会话: %v", err)
	}
	if _, err := e.s.RecoverSetup(bg, rs); err != nil {
		t.Fatal(err)
	}
	setup, err := e.s.RecoverSetup(bg, rs) // 二维码丢了可以再生成一份，以最后一份为准
	if err != nil {
		t.Fatal(err)
	}
	newSeed, _ := decodeSecret(setup.Secret)
	_, full, err := e.s.ConfirmTOTP(bg, rs, hotp(newSeed, stepOf(e.clock())))
	if err != nil {
		t.Fatalf("恢复中确认: %v", err)
	}
	if fs := e.sess(full); fs.Stage != StageFull {
		t.Errorf("确认后阶段 %s", fs.Stage)
	}
	for _, old := range []string{tok, rtok} {
		if _, err := e.s.Session(bg, old); !errors.Is(err, ErrNoSession) {
			t.Errorf("恢复后旧会话仍有效")
		}
	}
	e.advance(time.Minute)
	lr = e.login("a@x.test", "b3")
	if _, err := e.s.VerifyTOTP(bg, lr.Token, hotp(seed, stepOf(e.clock()))); !errors.Is(err, ErrBadCode) {
		t.Errorf("恢复后旧种子仍能登录: %v", err)
	}
	for _, c := range codes[:2] { // 用过的一枚与没用过的一枚
		if _, err := e.s.RecoverWithCode(bg, lr.Token, c); !errors.Is(err, ErrBadCode) {
			t.Errorf("恢复后旧恢复码 %d 仍能用: %v", len(c), err)
		}
	}
	n := e.mail.notices("a@x.test")
	if len(n) < 3 || !strings.Contains(strings.Join(n, "\n"), "用了一枚恢复码") || !strings.Contains(n[len(n)-1], "用恢复码更换了认证器") {
		t.Errorf("通知: %q", n)
	}
	for _, body := range n {
		for _, c := range codes {
			if strings.Contains(body, c) {
				t.Fatal("通知邮件里有恢复码")
			}
		}
	}
}

// T17：同一枚恢复码并发提交，只有一次成功。
func TestRecoveryCodeConcurrent(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.AccountSends = Limit{N: 50, Window: 15 * time.Minute} })
	_, _, codes := e.totpUser("a@x.test", "b")
	const n = 8
	toks := make([]string, n)
	for i := range toks {
		toks[i] = e.login("a@x.test", "c"+string(rune('a'+i))).Token
		e.advance(time.Second)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for _, tk := range toks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.s.RecoverWithCode(bg, tk, codes[3]); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			} else if !errors.Is(err, ErrBadCode) {
				t.Errorf("并发: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("同一恢复码成功了 %d 次", ok)
	}
	if left, _ := e.s.CodesLeft(bg, 1); left != 9 {
		t.Errorf("剩 %d", left)
	}
}

// 受限凭据上恢复码与动态码共用试错次数。
func TestRecoveryCodeAttempts(t *testing.T) {
	e := newEnv(t, nil)
	_, seed, codes := e.totpUser("a@x.test", "b")
	lr := e.login("a@x.test", "c")
	for i := 0; i < 3; i++ {
		e.s.RecoverWithCode(bg, lr.Token, "xxxx-xxxx-xxxx")
	}
	for i := 0; i < 2; i++ {
		e.s.VerifyTOTP(bg, lr.Token, "000000")
	}
	if _, err := e.s.RecoverWithCode(bg, lr.Token, codes[0]); !errors.Is(err, ErrNoSession) {
		t.Errorf("试错用尽后仍可用恢复码: %v", err)
	}
	if _, err := e.s.VerifyTOTP(bg, lr.Token, hotp(seed, stepOf(e.clock()))); !errors.Is(err, ErrNoSession) {
		t.Errorf("试错用尽后仍可提交动态码: %v", err)
	}
}

func TestRenewCodes(t *testing.T) {
	e := newEnv(t, nil)
	tok, seed, codes := e.totpUser("a@x.test", "b")
	se := e.sess(tok)
	if _, err := e.s.StartSecure(bg, se, PurposeRecoveryCodes, "", "s"); err != nil {
		t.Fatal(err)
	}
	mail := e.mail.last(t, "a@x.test")
	if _, err := e.s.RenewCodes(bg, se, mail, ""); !errors.Is(err, ErrBadCode) {
		t.Fatalf("只凭邮件码: %v", err)
	}
	fresh, err := e.s.RenewCodes(bg, se, mail, hotp(seed, stepOf(e.clock())))
	if err != nil || len(fresh) != 10 {
		t.Fatalf("重新生成: %v", err)
	}
	e.advance(time.Minute)
	lr := e.login("a@x.test", "c")
	if _, err := e.s.RecoverWithCode(bg, lr.Token, codes[5]); !errors.Is(err, ErrBadCode) {
		t.Errorf("旧恢复码仍能用")
	}
	if _, err := e.s.RecoverWithCode(bg, lr.Token, fresh[5]); err != nil {
		t.Errorf("新恢复码: %v", err)
	}
}

// T17、WEB-03：更换邮箱须新旧两个地址的码都对，已开启动态码时还要当前动态码；改完通知原地址。
func TestChangeEmail(t *testing.T) {
	e := newEnv(t, nil)
	tok, seed, _ := e.totpUser("a@x.test", "b")
	e.account("taken@x.test", RoleAuditor)
	se := e.sess(tok)
	if _, err := e.s.StartSecure(bg, se, PurposeEmailOld, "A@X.test", "s"); !errors.Is(err, ErrSameEmail) {
		t.Fatalf("同一邮箱: %v", err)
	}
	// 新地址已被别的账号用：对外照常“已发出”，但新地址收不到码，确认不会成功。
	before := e.mail.count()
	if _, err := e.s.StartSecure(bg, se, PurposeEmailOld, "taken@x.test", "s"); err != nil {
		t.Fatal(err)
	}
	if e.mail.count() != before+1 {
		t.Fatalf("向已占用的新地址发了信")
	}
	e.advance(2 * time.Minute)
	if _, err := e.s.StartSecure(bg, se, PurposeEmailOld, "new@x.test", "s"); err != nil {
		t.Fatal(err)
	}
	oldCode, newCode := e.mail.last(t, "a@x.test"), e.mail.last(t, "new@x.test")
	cur := hotp(seed, stepOf(e.clock()))
	// 每次失败两个挑战各扣一次（共 5 次），这里用掉 4 次。
	for name, c := range map[string][3]string{"缺新地址的码": {oldCode, "", cur}, "缺动态码": {oldCode, newCode, ""}, "两码对调": {newCode, oldCode, cur}} {
		if _, err := e.s.ChangeEmail(bg, se, "new@x.test", c[0], c[1], c[2]); !errors.Is(err, ErrBadCode) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// 码是发给 new@ 的，拿去改成别的地址不行。
	if _, err := e.s.ChangeEmail(bg, se, "other@x.test", oldCode, newCode, cur); !errors.Is(err, ErrBadCode) {
		t.Fatalf("换了目标地址: %v", err)
	}
	tok2, err := e.s.ChangeEmail(bg, se, "new@x.test", oldCode, newCode, cur)
	if err != nil {
		t.Fatalf("更换邮箱: %v", err)
	}
	if s2 := e.sess(tok2); s2.Email != "new@x.test" {
		t.Errorf("邮箱 %s", s2.Email)
	}
	if _, err := e.s.Session(bg, tok); !errors.Is(err, ErrNoSession) {
		t.Error("改邮箱后旧令牌仍有效")
	}
	if n := e.mail.notices("a@x.test"); len(n) == 0 || !strings.Contains(n[len(n)-1], "登录邮箱已改为") {
		t.Errorf("原地址没收到通知: %q", n)
	}
	// 之后原地址收不到登录码，新地址可以。
	e.advance(16 * time.Minute)
	before = e.mail.count()
	e.start("a@x.test", "z")
	if e.mail.count() != before {
		t.Error("原地址还能收到登录码")
	}
	if _, err := e.fullLogin("new@x.test", "z2", seed); err != nil {
		t.Errorf("新地址登录: %v", err)
	}
}

// WEB-03：两者都丢——控制台凭独立恢复凭据清掉动态码与会话，可同时改邮箱；凭据只能用一次，并通知。
func TestConsoleRecover(t *testing.T) {
	e := newEnv(t, nil)
	tok, _, _ := e.totpUser("a@x.test", "b")
	cred, err := e.s.NewRecoveryCredential(bg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ConsoleRecover(bg, "a@x.test", cred+"x", ""); !errors.Is(err, ErrBadCredential) {
		t.Fatalf("错误凭据: %v", err)
	}
	if _, err := e.s.ConsoleRecover(bg, "nobody@x.test", cred, ""); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("没有的账号: %v", err)
	}
	a, err := e.s.ConsoleRecover(bg, "a@x.test", cred+"\n", "a2@x.test")
	if err != nil || a.Email != "a2@x.test" || a.TOTP {
		t.Fatalf("控制台恢复: %+v %v", a, err)
	}
	if _, err := e.s.Session(bg, tok); !errors.Is(err, ErrNoSession) {
		t.Error("恢复后会话仍有效")
	}
	if _, err := e.s.ConsoleRecover(bg, "a2@x.test", cred, ""); !errors.Is(err, ErrBadCredential) {
		t.Errorf("凭据用了两次: %v", err)
	}
	for _, to := range []string{"a@x.test", "a2@x.test"} {
		if n := e.mail.notices(to); len(n) == 0 || !strings.Contains(n[len(n)-1], "独立恢复凭据") {
			t.Errorf("%s 没收到通知", to)
		}
	}
	e.advance(16 * time.Minute)
	if lr := e.login("a2@x.test", "c"); lr.Stage != StageFull {
		t.Errorf("恢复后登录仍要动态码")
	}
	// 用掉之后可以重新生成。
	if _, err := e.s.NewRecoveryCredential(bg); err != nil {
		t.Errorf("重新生成: %v", err)
	}
}

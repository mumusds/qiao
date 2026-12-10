package auth

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

type sent struct{ to, subject, body string }

// fakeMail 在事务里收下邮件；事务回滚时不该算数，所以测试只在 Start 成功后读取。
type fakeMail struct {
	mu   sync.Mutex
	msgs []sent
}

func (f *fakeMail) Enqueue(_ *sql.Tx, to, subject, body string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs = append(f.msgs, sent{to, subject, body})
	return nil
}

var codeRE = regexp.MustCompile(`验证码：(\d+)`)

func (f *fakeMail) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.msgs) }
func (f *fakeMail) last(t *testing.T, to string) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.msgs) - 1; i >= 0; i-- {
		if m := codeRE.FindStringSubmatch(f.msgs[i].body); f.msgs[i].to == to && m != nil {
			return m[1]
		}
	}
	t.Fatalf("没有发给 %s 的验证码邮件", to)
	return ""
}

// notices 返回发给 to 的账号安全通知（不含验证码的邮件）的正文。
func (f *fakeMail) notices(to string) (out []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.msgs {
		if m.to == to && strings.Contains(m.subject, "账号安全通知") {
			out = append(out, m.body)
		}
	}
	return
}

type env struct {
	t    *testing.T
	s    *Service
	db   *store.DB
	mail *fakeMail
	now  time.Time
	mu   sync.Mutex
	path string
}

func (e *env) clock() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now }
func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mu.Unlock()
}

func newEnv(t *testing.T, tweak func(*Options)) *env {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "gw.db")
	ms := []store.Migration{{Version: 1, SQL: `create table _p1(x integer) strict`}, {Version: 2, SQL: `create table _p2(x integer) strict`}, {Version: 3, SQL: `create table _p3(x integer) strict`}, Migration}
	for v := 5; v <= 8; v++ {
		ms = append(ms, store.Migration{Version: v, SQL: fmt.Sprintf("create table _p%d(x integer) strict", v)})
	}
	ms = append(ms, MigrationRecover)
	db, err := store.Open(ctx, path, ms)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	keys, err := keystore.NewMaster(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, mail: &fakeMail{}, now: time.Unix(1_800_000_000, 0), path: path}
	o := DefaultOptions()
	if tweak != nil {
		tweak(&o)
	}
	if e.s, err = New(db, keys, e.mail, e.clock, o); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) account(email string, role Role) *Account {
	e.t.Helper()
	a, err := e.s.AddAccount(context.Background(), email, role)
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) start(email, browser string) *Challenge {
	e.t.Helper()
	c, err := e.s.Start(context.Background(), PurposeLogin, email, browser, "10.0.0.1")
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) login(email, browser string) *LoginResult {
	e.t.Helper()
	e.start(email, browser)
	r, err := e.s.VerifyLogin(context.Background(), browser, e.mail.last(e.t, email), "10.0.0.1")
	if err != nil {
		e.t.Fatalf("登录 %s: %v", email, err)
	}
	return r
}

var bg = context.Background()

// T16：白名单邮箱正确码登录成功，码只能用一次，登录后会话令牌是新的。
func TestLoginHappyAndSingleUse(t *testing.T) {
	e := newEnv(t, nil)
	e.account("Admin@Example.test", RoleAdmin)
	c := e.start("admin@example.test", "b1")
	if c.Masked == "" || !c.ExpiresAt.Equal(e.now.Add(5*time.Minute)) {
		t.Fatalf("挑战: %+v", c)
	}
	code := e.mail.last(t, "admin@example.test")
	if len(code) != 8 {
		t.Fatalf("验证码位数 %d", len(code))
	}
	r, err := e.s.VerifyLogin(bg, "b1", code, "s")
	if err != nil || r.Stage != StageFull || r.Token == "" || r.Token == "b1" {
		t.Fatalf("登录: %+v %v", r, err)
	}
	if _, err := e.s.VerifyLogin(bg, "b1", code, "s"); !errors.Is(err, ErrBadCode) {
		t.Errorf("重复使用: %v", err)
	}
	se, err := e.s.Session(bg, r.Token)
	if err != nil || se.Role != RoleAdmin || se.Email != "admin@example.test" || se.CSRF == "" {
		t.Fatalf("会话: %+v %v", se, err)
	}
}

// T16：未知、停用邮箱与白名单邮箱的外部表现一致，但不发信、任何码都过不了。
func TestUnknownAndDisabledLookTheSame(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	off := e.account("off@x.test", RoleAuditor)
	if err := e.s.SetAccount(bg, off.ID, RoleAuditor, true); err != nil {
		t.Fatal(err)
	}
	real := e.start("a@x.test", "b-real")
	n := e.mail.count()
	for i, em := range []string{"nobody@x.test", "off@x.test", "not an email"} {
		c := e.start(em, "b"+string(rune('0'+i)))
		if !c.ExpiresAt.Equal(real.ExpiresAt) || !c.ResendAt.Equal(real.ResendAt) {
			t.Errorf("%s 的挑战信息与真实账号不同: %+v / %+v", em, c, real)
		}
		for _, code := range []string{"00000000", e.mail.last(t, "a@x.test")} {
			if _, err := e.s.VerifyLogin(bg, "b"+string(rune('0'+i)), code, "s"); !errors.Is(err, ErrBadCode) {
				t.Errorf("%s 用 %s: %v", em, code, err)
			}
		}
	}
	if e.mail.count() != n {
		t.Errorf("给未知或停用邮箱发了信")
	}
}

// T16：错误码扣次数，5 次后正确码也无效；过期码无效。
func TestAttemptsAndExpiry(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	e.start("a@x.test", "b")
	code := e.mail.last(t, "a@x.test")
	for i := 0; i < 5; i++ {
		if _, err := e.s.VerifyLogin(bg, "b", "99999999", "s"); !errors.Is(err, ErrBadCode) {
			t.Fatal(err)
		}
	}
	if _, err := e.s.VerifyLogin(bg, "b", code, "s"); !errors.Is(err, ErrBadCode) {
		t.Errorf("次数用尽后正确码仍通过: %v", err)
	}

	e.advance(10 * time.Minute)
	e.start("a@x.test", "b")
	code = e.mail.last(t, "a@x.test")
	e.advance(5*time.Minute + time.Second)
	if _, err := e.s.VerifyLogin(bg, "b", code, "s"); !errors.Is(err, ErrBadCode) {
		t.Errorf("过期码: %v", err)
	}
}

// T16：码绑定发起的浏览器；别的浏览器拿到码也用不了，也不能让原挑战失效。
func TestBoundToBrowser(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	e.start("a@x.test", "victim")
	code := e.mail.last(t, "a@x.test")
	if _, err := e.s.VerifyLogin(bg, "attacker", code, "s"); !errors.Is(err, ErrBadCode) {
		t.Errorf("跨浏览器: %v", err)
	}
	// 攻击者对同一邮箱另起挑战，不影响受害者手里的码。
	e.start("a@x.test", "attacker")
	if _, err := e.s.VerifyLogin(bg, "victim", code, "s"); err != nil {
		t.Errorf("他人发起挑战后原挑战失效: %v", err)
	}
}

// T16：60 秒内重发不发信；之后重发换新码、旧码作废、失败计数不清零、有效期有上限。
func TestResend(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	e.start("a@x.test", "b")
	old := e.mail.last(t, "a@x.test")
	for i := 0; i < 4; i++ {
		e.s.VerifyLogin(bg, "b", "11111111", "s")
	}
	e.advance(30 * time.Second)
	e.start("a@x.test", "b")
	if e.mail.count() != 1 {
		t.Fatalf("60 秒内重发了: %d", e.mail.count())
	}
	e.advance(31 * time.Second)
	c := e.start("a@x.test", "b")
	if e.mail.count() != 2 {
		t.Fatalf("到时间没有重发")
	}
	fresh := e.mail.last(t, "a@x.test")
	if fresh == old {
		t.Fatal("重发没有换码")
	}
	if !c.ExpiresAt.Equal(e.now.Add(5 * time.Minute)) {
		t.Errorf("重发后的有效期 %v", c.ExpiresAt)
	}
	// 只剩 1 次：旧码用掉它，新码随之无效——重发没有恢复失败预算。
	if _, err := e.s.VerifyLogin(bg, "b", old, "s"); !errors.Is(err, ErrBadCode) {
		t.Errorf("旧码: %v", err)
	}
	if _, err := e.s.VerifyLogin(bg, "b", fresh, "s"); !errors.Is(err, ErrBadCode) {
		t.Errorf("重发清零了失败计数: %v", err)
	}

	// 反复重发不能无限续期：不超过创建起两倍有效期。
	e.advance(20 * time.Minute)
	first := e.start("a@x.test", "b2")
	limit := first.ExpiresAt.Add(5 * time.Minute)
	for i := 0; i < 4; i++ {
		e.advance(4 * time.Minute)
		c, _ := e.s.Start(bg, PurposeLogin, "a@x.test", "b2", "other-source")
		if c.ExpiresAt.After(limit) && e.clock().Before(limit) {
			t.Errorf("第 %d 次重发把有效期延到 %v，上限 %v", i, c.ExpiresAt, limit)
		}
	}
}

// T16：两个请求并发提交同一个正确码，只有一个成功。
func TestConcurrentVerifyConsumesOnce(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	for round := 0; round < 5; round++ {
		e.advance(10 * time.Minute)
		e.start("a@x.test", "b")
		code := e.mail.last(t, "a@x.test")
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if _, err := e.s.VerifyLogin(bg, "b", code, "s"+string(rune('a'+i))); err == nil {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			}(i)
		}
		wg.Wait()
		if ok != 1 {
			t.Fatalf("并发成功 %d 次，应为 1", ok)
		}
	}
}

// WEB-02：同一邮箱、同一来源的发信次数有上限；超过后表现不变但不再发信。
func TestSendQuota(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.AccountSends = Limit{N: 2, Window: 15 * time.Minute} })
	e.account("a@x.test", RoleAdmin)
	for i := 0; i < 4; i++ {
		c := e.start("a@x.test", "b"+string(rune('0'+i)))
		if !c.ExpiresAt.Equal(e.now.Add(5 * time.Minute)) {
			t.Errorf("限流后的提示不一致")
		}
	}
	if e.mail.count() != 2 {
		t.Errorf("发了 %d 封，配额是 2", e.mail.count())
	}
	// 被限流的占位挑战即使猜对别处的码也过不了。
	if _, err := e.s.VerifyLogin(bg, "b3", e.mail.last(t, "a@x.test"), "s"); !errors.Is(err, ErrBadCode) {
		t.Error(err)
	}
}

// WEB-01：注销、空闲、最长寿命、停用、改角色。
// 库写不进时（T12）：仍有效的会话只读核对后照常可用，但不顺延空闲期；过了空闲期照样拒绝。
func TestSessionStorageReadOnly(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	r := e.login("a@x.test", "b")
	start := e.clock()
	readOnly := func(on bool) {
		t.Helper()
		q := `pragma query_only = 0`
		if on {
			q = `pragma query_only = 1`
		}
		if err := e.db.View(bg, func(tx *sql.Tx) error { _, err := tx.Exec(q); return err }); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(29 * time.Minute)
	readOnly(true)
	se, err := e.s.Session(bg, r.Token)
	if err != nil {
		t.Fatalf("库写不进时仍有效的会话: %v", err)
	}
	if e.db.Health().Err == "" {
		t.Fatal("没有造出存储故障：顺延空闲期的写入成功了")
	}
	if want := start.Add(DefaultOptions().SessionIdle); !se.IdleUntil.Equal(want) {
		t.Errorf("库写不进时空闲期被顺延：%v，预期仍是 %v", se.IdleUntil, want)
	}
	e.advance(2 * time.Minute)
	if _, err := e.s.Session(bg, r.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("库写不进时过了空闲期: %v", err)
	}
	readOnly(false)
	if _, err := e.s.Session(bg, r.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("恢复后过期会话: %v", err)
	}
}

func TestSessionLifetime(t *testing.T) {
	e := newEnv(t, nil)
	a := e.account("a@x.test", RoleAdmin)
	e.account("root@x.test", RoleAdmin)
	r := e.login("a@x.test", "b")

	e.advance(29 * time.Minute)
	if _, err := e.s.Session(bg, r.Token); err != nil {
		t.Fatalf("空闲期内: %v", err)
	}
	e.advance(29 * time.Minute) // 上次访问刷新了空闲计时
	if _, err := e.s.Session(bg, r.Token); err != nil {
		t.Fatalf("刷新后: %v", err)
	}
	e.advance(31 * time.Minute)
	if _, err := e.s.Session(bg, r.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("空闲超时: %v", err)
	}

	r = e.login("a@x.test", "b")
	for i := 0; i < 17; i++ { // 每 29 分钟访问一次，8 小时后仍须失效
		e.advance(29 * time.Minute)
		e.s.Session(bg, r.Token)
	}
	if _, err := e.s.Session(bg, r.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("最长寿命: %v", err)
	}

	r = e.login("a@x.test", "b")
	if err := e.s.Logout(bg, r.Token); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Session(bg, r.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("注销后: %v", err)
	}

	e.advance(10 * time.Minute)
	r = e.login("a@x.test", "b")
	if err := e.s.SetAccount(bg, a.ID, RoleAuditor, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Session(bg, r.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("改角色后旧会话仍有效: %v", err)
	}
	e.advance(10 * time.Minute)
	r = e.login("a@x.test", "b")
	if se, _ := e.s.Session(bg, r.Token); se == nil || se.Role != RoleAuditor {
		t.Errorf("新会话角色: %+v", se)
	}
	if err := e.s.SetAccount(bg, a.ID, RoleAuditor, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Session(bg, r.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("停用后: %v", err)
	}
}

func TestLastAdminProtected(t *testing.T) {
	e := newEnv(t, nil)
	a := e.account("a@x.test", RoleAdmin)
	e.account("v@x.test", RoleAuditor)
	if err := e.s.SetAccount(bg, a.ID, RoleAuditor, false); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("降级最后的管理员: %v", err)
	}
	if err := e.s.SetAccount(bg, a.ID, RoleAdmin, true); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("停用最后的管理员: %v", err)
	}
	if _, err := e.s.AddAccount(bg, "A@X.test", RoleAdmin); !errors.Is(err, ErrExists) {
		t.Errorf("重复邮箱: %v", err)
	}
}

// enroll 走完开启动态码，返回种子、恢复码与轮换后的会话令牌。
func (e *env) enroll(email, browser, token string) ([]byte, []string, string) {
	e.t.Helper()
	se, err := e.s.Session(bg, token)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.s.Start(bg, PurposeTOTPEnroll, email, browser, "s"); err != nil {
		e.t.Fatal(err)
	}
	setup, err := e.s.BeginTOTP(bg, se, browser, e.mail.last(e.t, email))
	if err != nil {
		e.t.Fatalf("BeginTOTP: %v", err)
	}
	seed, err := decodeSecret(setup.Secret)
	if err != nil {
		e.t.Fatal(err)
	}
	codes, tok, err := e.s.ConfirmTOTP(bg, se, hotp(seed, stepOf(e.clock())))
	if err != nil {
		e.t.Fatalf("ConfirmTOTP: %v", err)
	}
	return seed, codes, tok
}

// WEB-03、阻断项 1：开启动态码须先过新鲜邮件挑战；开启后邮件码只换来受限凭据。
func TestTOTPEnrollAndStepUp(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	r := e.login("a@x.test", "b")
	other := e.login("a@x.test", "b-other")
	se, _ := e.s.Session(bg, r.Token)

	// 登录用的码不能拿来开启动态码（用途绑定）。
	e.advance(2 * time.Minute)
	e.start("a@x.test", "b")
	if _, err := e.s.BeginTOTP(bg, se, "b", e.mail.last(t, "a@x.test")); !errors.Is(err, ErrBadCode) {
		t.Fatalf("登录码用于开启动态码: %v", err)
	}
	// 未确认前登录不要求动态码。
	if _, err := e.s.Start(bg, PurposeTOTPEnroll, "a@x.test", "b", "s"); err != nil {
		t.Fatal(err)
	}
	setup, err := e.s.BeginTOTP(bg, se, "b", e.mail.last(t, "a@x.test"))
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := decodeSecret(setup.Secret)
	if _, _, err := e.s.ConfirmTOTP(bg, se, "000000"); !errors.Is(err, ErrBadCode) {
		t.Errorf("错误动态码确认: %v", err)
	}
	e.advance(10 * time.Minute)
	if x := e.login("a@x.test", "b3"); x.Stage != StageFull {
		t.Errorf("未确认就要求动态码")
	}
	codes, tok, err := e.s.ConfirmTOTP(bg, se, hotp(seed, stepOf(e.clock())))
	if err != nil || len(codes) != 10 || codes[0] == codes[1] {
		t.Fatalf("确认: %v %v", codes, err)
	}
	if _, err := e.s.Session(bg, other.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("绑定后其他会话未作废: %v", err)
	}
	// 当前浏览器换发新令牌，旧令牌作废（登录要素变了就轮换）。
	if _, err := e.s.Session(bg, r.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("绑定后当前会话的旧令牌仍有效: %v", err)
	}
	if se, err = e.s.Session(bg, tok); err != nil || se.Stage != StageFull || !se.TOTP {
		t.Fatalf("新令牌: %+v %v", se, err)
	}
	// 已启用后不能再从这里重新生成种子（先等发信配额的窗口过去）。
	e.advance(16 * time.Minute)
	e.s.Start(bg, PurposeTOTPEnroll, "a@x.test", "b", "s")
	if _, err := e.s.BeginTOTP(bg, se, "b", e.mail.last(t, "a@x.test")); !errors.Is(err, ErrTOTPState) {
		t.Errorf("已启用后重新生成: %v", err)
	}

	// 之后登录：邮件码只得到受限凭据，它不是管理会话。
	e.advance(10 * time.Minute)
	lr := e.login("a@x.test", "b9")
	if lr.Stage != StageTOTP {
		t.Fatalf("阶段 %s", lr.Stage)
	}
	half, err := e.s.Session(bg, lr.Token)
	if err != nil || half.Stage != StageTOTP {
		t.Fatalf("受限凭据: %+v %v", half, err)
	}
	if _, err := e.s.VerifyTOTP(bg, lr.Token, "000000"); !errors.Is(err, ErrBadCode) {
		t.Errorf("错误动态码: %v", err)
	}
	good := hotp(seed, stepOf(e.clock()))
	full, err := e.s.VerifyTOTP(bg, lr.Token, good)
	if err != nil || full == lr.Token {
		t.Fatalf("第二步: %v", err)
	}
	if fs, err := e.s.Session(bg, full); err != nil || fs.Stage != StageFull || !fs.TOTP {
		t.Fatalf("管理会话: %+v %v", fs, err)
	}
	if _, err := e.s.Session(bg, lr.Token); !errors.Is(err, ErrNoSession) {
		t.Errorf("受限凭据用后仍在")
	}
	// 同一时间步的动态码不能再用于另一次登录（重放）。
	lr2 := e.login("a@x.test", "b10")
	if _, err := e.s.VerifyTOTP(bg, lr2.Token, good); !errors.Is(err, ErrBadCode) {
		t.Errorf("动态码重放: %v", err)
	}
	// 管理会话令牌不能当受限凭据用。
	if _, err := e.s.VerifyTOTP(bg, full, good); !errors.Is(err, ErrNoSession) {
		t.Errorf("管理会话提交动态码: %v", err)
	}
}

// 受限凭据试错有上限，且有自己的寿命。
func TestStepUpLimits(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	r := e.login("a@x.test", "b")
	seed, _, _ := e.enroll("a@x.test", "b", r.Token)

	e.advance(10 * time.Minute)
	lr := e.login("a@x.test", "c")
	for i := 0; i < 5; i++ {
		if _, err := e.s.VerifyTOTP(bg, lr.Token, "000000"); !errors.Is(err, ErrBadCode) {
			t.Fatalf("第 %d 次: %v", i, err)
		}
	}
	if _, err := e.s.VerifyTOTP(bg, lr.Token, hotp(seed, stepOf(e.clock()))); !errors.Is(err, ErrNoSession) {
		t.Errorf("试错用尽后仍可提交: %v", err)
	}
	e.advance(10 * time.Minute)
	lr = e.login("a@x.test", "c")
	e.advance(5*time.Minute + time.Second)
	if _, err := e.s.VerifyTOTP(bg, lr.Token, hotp(seed, stepOf(e.clock()))); !errors.Is(err, ErrNoSession) {
		t.Errorf("受限凭据过期后: %v", err)
	}
}

// 库文件里不出现明文验证码、会话令牌、动态码种子、恢复码与恢复凭据。
func TestNoPlaintextSecretsInDB(t *testing.T) {
	e := newEnv(t, nil)
	e.account("a@x.test", RoleAdmin)
	e.start("a@x.test", "browser-token-xyz")
	code := e.mail.last(t, "a@x.test")
	r, err := e.s.VerifyLogin(bg, "browser-token-xyz", code, "s")
	if err != nil {
		t.Fatal(err)
	}
	seed, codes, _ := e.enroll("a@x.test", "browser-token-xyz", r.Token)
	cred, err := e.s.NewRecoveryCredential(bg)
	if err != nil {
		t.Fatal(err)
	}
	e.advance(10 * time.Minute)
	e.start("a@x.test", "browser-token-xyz")
	pending := e.mail.last(t, "a@x.test")
	e.db.Close()
	var all []byte
	for _, suf := range []string{"", "-wal"} {
		b, _ := os.ReadFile(e.path + suf)
		all = append(all, b...)
	}
	if len(all) == 0 {
		t.Fatal("读不到库文件")
	}
	for name, sec := range map[string][]byte{"已用验证码": []byte(code), "待用验证码": []byte(pending), "会话令牌": []byte(r.Token), "浏览器标识": []byte("browser-token-xyz"),
		"种子": seed, "恢复码": []byte(codes[0]), "恢复凭据": []byte(cred)} {
		if bytes.Contains(all, sec) {
			t.Errorf("库里有明文%s", name)
		}
	}
}

func TestOptionsFloor(t *testing.T) {
	for name, f := range map[string]func(*Options){
		"6 位码": func(o *Options) { o.CodeDigits = 6 }, "有效期 30 分": func(o *Options) { o.CodeTTL = 30 * time.Minute },
		"试错 10 次": func(o *Options) { o.CodeAttempts = 10 }, "重发 5 秒": func(o *Options) { o.ResendAfter = 5 * time.Second },
		"会话 24 时": func(o *Options) { o.SessionMax = 24 * time.Hour },
	} {
		o := DefaultOptions()
		f(&o)
		if o.Validate() == nil {
			t.Errorf("%s 被接受", name)
		}
	}
}

func TestMaskAndNormalize(t *testing.T) {
	if n, err := NormalizeEmail("  Li.Si@Example.TEST "); err != nil || n != "li.si@example.test" {
		t.Errorf("%q %v", n, err)
	}
	for _, bad := range []string{"", "a", "a@", "@b", "a b@c.d", "a@b\r\nBcc: x@y"} {
		if _, err := NormalizeEmail(bad); err == nil {
			t.Errorf("%q 被接受", bad)
		}
	}
	if m := MaskEmail("lisi@example.test"); m == "lisi@example.test" || m == "" {
		t.Errorf("掩码 %q", m)
	}
}

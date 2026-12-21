package grants

import (
	"bytes"
	"database/sql"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/totp"
)

// 本文件测试凭动态码批准（otp.go；勘误 D4、ADR 0029）。

var otpSeed = []byte("12345678901234567890")

func (l *lab) code() string { return totp.Code(otpSeed, totp.StepOf(l.clk.Now())) }

// wrong 给出一个此刻肯定不对的码。
func (l *lab) wrong() string {
	now := totp.StepOf(l.clk.Now())
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if c != totp.Code(otpSeed, now-1) && c != totp.Code(otpSeed, now) && c != totp.Code(otpSeed, now+1) {
			return c
		}
	}
	return ""
}

// submit：src 起草并提交，返回编号与待发的申请原文（不投递）。
func (l *lab) submit(src, dst *dev, proto string, port uint16) (string, []byte) {
	l.t.Helper()
	id, err := src.book.Draft(bg, dst.id, proto, port, 0)
	noErr(l.t, err)
	noErr(l.t, src.book.Submit(bg, src.w, id))
	for _, o := range src.pending(dst.id) {
		if o.RequestID == id {
			return id, o.Raw
		}
	}
	l.t.Fatal("待发队列里没有刚提交的申请")
	return "", nil
}

func (l *lab) otp(src, dst *dev, raw []byte, code string) OTPResult {
	l.t.Helper()
	_, _, _, res, err := dst.book.HandleRequestOTP(bg, dst.w, src.id, raw, code)
	noErr(l.t, err)
	return res
}

func TestOTPApprove(t *testing.T) {
	l := newLab(t)
	l.b.book.SetOTP(otpSeed, OTPConfig{})
	id, raw := l.submit(l.a, l.b, "tcp", 22)
	_, _, changed, res, err := l.b.book.HandleRequestOTP(bg, l.b.w, l.a.id, raw, l.code())
	noErr(t, err)
	if !res.Approved || !changed || res.RequestID != id {
		t.Fatalf("正确的码应当批准：%+v changed=%v", res, changed)
	}
	r := l.b.in(id)
	if r.State != StApproved || r.Via != ViaOTP || r.NotAfter != 0 || r.Applied {
		t.Fatalf("入口行：%+v", r)
	}
	// 之后与操作者批准完全相同：生效后签回执，来源端验回执才放行。
	noErr(t, l.b.book.MarkApplied(bg, l.b.w, id))
	noErr(t, l.a.book.Delivered(bg, l.a.pending(l.b.id)[0]))
	l.deliver(l.b, l.a)
	if l.a.out(id).State != StAllowed || !has(l.b.evalIn(), id) {
		t.Fatal("回执送达后两端应当放行")
	}
	// 来源端主动断开：目的端随之去掉规则。
	noErr(t, l.a.book.Cancel(bg, l.a.w, id))
	if ch, _ := l.deliver(l.a, l.b); !ch || l.b.in(id).State != StCancelled || has(l.b.evalIn(), id) {
		t.Fatal("取消送达后目的端应当不再放行")
	}
}

func TestOTPNotApproved(t *testing.T) {
	l := newLab(t)
	id, raw := l.submit(l.a, l.b, "tcp", 22)

	// 未启用：码被忽略，申请照常收下等人处理。
	if res := l.otp(l.a, l.b, raw, l.code()); res.Approved || l.b.in(id).State != StPending {
		t.Fatal("未启用时不应批准")
	}
	l.b.book.SetOTP(otpSeed, OTPConfig{PeerFails: 100}) // 本用例不测锁定

	// 错码：保持待处理，人工批准仍可用。
	if res := l.otp(l.a, l.b, raw, l.wrong()); res.Approved || l.b.in(id).State != StPending {
		t.Fatal("错码不应批准")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if res := l.otp(l.a, l.b, raw, bad); res.Approved {
			t.Fatalf("格式不对的码 %q 不应批准", bad)
		}
	}
	noErr(t, l.b.book.Approve(bg, l.b.w, id, 0))
	if r := l.b.in(id); r.State != StApproved || r.Via != ViaOperator {
		t.Fatalf("人工批准：%+v", r)
	}

	// 空码表示调用方这次不验码（业务暂停期间）：不批准，也不算输错——连着来多少次都不会锁定。
	l.b.book.SetOTP(otpSeed, OTPConfig{PeerFails: 2})
	_, rawE := l.submit(l.c, l.b, "tcp", 22)
	for i := 0; i < 5; i++ {
		if res := l.otp(l.c, l.b, rawE, ""); res.Approved || res.Locked != 0 {
			t.Fatalf("空码：%+v", res)
		}
	}
	if !l.otp(l.c, l.b, rawE, l.code()).Approved {
		t.Fatal("空码不应计数：之后正确的码应当可用")
	}
	l.clk.Advance(time.Minute)
	l.b.book.SetOTP(otpSeed, OTPConfig{PeerFails: 100})

	// 全部端口须有人看着卡片批准（ADR 0016）。
	l.b.w.Policy.Rules = append(l.b.w.Policy.Rules, core.Rule{RuleID: "r-any", GrantGeneration: 1, SrcDeviceID: "dev-c", DstDeviceID: "dev-b", Proto: core.ProtoAny})
	l.c.w.Policy.Rules = l.b.w.Policy.Rules
	all, rawAll := l.submit(l.c, l.b, core.ProtoAny, 0)
	if res := l.otp(l.c, l.b, rawAll, l.code()); res.Approved || l.b.in(all).State != StPending {
		t.Fatal("全部端口不应凭动态码批准")
	}

	// 中央状态证明已过期：码正确也不批准，而且不消耗这一步。
	id2, raw2 := l.submit(l.a, l.b, "tcp", 443)
	valid := l.b.w.ValidUntil
	l.b.w.ValidUntil = l.clk.Now().Add(-time.Second)
	if res := l.otp(l.a, l.b, raw2, l.code()); res.Approved {
		t.Fatal("没有有效证明时不应批准")
	}
	l.b.w.ValidUntil = valid
	if res := l.otp(l.a, l.b, raw2, l.code()); !res.Approved {
		t.Fatal("证明恢复后同一步的码应当可用（之前没有消耗）")
	}
	// 中央上限仍然生效：r-ab-443 最长 1 小时。
	if r := l.b.in(id2); r.NotAfter != l.clk.Now().Unix()+int64(h1) {
		t.Fatalf("截止 %d，应受中央上限约束", r.NotAfter)
	}

	// 码不能用在别的对端身上：C 拿着 A 的申请原文与正确的码。
	l.clk.Advance(time.Minute)
	_, raw3 := l.submit(l.a, l.b, "udp", 53)
	if _, _, _, res, err := l.b.book.HandleRequestOTP(bg, l.b.w, l.c.id, raw3, l.code()); err == nil || res.Approved {
		t.Fatal("签名者与连接对端不符的申请应当被拒")
	}
}

func TestOTPReplay(t *testing.T) {
	l := newLab(t)
	l.b.book.SetOTP(otpSeed, OTPConfig{})
	_, raw := l.submit(l.a, l.b, "tcp", 22)
	code := l.code()
	if !l.otp(l.a, l.b, raw, code).Approved {
		t.Fatal("第一次应当批准")
	}
	// 同一个码在同一步内再用于另一份申请：拒绝，但不计为猜错。
	id2, raw2 := l.submit(l.c, l.b, "tcp", 22)
	if res := l.otp(l.c, l.b, raw2, code); res.Approved || res.Locked != 0 {
		t.Fatal("同一步的码不能用第二次")
	}
	// 重启后水位仍在。
	l.b.reopen()
	l.b.book.SetOTP(otpSeed, OTPConfig{})
	if l.otp(l.c, l.b, raw2, code).Approved {
		t.Fatal("重启后同一步的码仍不能再用")
	}
	// 上一步的码（在偏差之内）也不行：水位之前的一律拒绝。
	l.clk.Advance(30 * time.Second)
	if l.otp(l.c, l.b, raw2, code).Approved {
		t.Fatal("已用过的码过一步后仍不能再用")
	}
	if !l.otp(l.c, l.b, raw2, l.code()).Approved || l.b.in(id2).Via != ViaOTP {
		t.Fatal("新一步的码应当可用")
	}
}

func TestOTPPeerLock(t *testing.T) {
	l := newLab(t)
	cfg := OTPConfig{PeerFails: 3, PeerLock: 10 * time.Minute}
	l.b.book.SetOTP(otpSeed, cfg)
	id, raw := l.submit(l.a, l.b, "tcp", 22)
	for i := 0; i < 2; i++ {
		if res := l.otp(l.a, l.b, raw, l.wrong()); res.Approved || res.Locked != 0 {
			t.Fatalf("第 %d 次错码：%+v", i+1, res)
		}
	}
	res := l.otp(l.a, l.b, raw, l.wrong())
	if want := l.clk.Now().Add(10 * time.Minute).Unix(); res.Locked != want {
		t.Fatalf("第 3 次错码应当锁定到 %d：%+v", want, res)
	}
	// 锁定中：正确的码也不行。重启不解除。
	l.b.reopen()
	l.b.book.SetOTP(otpSeed, cfg)
	if l.otp(l.a, l.b, raw, l.code()).Approved {
		t.Fatal("锁定期间不应批准")
	}
	// 锁定只针对这个对端的动态码途径：别的对端照常，人工批准照常。
	_, rawC := l.submit(l.c, l.b, "tcp", 22)
	if !l.otp(l.c, l.b, rawC, l.code()).Approved {
		t.Fatal("别的对端不受影响")
	}
	noErr(t, l.b.book.Approve(bg, l.b.w, id, 0))

	// 锁定期满后恢复；一次成功把连续失败清零。
	l.clk.Advance(10*time.Minute + time.Second)
	_, raw2 := l.submit(l.a, l.b, "tcp", 443)
	l.otp(l.a, l.b, raw2, l.wrong())
	l.otp(l.a, l.b, raw2, l.wrong())
	if !l.otp(l.a, l.b, raw2, l.code()).Approved {
		t.Fatal("锁定期满后正确的码应当可用")
	}
	_, raw3 := l.submit(l.a, l.b, "udp", 53)
	l.clk.Advance(30 * time.Second)
	if res := l.otp(l.a, l.b, raw3, l.wrong()); res.Locked != 0 {
		t.Fatal("成功之后连续失败应当从头计")
	}
}

// 同一对端每再被锁定一次，时长翻倍到上限；成功一次复原。
func TestOTPPeerLockEscalates(t *testing.T) {
	l := newLab(t)
	cfg := OTPConfig{PeerFails: 2, PeerLock: 10 * time.Minute, PeerLockMax: 35 * time.Minute, TotalFails: 1000}
	l.b.book.SetOTP(otpSeed, cfg)
	l.b.book.SetPendingTTL(MaxPendingTTL)
	_, raw := l.submit(l.a, l.b, "tcp", 22)
	strike := func() time.Duration {
		t.Helper()
		l.otp(l.a, l.b, raw, l.wrong())
		res := l.otp(l.a, l.b, raw, l.wrong())
		if res.Locked == 0 {
			t.Fatal("应当锁定")
		}
		d := time.Unix(res.Locked, 0).Sub(l.clk.Now())
		l.clk.Advance(d)
		return d
	}
	for i, want := range []time.Duration{10 * time.Minute, 20 * time.Minute, 35 * time.Minute, 35 * time.Minute} {
		if i == 2 {
			l.b.reopen() // 次数写在库里，重启不清零
			l.b.book.SetOTP(otpSeed, cfg)
		}
		if got := strike(); got != want {
			t.Fatalf("第 %d 次锁定 %s，应为 %s", i+1, got, want)
		}
	}
	if !l.otp(l.a, l.b, raw, l.code()).Approved {
		t.Fatal("锁定期满后正确的码应当可用")
	}
	_, raw2 := l.submit(l.a, l.b, "tcp", 443)
	l.clk.Advance(time.Minute)
	l.otp(l.a, l.b, raw2, l.wrong())
	if res := l.otp(l.a, l.b, raw2, l.wrong()); time.Unix(res.Locked, 0).Sub(l.clk.Now()) != 10*time.Minute {
		t.Fatalf("成功之后应当从第一档重新算：%+v", res)
	}
}

func TestOTPTotalLock(t *testing.T) {
	l := newLab(t)
	l.b.book.SetOTP(otpSeed, OTPConfig{PeerFails: 100, TotalFails: 4, TotalWindow: time.Hour})
	start := l.clk.Now()
	_, rawA := l.submit(l.a, l.b, "tcp", 22)
	_, rawC := l.submit(l.c, l.b, "tcp", 22)
	var res OTPResult
	for i := 0; i < 2; i++ {
		l.otp(l.a, l.b, rawA, l.wrong())
		res = l.otp(l.c, l.b, rawC, l.wrong())
	}
	if want := start.Add(time.Hour).Unix(); res.Locked != want {
		t.Fatalf("整机失败到上限应当锁定到窗口结束 %d：%+v", want, res)
	}
	if l.otp(l.a, l.b, rawA, l.code()).Approved {
		t.Fatal("整机锁定期间不应批准")
	}
	l.clk.Advance(time.Hour)
	// 申请的待处理期限是 24 小时，仍然有效。
	if !l.otp(l.a, l.b, rawA, l.code()).Approved {
		t.Fatal("窗口过后应当恢复")
	}
}

func TestOTPMaxSecondsAndRevision(t *testing.T) {
	l := newLab(t)
	l.b.book.SetOTP(otpSeed, OTPConfig{MaxSeconds: 7200})
	id, raw := l.submit(l.a, l.b, "tcp", 22)
	// 申请已被新修订取代：旧修订原文带着正确的码也不批准。
	noErr(t, l.a.book.Edit(bg, id, "tcp", 22, h8))
	noErr(t, l.a.book.Submit(bg, l.a.w, id))
	l.deliver(l.a, l.b)
	if _, _, _, res, err := l.b.book.HandleRequestOTP(bg, l.b.w, l.a.id, raw, l.code()); err == nil || res.Approved {
		t.Fatal("旧修订应当被拒")
	}
	raw2 := l.b.in(id).requestRaw
	if !l.otp(l.a, l.b, raw2, l.code()).Approved {
		t.Fatal("当前修订应当批准")
	}
	if r := l.b.in(id); r.NotAfter != l.clk.Now().Unix()+7200 {
		t.Fatalf("截止 %d，应取动态码批准的时长上限", r.NotAfter)
	}
}

// 码不落盘：库里任何一张表都找不到它。
func TestOTPCodeNotStored(t *testing.T) {
	l := newLab(t)
	l.b.book.SetOTP(otpSeed, OTPConfig{})
	_, raw := l.submit(l.a, l.b, "tcp", 22)
	bad, good := l.wrong(), l.code()
	l.otp(l.a, l.b, raw, bad)
	if !l.otp(l.a, l.b, raw, good).Approved {
		t.Fatal("应当批准")
	}
	noErr(t, l.b.book.db.View(bg, func(tx *sql.Tx) error {
		for _, tbl := range []string{"inbound", "outbound", "outbox", "meta", "events", "audit_events", "audit_batches"} {
			rows, err := tx.Query(`SELECT * FROM ` + tbl)
			if err != nil {
				return err
			}
			cols, _ := rows.Columns()
			for rows.Next() {
				vals := make([]any, len(cols))
				for i := range vals {
					vals[i] = new(sql.RawBytes)
				}
				if err := rows.Scan(vals...); err != nil {
					rows.Close()
					return err
				}
				for i, v := range vals {
					b := []byte(*v.(*sql.RawBytes))
					// 数字列（时间、计数）里碰巧出现这六位数字不算；只查文本与二进制列。
					if len(bytes.Trim(b, "0123456789")) == 0 {
						continue
					}
					if bytes.Contains(b, []byte(good)) || bytes.Contains(b, []byte(bad)) || bytes.Contains(b, otpSeed) {
						t.Errorf("表 %s 的列 %s 里出现了动态码或种子", tbl, cols[i])
					}
				}
			}
			rows.Close()
		}
		return nil
	}))
}

// “连续输错”隔了 PeerLockMax 才从头计：零星手误不攒几个月，也不能靠隔一会儿猜几次躲开锁定；锁定的是对端还是整机，结果里分得清。
func TestOTPFailsDecayAndLockScope(t *testing.T) {
	l := newLab(t)
	l.b.book.SetOTP(otpSeed, OTPConfig{PeerFails: 3, PeerLock: 10 * time.Minute, PeerLockMax: 2 * time.Hour, TotalFails: 4, TotalWindow: time.Hour})
	l.b.book.SetPendingTTL(MaxPendingTTL)
	_, raw := l.submit(l.a, l.b, "tcp", 22)
	l.otp(l.a, l.b, raw, l.wrong())
	l.otp(l.a, l.b, raw, l.wrong())
	l.clk.Advance(2*time.Hour + time.Second)
	if res := l.otp(l.a, l.b, raw, l.wrong()); res.Locked != 0 {
		t.Fatalf("很久之前的输错不应再算进连续次数：%+v", res)
	}
	l.clk.Advance(time.Hour + time.Second) // 不到 PeerLockMax：接着计
	l.otp(l.a, l.b, raw, l.wrong())
	res := l.otp(l.a, l.b, raw, l.wrong())
	if res.Locked == 0 || res.LockedAll {
		t.Fatalf("窗口内连续 3 次应当只锁这个对端：%+v", res)
	}
	// 另一个对端再错两次，这个窗口里整机到 4 次：锁的是整机。
	_, rawC := l.submit(l.c, l.b, "tcp", 22)
	l.otp(l.c, l.b, rawC, l.wrong())
	if res := l.otp(l.c, l.b, rawC, l.wrong()); res.Locked == 0 || !res.LockedAll {
		t.Fatalf("整机到上限应当标明是整机锁定：%+v", res)
	}
}

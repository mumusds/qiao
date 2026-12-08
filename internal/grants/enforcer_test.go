package grants

import (
	"errors"
	"fmt"
	"testing"
)

var errCrash = errors.New("注入的崩溃")

// world 是被测系统之外的“真实世界”：磁盘与内核。它们在进程崩溃后仍然存在。
type world struct {
	disk   map[string]ScopeState
	kernel map[string]bool
	calls  int // 已发生的磁盘/内核调用次数
	dieAt  int // 第几次调用时崩溃；0 表示不崩溃
	// 不变式违规记录
	violations []string
}

func newWorld() *world { return &world{disk: map[string]ScopeState{}, kernel: map[string]bool{}} }

func (w *world) step(effect func()) error {
	w.calls++
	if w.dieAt != 0 && w.calls >= w.dieAt {
		// 崩溃点分两种：操作生效前崩溃、操作生效后但返回前崩溃。由 dieAfter 控制。
		if w.calls == w.dieAt && dieAfter {
			effect()
			w.check()
		}
		return errCrash
	}
	effect()
	w.check()
	return nil
}

var dieAfter bool

// check 是任何时刻都必须成立的不变式：内核放行 ⇒ 磁盘上不是“拒绝”。
func (w *world) check() {
	for s, open := range w.kernel {
		if open && w.disk[s] == Denied {
			w.violations = append(w.violations, fmt.Sprintf("第 %d 次调用后: %s 在内核放行但磁盘为拒绝", w.calls, s))
		}
	}
}

func (w *world) Put(s string, st ScopeState) error { return w.step(func() { w.disk[s] = st }) }
func (w *world) Get(s string) (ScopeState, error)  { return w.disk[s], nil }
func (w *world) Allow(s string) error              { return w.step(func() { w.kernel[s] = true }) }
func (w *world) Block(s string) error              { return w.step(func() { w.kernel[s] = false }) }
func (w *world) IsOpen(s string) (bool, error)     { return w.kernel[s], nil }
func (w *world) OpenScopes() ([]string, error) {
	var out []string
	for s, o := range w.kernel {
		if o {
			out = append(out, s)
		}
	}
	return out, nil
}

const scope = "dev-a→dev-b tcp/22"

// restart 模拟进程重启。reboot 为真时内核规则清空（系统重启），否则保留（仅守护进程崩溃）。
func (w *world) restart(t *testing.T, reboot bool) {
	t.Helper()
	w.dieAt, w.calls = 0, 0
	if reboot {
		w.kernel = map[string]bool{}
	}
	if err := (&Enforcer{J: w, K: w}).Recover([]string{scope}); err != nil {
		t.Fatalf("恢复失败: %v", err)
	}
}

func TestRelaxHappyPath(t *testing.T) {
	w := newWorld()
	e := &Enforcer{J: w, K: w}
	if err := e.Relax(scope); err != nil {
		t.Fatal(err)
	}
	if !w.kernel[scope] || w.disk[scope] != Allowed {
		t.Errorf("内核=%v 磁盘=%v", w.kernel[scope], w.disk[scope])
	}
	if err := e.Tighten(scope); err != nil {
		t.Fatal(err)
	}
	if w.kernel[scope] || w.disk[scope] != Denied {
		t.Errorf("收紧后 内核=%v 磁盘=%v", w.kernel[scope], w.disk[scope])
	}
	if len(w.violations) != 0 {
		t.Error(w.violations)
	}
}

// 在放宽的每一步之前/之后崩溃，再分别按“守护进程重启”和“系统重启”恢复。
// 要求：恢复后内核放行 ⇒ 磁盘为已放行；未返回成功的放宽在恢复后不得留下“待放行”。
func TestRelaxCrashAtEveryStep(t *testing.T) {
	for _, after := range []bool{false, true} {
		for _, reboot := range []bool{false, true} {
			for k := 1; k <= 6; k++ {
				dieAfter = after
				w := newWorld()
				w.dieAt = k
				err := (&Enforcer{J: w, K: w}).Relax(scope)
				name := fmt.Sprintf("第%d步 生效后崩溃=%v 系统重启=%v", k, after, reboot)
				if len(w.violations) != 0 {
					t.Errorf("%s: 运行中违反不变式 %v", name, w.violations)
				}
				acked := err == nil
				crashed := w.calls >= k
				w.restart(t, reboot)
				if w.kernel[scope] && w.disk[scope] != Allowed {
					t.Errorf("%s: 恢复后内核放行但磁盘为 %v", name, w.disk[scope])
				}
				if w.disk[scope] == AllowPending {
					t.Errorf("%s: 恢复后仍停在待放行", name)
				}
				if acked && crashed {
					t.Errorf("%s: 崩溃的放宽返回了成功", name)
				}
				if !acked && !reboot && w.kernel[scope] && w.disk[scope] != Allowed {
					t.Errorf("%s: 未确认的放宽留下了放行", name)
				}
			}
		}
	}
	dieAfter = false
}

// 在收紧的每一步崩溃。要求：只要收紧返回了成功，之后任何崩溃与恢复都不会重新放行；
// 收紧未返回成功时，恢复过程本身也不会把已封住的范围重新打开。
func TestTightenCrashAtEveryStep(t *testing.T) {
	for _, after := range []bool{false, true} {
		for _, reboot := range []bool{false, true} {
			for k := 1; k <= 3; k++ {
				dieAfter = after
				w := newWorld()
				e := &Enforcer{J: w, K: w}
				if err := e.Relax(scope); err != nil {
					t.Fatal(err)
				}
				w.calls, w.dieAt = 0, k
				err := e.Tighten(scope)
				name := fmt.Sprintf("第%d步 生效后崩溃=%v 系统重启=%v", k, after, reboot)
				blockedBefore := !w.kernel[scope]
				w.restart(t, reboot)
				if len(w.violations) != 0 {
					t.Errorf("%s: 违反不变式 %v", name, w.violations)
				}
				if err == nil && (w.kernel[scope] || w.disk[scope] != Denied) {
					t.Errorf("%s: 已确认的收紧在恢复后失效", name)
				}
				if blockedBefore && w.kernel[scope] {
					t.Errorf("%s: 恢复把已封住的范围重新打开了", name)
				}
			}
		}
	}
	dieAfter = false
}

// 内核里出现磁盘上没有记录的放行（残留规则、被人手工加入）：恢复时封住。
func TestRecoverBlocksUnknownOpenScopes(t *testing.T) {
	w := newWorld()
	w.kernel["stray"] = true
	w.kernel[scope] = true
	w.disk[scope] = AllowPending
	if err := (&Enforcer{J: w, K: w}).Recover([]string{scope}); err != nil {
		t.Fatal(err)
	}
	if w.kernel["stray"] || w.kernel[scope] {
		t.Errorf("残留放行未被封住: %v", w.kernel)
	}
}

// 读回发现内核没有真正放行：不得落盘“已放行”，不得返回成功。
type liarKernel struct{ *world }

func (l liarKernel) Allow(string) error { l.calls++; return nil } // 声称成功但什么也没做

func TestRelaxDetectsIneffectiveKernel(t *testing.T) {
	w := newWorld()
	err := (&Enforcer{J: w, K: liarKernel{w}}).Relax(scope)
	if !errors.Is(err, ErrNotEffective) {
		t.Fatalf("得到 %v", err)
	}
	if w.disk[scope] != Denied || w.kernel[scope] {
		t.Errorf("磁盘=%v 内核=%v", w.disk[scope], w.kernel[scope])
	}
}

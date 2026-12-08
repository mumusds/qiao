package grants

import (
	"errors"
	"fmt"
)

// 本文件是 M0-C 的原型：确定放宽与收紧在“内核执行、落盘、重启”三个边界上的顺序（POL-04），
// 并用故障注入证明任何一步崩溃都不会留下错误放行。授权对象、回执签名、六项判定在 M1-C 接入。

// ScopeState 是一个授权范围在本机的持久状态。零值是拒绝。
type ScopeState uint8

const (
	Denied       ScopeState = iota // 默认；内核中不得放行
	AllowPending                   // 已决定放行，尚未核实内核生效；重启后按拒绝处理
	Allowed                        // 已读回核实
)

// Journal 是持久状态。Put 返回 nil 即表示已落盘。
type Journal interface {
	Put(scope string, s ScopeState) error
	Get(scope string) (ScopeState, error)
}

// Kernel 是本机执行点（nftables / 隧道内规则）。Block 须同时终止该范围已建立的流。
type Kernel interface {
	Allow(scope string) error
	Block(scope string) error
	IsOpen(scope string) (bool, error)
	OpenScopes() ([]string, error)
}

var ErrNotEffective = errors.New("grants: 读回结果与预期不符")

// Enforcer 按固定顺序执行放宽与收紧。
type Enforcer struct {
	J Journal
	K Kernel
}

// Relax 放宽一个范围。返回 nil 才可以签发生效回执。
// 顺序：先落盘“待放行”→ 内核放行 → 读回核实 → 落盘“已放行”。
// 任一步失败都回到阻断；阻断本身失败时返回的错误会同时包含两者，调用方须告警。
func (e *Enforcer) Relax(scope string) error {
	if err := e.J.Put(scope, AllowPending); err != nil {
		return err
	}
	fail := func(cause error) error {
		if berr := e.K.Block(scope); berr != nil {
			return fmt.Errorf("%w；且回退阻断失败: %v", cause, berr)
		}
		if jerr := e.J.Put(scope, Denied); jerr != nil {
			return fmt.Errorf("%w；且回退落盘失败: %v", cause, jerr)
		}
		return cause
	}
	if err := e.K.Allow(scope); err != nil {
		return fail(err)
	}
	open, err := e.K.IsOpen(scope)
	if err != nil {
		return fail(err)
	}
	if !open {
		return fail(ErrNotEffective)
	}
	if err := e.J.Put(scope, Allowed); err != nil {
		return fail(err)
	}
	return nil
}

// Tighten 收紧一个范围。顺序：先在内核封住 → 落盘拒绝 → 读回核实。
// 不依赖网关或对端的任何确认（发布阻断项“本地阻断依赖网关或对端确认”）。
// 返回非 nil 时范围可能已封但未落盘，界面须显示“未完成”，调用方须重试。
func (e *Enforcer) Tighten(scope string) error {
	if err := e.K.Block(scope); err != nil {
		return err
	}
	if err := e.J.Put(scope, Denied); err != nil {
		return err
	}
	open, err := e.K.IsOpen(scope)
	if err != nil {
		return err
	}
	if open {
		return ErrNotEffective
	}
	return nil
}

// Recover 在守护进程启动、处理任何流量之前调用。它只做收紧，从不放行：
// 内核里开着、但持久状态不是“已放行”的范围一律封住；停在“待放行”的范围记回拒绝。
// 系统重启后内核为空，“已放行”的范围保持关闭，等上层重新完成六项判定后再走 Relax。
func (e *Enforcer) Recover(known []string) error {
	open, err := e.K.OpenScopes()
	if err != nil {
		return err
	}
	for _, s := range open {
		st, err := e.J.Get(s)
		if err != nil || st != Allowed {
			if berr := e.K.Block(s); berr != nil {
				return berr
			}
		}
	}
	for _, s := range known {
		st, err := e.J.Get(s)
		if err != nil {
			return err
		}
		if st == AllowPending {
			if err := e.J.Put(s, Denied); err != nil {
				return err
			}
		}
	}
	return nil
}

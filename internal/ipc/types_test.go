package ipc

import (
	"errors"
	"fmt"
	"testing"

	"github.com/mumusds/qiao/internal/grants"
)

// 阶段的划分：绿勾只在“已批准 / 已允许、已生效、且本机此刻放行”时出现；
// 等谁、执行失败、暂不放行各有各的阶段（UX-03、T27）。
func TestClassify(t *testing.T) {
	cases := []struct {
		inbound          bool
		state            string
		applied, eff, qd bool
		want             string
	}{
		{false, grants.StDraft, false, false, false, StageDraft},
		{false, grants.StRequested, false, false, true, StageQueued},
		{false, grants.StRequested, false, false, false, StageWaitPeer},
		{false, grants.StAllowed, false, true, false, StageAllowed},
		{false, grants.StAllowed, false, false, false, StageSuspended}, // 证明过期、待与对端核对：没有绿勾
		{false, grants.StAllowed, false, true, true, StageAllowed},     // 出口：重送申请原文在队列里不影响已验证的回执
		{true, grants.StPending, false, false, false, StageWaitMe},
		{true, grants.StApproved, false, false, false, StageApplyFailed}, // 已同意但规则未生效：不是已允许
		{true, grants.StApproved, false, true, false, StageApplyFailed},
		{true, grants.StApproved, true, false, false, StageSuspended},
		{true, grants.StApproved, true, true, true, StageWaitNotify},
		{true, grants.StApproved, true, true, false, StageAllowed},
		{true, grants.StDenied, false, false, false, StageEnded},
		{true, grants.StWithdrawn, true, true, false, StageEnded}, // 终态优先于任何别的字段
		{false, grants.StCancelled, false, false, true, StageEnded},
		{false, grants.StExpired, false, false, false, StageEnded},
		{false, "weird", false, true, false, StageEnded}, // 不认识的状态不会显示成已允许
	}
	for _, c := range cases {
		r := &grants.Row{State: c.state, Applied: c.applied}
		got, text := Classify(c.inbound, r, c.eff, c.qd)
		if got != c.want || text == "" {
			t.Errorf("%+v：得到 %s %q，应为 %s", c, got, text, c.want)
		}
	}
}

func TestAsError(t *testing.T) {
	for err, want := range map[error]string{
		grants.ErrNotFound: CodeNotFound, grants.ErrState: CodeConflict, grants.ErrStale: CodeConflict, grants.ErrMismatch: CodeConflict,
		grants.ErrDuration: CodeBadRequest, grants.ErrNoRule: CodeBadRequest, grants.ErrNotFresh: CodeFailed, errors.New("x"): CodeFailed,
		fmt.Errorf("包了一层：%w", grants.ErrState): CodeConflict, Errf(CodeForbidden, "no"): CodeForbidden,
		fmt.Errorf("%w：req-1", grants.ErrDuplicate): CodeConflict, grants.ErrTooManyPending: CodeConflict,
	} {
		if got := AsError(err).Code; got != want {
			t.Errorf("%v → %s，应为 %s", err, got, want)
		}
	}
	if AsError(nil) != nil {
		t.Error("nil 应保持 nil")
	}
}

func TestSocketFor(t *testing.T) {
	if SocketFor("/var/lib/qiao/client", "/var/lib/qiao/client", "") != DefaultSocket ||
		SocketFor("/tmp/x", "/var/lib/qiao/client", "") != "/tmp/x/qiaod.sock" ||
		SocketFor("/tmp/x", "/var/lib/qiao/client", "/run/a.sock") != "/run/a.sock" {
		t.Error("套接字路径推导不对")
	}
}

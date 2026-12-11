package hostnet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// 系统服务的启停（升级与退网用，L341、CL-06）。只调用 systemctl 的 stop、start、enable、disable、is-active、
// show（只取 MainPID）与 daemon-reload，单元名只接受本产品的写法。实验网与测试把 Systemctl 换成模拟脚本。

// DefaultSystemctl 是 systemctl 的默认路径。
const DefaultSystemctl = "systemctl"

// ErrBadUnit 表示单元名不合规。
var ErrBadUnit = errors.New("hostnet: 单元名不合规")

var unitRE = regexp.MustCompile(`^qiao[a-z0-9-]*\.service$`)

// Services 调用 systemctl 管理本产品的服务单元。
type Services struct {
	Systemctl string // 空表示 DefaultSystemctl
}

func (s Services) run(ctx context.Context, args ...string) (string, error) {
	bin := s.Systemctl
	if bin == "" {
		bin = DefaultSystemctl
	}
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (s Services) unitAction(ctx context.Context, action, unit string) error {
	if !unitRE.MatchString(unit) {
		return fmt.Errorf("%w：%q", ErrBadUnit, unit)
	}
	if out, err := s.run(ctx, action, unit); err != nil {
		return fmt.Errorf("systemctl %s %s：%v %s", action, unit, err, out)
	}
	return nil
}

// Stop 停止单元（没有在运行也不算错）。
func (s Services) Stop(ctx context.Context, unit string) error {
	return s.unitAction(ctx, "stop", unit)
}

// Start 启动单元。
func (s Services) Start(ctx context.Context, unit string) error {
	return s.unitAction(ctx, "start", unit)
}

// Enable 设为开机启动（不立即启动）。
func (s Services) Enable(ctx context.Context, unit string) error {
	return s.unitAction(ctx, "enable", unit)
}

// Disable 取消开机启动。
func (s Services) Disable(ctx context.Context, unit string) error {
	return s.unitAction(ctx, "disable", unit)
}

// DaemonReload 让 systemd 重新读取单元文件。
func (s Services) DaemonReload(ctx context.Context) error {
	if out, err := s.run(ctx, "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload：%v %s", err, out)
	}
	return nil
}

// MainExe 返回单元主进程正在运行的程序文件（/proc/<进程号>/exe 指向的真实路径）；单元没有在运行时返回空串。
// 升级后的健康检查用它确认在运行的是新版本的程序，不必让程序在无认证的接口上报出版本。读别的账户的进程须 root。
func (s Services) MainExe(ctx context.Context, unit string) (string, error) {
	if !unitRE.MatchString(unit) {
		return "", fmt.Errorf("%w：%q", ErrBadUnit, unit)
	}
	out, err := s.run(ctx, "show", "-p", "MainPID", "--value", unit)
	if err != nil {
		return "", fmt.Errorf("systemctl show %s：%v %s", unit, err, out)
	}
	pid, err := strconv.Atoi(out)
	if err != nil || pid < 0 {
		return "", fmt.Errorf("systemctl show %s：MainPID 是 %q", unit, out)
	}
	if pid == 0 {
		return "", nil
	}
	return os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
}

// Active 报告单元是否在运行。systemctl is-active 对不在运行的单元返回非零，这里不算错。
func (s Services) Active(ctx context.Context, unit string) (bool, error) {
	if !unitRE.MatchString(unit) {
		return false, fmt.Errorf("%w：%q", ErrBadUnit, unit)
	}
	out, err := s.run(ctx, "is-active", unit)
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return false, err
	}
	return out == "active", nil
}

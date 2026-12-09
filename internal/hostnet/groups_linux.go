package hostnet

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"regexp"
	"slices"
	"strings"
)

// 本机受限接口的账户组（CL-03、ADR 0012）：安装器建读取组与操作组，并把指定的操作者加进操作组。
// 只建组、加人，不删组、不移人：收回权限由管理员自己用系统工具做。
// 组成员关系由 qiaod 每次调用从本机账户库现查，加进组之后立即生效。

// ErrBadAccountName 表示账户名或组名不合规（只接受常见的 Linux 账户名写法，防止被当作命令选项）。
var ErrBadAccountName = errors.New("hostnet: 账户名或组名不合规")

var accountRE = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

func validAccount(name string) error {
	if !accountRE.MatchString(name) {
		return fmt.Errorf("%w：%q", ErrBadAccountName, name)
	}
	return nil
}

// EnsureGroups 确保这些组存在，不存在的用 groupadd --system 建。返回新建的组名。
func EnsureGroups(ctx context.Context, names ...string) ([]string, error) {
	var made []string
	for _, n := range names {
		if err := validAccount(n); err != nil {
			return made, err
		}
		if _, err := user.LookupGroup(n); err == nil {
			continue
		}
		if out, err := exec.CommandContext(ctx, "groupadd", "--system", n).CombinedOutput(); err != nil {
			return made, fmt.Errorf("hostnet: 建组 %s：%v：%s", n, err, strings.TrimSpace(string(out)))
		}
		made = append(made, n)
	}
	return made, nil
}

// AddToGroup 把已有的账户加进组（usermod -a -G）。已在组里时什么也不做，返回 false。
func AddToGroup(ctx context.Context, account, group string) (bool, error) {
	if err := validAccount(account); err != nil {
		return false, err
	}
	if err := validAccount(group); err != nil {
		return false, err
	}
	u, err := user.Lookup(account)
	if err != nil {
		return false, fmt.Errorf("hostnet: 本机没有账户 %s：%w", account, err)
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return false, fmt.Errorf("hostnet: 本机没有组 %s：%w", group, err)
	}
	if ids, err := u.GroupIds(); err == nil && slices.Contains(ids, g.Gid) {
		return false, nil
	}
	if out, err := exec.CommandContext(ctx, "usermod", "-a", "-G", group, account).CombinedOutput(); err != nil {
		return false, fmt.Errorf("hostnet: 把 %s 加进 %s：%v：%s", account, group, err, strings.TrimSpace(string(out)))
	}
	return true, nil
}

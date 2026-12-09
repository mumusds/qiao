package ipc

import (
	"os/user"
	"strconv"
)

// Role 是调用者在本机接口上的权限。零值是“无权限”。
type Role int

const (
	RoleNone    Role = iota
	RoleRead         // 查看本机状态、两栏、事件
	RoleOperate      // 另可申请、批准、拒绝、撤回、编辑、删除
)

func (r Role) String() string {
	switch r {
	case RoleRead:
		return "read"
	case RoleOperate:
		return "operate"
	}
	return "none"
}

// 默认组名（docs/dev/10）。
const (
	DefaultReadGroup     = "qiao"
	DefaultOperatorGroup = "qiao-operator"
)

// Caller 是一次调用的发起者，取自内核凭据。
type Caller struct {
	UID  uint32
	PID  int32
	Role Role
}

// Authorizer 按调用者的 uid 及其所属组给出角色（规格 3.2：守护进程检查实际 IPC 调用者的 OS 凭据）。
//
//   - root（uid 0）与运行本服务的账户：操作。
//   - OperatorGroup 的成员：操作。
//   - ReadGroup 的成员：读取。
//   - 其他账户（例如运行 AI 生成代码的低权限业务账户）：无权限。
//
// 组成员关系每次调用时现查，所以把账户移出组之后立即生效。查不到账户或组时按无权限处理。
type Authorizer struct {
	ReadGroup     string
	OperatorGroup string
	SelfUID       uint32
	// Groups 返回某 uid 所属各组的名称；nil 时查系统账户库。测试替换它。
	Groups func(uid uint32) ([]string, error)
}

func systemGroups(uid uint32) ([]string, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil, err
	}
	gids, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(gids))
	for _, gid := range gids {
		if g, err := user.LookupGroupId(gid); err == nil {
			names = append(names, g.Name)
		}
	}
	return names, nil
}

// RoleOf 给出某 uid 的角色。
func (a *Authorizer) RoleOf(uid uint32) Role {
	if uid == 0 || uid == a.SelfUID {
		return RoleOperate
	}
	lookup := a.Groups
	if lookup == nil {
		lookup = systemGroups
	}
	names, err := lookup(uid)
	if err != nil {
		return RoleNone
	}
	role := RoleNone
	for _, n := range names {
		switch {
		case n == "":
		case n == a.OperatorGroup:
			return RoleOperate
		case n == a.ReadGroup:
			role = RoleRead
		}
	}
	return role
}

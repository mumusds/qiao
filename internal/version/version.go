// Package version 提供构建时注入的版本信息，供所有 qiao 二进制共用。
package version

import "fmt"

// 由 Makefile 通过 -ldflags -X 注入；未注入时保持开发默认值。
var (
	Version = "0.0.0-dev"
	Commit  = "unknown"
)

// SpecBaseline 是本代码树对应的需求基线版本。
const SpecBaseline = "v1.5"

// String 返回 "<程序名> <版本> (commit <提交>, spec <基线>)"。
func String(program string) string {
	return fmt.Sprintf("%s %s (commit %s, spec %s)", program, Version, Commit, SpecBaseline)
}

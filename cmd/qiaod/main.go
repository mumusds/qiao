// qiaod：客户端系统服务：隧道、端点防火墙、本地授权、审计（CL-01～06）。
//
// 当前为目录骨架，仅输出版本信息。业务实现按 docs/dev/07-里程碑与任务卡.md 逐卡加入。
package main

import (
	"fmt"
	"os"

	"github.com/mumusds/qiao/internal/version"
)

const program = "qiaod"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println(version.String(program))
		return
	}
	fmt.Fprintf(os.Stderr, "%s：尚未实现（骨架阶段）。使用 --version 查看版本。\n", program)
	os.Exit(2)
}

// qiao-install：安装器与预检（OPS-01、OPS-05，对应规格中的 mesh-install）。
//
// 当前为目录骨架，仅输出版本信息。业务实现按 docs/dev/07-里程碑与任务卡.md 逐卡加入。
package main

import (
	"fmt"
	"os"

	"github.com/mumusds/qiao/internal/version"
)

const program = "qiao-install"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println(version.String(program))
		return
	}
	fmt.Fprintf(os.Stderr, "%s：尚未实现（骨架阶段）。使用 --version 查看版本。\n", program)
	os.Exit(2)
}

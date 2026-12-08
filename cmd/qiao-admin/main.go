// qiao-admin：可信管理工具：身份签发、策略签名、受限状态签名器、发布签名（ID-02、POL-05/07、SC-03）。
//
// 当前为目录骨架，仅输出版本信息。业务实现按 docs/dev/07-里程碑与任务卡.md 逐卡加入。
package main

import (
	"fmt"
	"os"

	"github.com/mumusds/qiao/internal/version"
)

const program = "qiao-admin"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println(version.String(program))
		return
	}
	fmt.Fprintf(os.Stderr, "%s：尚未实现（骨架阶段）。使用 --version 查看版本。\n", program)
	os.Exit(2)
}

// tunhold 是实验用的最小“隧道持有者”：创建 TUN、配置地址后一直持有，直到被杀。
// 它模拟 qiaod 崩溃时隧道接口随进程消失的情形，仅用于 test/integration/m0c。
package main

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/mumusds/qiao/internal/hostnet"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "用法: tunhold <接口名> <地址/前缀>")
		os.Exit(2)
	}
	f, err := hostnet.OpenTUN(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, args := range [][]string{{"addr", "add", os.Args[2], "dev", os.Args[1]}, {"link", "set", os.Args[1], "up"}} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "ip %v: %v %s\n", args, err, out)
			os.Exit(1)
		}
	}
	fmt.Println("READY")
	buf := make([]byte, 2048)
	for { // 读走并丢弃进入隧道的包
		if _, err := f.Read(buf); err != nil {
			os.Exit(1)
		}
	}
}

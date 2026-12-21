// totpgen 从标准输入读一行 Base32 种子（或整条 otpauth 地址），打印当前的 6 位 TOTP（RFC 6238，SHA-1，30 秒步长）。
// 只供实验网脚本模拟认证器 App 使用；种子不经参数传入。加 --next 打印下一个时间步的码。
package main

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/totp"
)

func main() {
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.TrimSpace(line)
	if u, err := url.Parse(line); err == nil && u.Scheme == "otpauth" {
		line = u.Query().Get("secret")
	}
	key, err := totp.DecodeSecret(strings.ToUpper(strings.TrimRight(line, "=")))
	if err != nil || len(key) == 0 {
		fmt.Fprintln(os.Stderr, "totpgen: 种子不是有效的 Base32")
		os.Exit(2)
	}
	step := totp.StepOf(time.Now())
	if len(os.Args) > 1 && os.Args[1] == "--next" {
		step++
	}
	fmt.Println(totp.Code(key, step))
}

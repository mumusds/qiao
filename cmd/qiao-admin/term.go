package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/mumusds/qiao/internal/cli"
)

// 签发端的终端是签署前最后一道人工核对。网关在威胁模型里不可信：它给的文字（草稿的提交人与说明、
// 申请编号、设备名、错误信息）里若带终端控制序列，可以遮住真正的差异行或伪造确认提示。
// 所以来自网关的文字一律先过 cleanLine / cleanText（internal/cli 的 CleanLine / CleanText）再打印。

func cleanLine(s string) string { return cli.CleanLine(s) }

func cleanText(s string) string { return cli.CleanText(s) }

// confirm 在不可逆或影响面大的操作之前问一句。yes 为真（--yes）时不问；非交互运行而没有 --yes 时拒绝。
func confirm(yes bool, prompt, cancelled, nonInteractive string) error {
	if yes {
		return nil
	}
	if !cli.IsTTY(os.Stdin) {
		return errors.New(nonInteractive)
	}
	fmt.Print(prompt + "输入 yes 确认：")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != "yes" {
		return errors.New(cancelled)
	}
	return nil
}

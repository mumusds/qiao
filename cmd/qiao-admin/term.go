package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/mumusds/qiao/internal/cli"
)

// 签发端的终端是签署前最后一道人工核对。网关在威胁模型里不可信：它给的文字（草稿的提交人与说明、
// 申请编号、设备名、错误信息）里若带终端控制序列，可以遮住真正的差异行或伪造确认提示。
// 所以来自网关的文字一律先过 cleanLine / cleanText 再打印。

// unsafeRune 报告 r 是否会改变终端显示的方式：控制字符（含 ESC）、双向文字控制符、零宽字符。
func unsafeRune(r rune) bool {
	switch {
	case unicode.IsControl(r), r == unicode.ReplacementChar:
		return true
	case r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0xFEFF:
		return true
	}
	return false
}

// cleanLine 用于只该占一行的文字：控制字符（含换行与制表）一律换成 “�”。
func cleanLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unsafeRune(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

// cleanText 用于可以多行的文字（错误信息）：保留换行与制表，其余同 cleanLine。
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && unsafeRune(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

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

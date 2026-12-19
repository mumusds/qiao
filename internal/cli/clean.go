package cli

import (
	"strings"
	"unicode"
)

// 终端上打印别处来的文字（网关给的、设备签名对象里的）之前先过滤：其中若带终端控制序列，
// 可以改写显示、遮住真正的内容或伪造输出行。

// UnsafeRune 报告 r 是否会改变终端显示的方式：控制字符（含 ESC）、双向文字控制符、零宽字符。
func UnsafeRune(r rune) bool {
	switch {
	case unicode.IsControl(r), r == unicode.ReplacementChar:
		return true
	case r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0xFEFF:
		return true
	}
	return false
}

// CleanLine 用于只该占一行的文字：控制字符（含换行与制表）一律换成 “�”。
func CleanLine(s string) string {
	return strings.Map(func(r rune) rune {
		if UnsafeRune(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

// CleanText 用于可以多行的文字（错误信息）：保留换行与制表，其余同 CleanLine。
func CleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && UnsafeRune(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

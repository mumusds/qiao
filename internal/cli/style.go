package cli

import (
	"os"
	"strings"
)

// Style 给终端输出上色。只在输出是终端时启用（并尊重 NO_COLOR 与 TERM=dumb）；
// 管道、重定向与 --json 的输出不变，脚本可以放心解析（OPS-02）。
// 状态总是同时用符号或文字表达，颜色只是辅助（UX-04）。
type Style struct{ On bool }

// StyleFor 按 f 是否是终端决定是否启用。
func StyleFor(f *os.File) Style {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return Style{}
	}
	return Style{On: IsTTY(f)}
}

func (s Style) wrap(code, text string) string {
	if !s.On || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// 与网站、托盘同一组语义色：生效、待确认、失败、次要、强调。
func (s Style) OK(t string) string     { return s.wrap("32", t) }
func (s Style) Warn(t string) string   { return s.wrap("33", t) }
func (s Style) Bad(t string) string    { return s.wrap("31", t) }
func (s Style) Dim(t string) string    { return s.wrap("2", t) }
func (s Style) Accent(t string) string { return s.wrap("36", t) }
func (s Style) Bold(t string) string   { return s.wrap("1", t) }

// Width 是字符串在等宽终端里占的列数：中日韩文字与全角符号占两列。
func Width(text string) int {
	n := 0
	for _, r := range text {
		switch {
		case r < 0x20:
		case r >= 0x1100 && r <= 0x115f, r >= 0x2e80 && r <= 0xa4cf, r >= 0xac00 && r <= 0xd7a3,
			r >= 0xf900 && r <= 0xfaff, r >= 0xfe30 && r <= 0xfe4f, r >= 0xff00 && r <= 0xff60, r >= 0xffe0 && r <= 0xffe6:
			n += 2
		default:
			n++
		}
	}
	return n
}

// Pad 把 text 补到 width 列。先补齐再上色，对齐才不会被控制序列打乱。
func Pad(text string, width int) string {
	if d := width - Width(text); d > 0 {
		return text + strings.Repeat(" ", d)
	}
	return text
}

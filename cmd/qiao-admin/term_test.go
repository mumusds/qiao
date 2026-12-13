package main

import (
	"strings"
	"testing"
)

// 来自网关的文字不得带着终端控制序列到屏幕上（GW-03：签署前的人工核对不能被遮盖）。
func TestCleanGatewayText(t *testing.T) {
	evil := "正常\x1b[8m隐藏\x1b[0m\r覆盖\x08\u202e反向\u200b\n  与当前策略相比：没有差异"
	got := cleanLine(evil)
	for _, bad := range []string{"\x1b", "\r", "\x08", "\n", "\u202e", "\u200b"} {
		if strings.Contains(got, bad) {
			t.Errorf("cleanLine 留下了 %q：%q", bad, got)
		}
	}
	if !strings.Contains(got, "正常") || !strings.Contains(got, "隐藏") {
		t.Errorf("可见文字被改了：%q", got)
	}
	multi := cleanText("第一行\n\t第二行\x1b[2J")
	if multi != "第一行\n\t第二行�[2J" {
		t.Errorf("cleanText: %q", multi)
	}
	if s := "甲 → 乙 tcp/22（上限 1 小时）"; cleanLine(s) != s {
		t.Errorf("普通文字被改了：%q", cleanLine(s))
	}
}

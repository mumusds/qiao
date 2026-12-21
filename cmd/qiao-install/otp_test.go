package main

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"rsc.io/qr"
)

func TestPrintQR(t *testing.T) {
	c, err := qr.Encode("otpauth://totp/qiao:node-b?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", qr.M)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	printQR(&b, c)
	lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	// 上下各 2 个模块的静区，两行模块画成一行字符。
	if want := (c.Size + 4 + 1) / 2; len(lines) != want {
		t.Fatalf("%d 行，应为 %d", len(lines), want)
	}
	for i, l := range lines {
		if n := utf8.RuneCountInString(l); n != 2+c.Size+4 {
			t.Fatalf("第 %d 行宽 %d，应为 %d", i, n, 2+c.Size+4)
		}
	}
	// 静区是浅色：第一行整行亮块；左上角定位图案的深色边在第二行字符的下半（模块行 0）。
	if strings.Trim(lines[0], " █") != "" || !strings.Contains(lines[1], "▀") {
		t.Fatalf("静区或定位图案不对：\n%s", b.String())
	}
}

func TestGroupSeed(t *testing.T) {
	if got := groupSeed("ABCDEFGHIJ"); got != "ABCD EFGH IJ" {
		t.Fatal(got)
	}
}

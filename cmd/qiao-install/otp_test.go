package main

import (
	"bytes"
	"strings"
	"testing"

	"rsc.io/qr"
)

// matrix 把 printQR 的输出还原成模块矩阵（真 = 深色）。
func matrix(t *testing.T, out string, color bool) [][]bool {
	t.Helper()
	var m [][]bool
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if color {
			if !strings.HasPrefix(l, "  \x1b[38;5;16;48;5;231m") || !strings.HasSuffix(l, "\x1b[0m") {
				t.Fatalf("每行都要自带颜色并复位：%q", l)
			}
			l = strings.TrimSuffix(strings.TrimPrefix(l, "  \x1b[38;5;16;48;5;231m"), "\x1b[0m")
		} else {
			l = strings.TrimPrefix(l, "  ")
		}
		var top, bottom []bool
		for _, r := range l {
			inkTop, inkBottom := r == '█' || r == '▀', r == '█' || r == '▄'
			top, bottom = append(top, inkTop == color), append(bottom, inkBottom == color)
		}
		m = append(m, top, bottom)
	}
	return m
}

func TestPrintQR(t *testing.T) {
	c, err := qr.Encode("otpauth://totp/qiao:node-b?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", qr.M)
	if err != nil {
		t.Fatal(err)
	}
	for _, color := range []bool{true, false} {
		var b bytes.Buffer
		printQR(&b, c, color)
		m := matrix(t, b.String(), color)
		// 两种画法还原出的都是同一幅码：四周 2 个模块的静区是浅色，里面与 qr.Code 逐模块相同。
		if want := (c.Size + 4 + 1) / 2 * 2; len(m) != want {
			t.Fatalf("color=%v：%d 行模块，应为 %d", color, len(m), want)
		}
		for y, row := range m {
			if len(row) != c.Size+4 {
				t.Fatalf("color=%v：第 %d 行宽 %d", color, y, len(row))
			}
			for x, dark := range row {
				qx, qy := x-2, y-2
				want := qx >= 0 && qy >= 0 && qx < c.Size && qy < c.Size && c.Black(qx, qy)
				if dark != want {
					t.Fatalf("color=%v：模块 (%d,%d) 深浅不对", color, qx, qy)
				}
			}
		}
	}
}

func TestGroupSeed(t *testing.T) {
	if got := groupSeed("ABCDEFGHIJ"); got != "ABCD EFGH IJ" {
		t.Fatal(got)
	}
}

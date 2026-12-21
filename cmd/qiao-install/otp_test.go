package main

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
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

// 写出的二维码图片：逐模块与编码结果一致，四周有 4 个模块的静区；文件仅属主可读，已存在时拒绝且不动原文件。
func TestQRImageFile(t *testing.T) {
	c, err := qr.Encode("otpauth://totp/qiao:node-b?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", qr.M)
	if err != nil {
		t.Fatal(err)
	}
	c.Scale = 8
	path := filepath.Join(t.TempDir(), "b.png")
	if err := writeNew(path, c.PNG()); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("权限 %v，应为 0600", fi.Mode().Perm())
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	const border = 4
	if w := img.Bounds().Dx(); w != (c.Size+2*border)*c.Scale || img.Bounds().Dy() != w {
		t.Fatalf("图片 %dx%d，应为边长 %d", w, img.Bounds().Dy(), (c.Size+2*border)*c.Scale)
	}
	for y := -border; y < c.Size+border; y++ {
		for x := -border; x < c.Size+border; x++ {
			r, _, _, _ := img.At((x+border)*c.Scale+c.Scale/2, (y+border)*c.Scale+c.Scale/2).RGBA()
			want := x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Black(x, y)
			if (r < 0x8000) != want {
				t.Fatalf("模块 (%d,%d) 深浅不符", x, y)
			}
		}
	}
	before, _ := os.ReadFile(path)
	if err := writeNew(path, []byte("x")); err == nil {
		t.Fatal("文件已存在时应当拒绝")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("拒绝时不应改动原文件")
	}
}

// 含种子的输出文件不能落在状态目录里（会被当成残留擦掉，或被密文顶替）。
func TestOTPOutInside(t *testing.T) {
	for p, want := range map[string]bool{
		"/var/lib/qiao/client/otp.key": true, "/var/lib/qiao/client/sub/x.png": true, "/var/lib/qiao/client": true,
		"/var/lib/qiao/client/../client/a": true, "/var/lib/qiao/client2/a.png": false, "/root/otp.png": false, "/var/lib/qiao/a": false,
	} {
		if got := inside("/var/lib/qiao/client", p); got != want {
			t.Errorf("inside(%q) = %v，应为 %v", p, got, want)
		}
	}
}

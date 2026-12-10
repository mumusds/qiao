package identity

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeName(t *testing.T) {
	ok := map[string][2]string{
		"开发笔记本":                 {"开发笔记本", "开发笔记本"},
		"  推理机  ":               {"推理机", "推理机"},
		"Dev  Laptop":           {"Dev Laptop", "dev laptop"},
		"ＧＰＵ机":                  {"GPU机", "gpu机"},      // 全角字母规范化为半角
		"Straße":                {"Straße", "strasse"}, // 折叠后与 STRASSE 同键
		"ｶﾞ":                    {"ガ", "ガ"},            // 半角假名加浊点合成
		strings.Repeat("机", 32): {strings.Repeat("机", 32), strings.Repeat("机", 32)},
	}
	for in, want := range ok {
		d, k, err := NormalizeName(in)
		if err != nil || d != want[0] || k != want[1] {
			t.Errorf("%q: 得到 (%q, %q, %v)，应为 %v", in, d, k, err, want)
		}
	}
	bad := map[string]error{
		"":                           ErrNameEmpty,
		"   ":                        ErrNameEmpty,
		strings.Repeat("机", 33):      ErrNameTooLong,
		"a\x00b":                     ErrNameChars,
		"a\nb":                       ErrNameChars,
		"evil‮gnp.exe":               ErrNameChars, // 从右到左覆盖
		"a⁦b⁩":                       ErrNameChars, // 双向隔离
		"zero​width":                 ErrNameChars, // 零宽空格
		"bom" + string(rune(0xFEFF)): ErrNameChars,
		"\xff\xfe":                   ErrNameChars,
	}
	for in, want := range bad {
		if _, _, err := NormalizeName(in); !errors.Is(err, want) {
			t.Errorf("%q: 得到 %v，应为 %v", in, err, want)
		}
	}
}

// 看起来一样的名字必须判为重名（T19）。
func TestNameKeysCollide(t *testing.T) {
	groups := [][]string{
		{"Dev Laptop", "dev laptop", "DEV  LAPTOP", " Dev Laptop ", "Ｄｅｖ Ｌａｐｔｏｐ"},
		{"Straße", "STRASSE", "strasse"},
		{"café", "café"}, // 预组合与组合字符序列
	}
	for _, g := range groups {
		_, first, err := NormalizeName(g[0])
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range g[1:] {
			if _, k, err := NormalizeName(n); err != nil || k != first {
				t.Errorf("%q 与 %q 未判为同名: %q vs %q (%v)", n, g[0], k, first, err)
			}
		}
	}
}

func TestSuggestName(t *testing.T) {
	taken := map[string]bool{"推理机": true, "推理机 2": true}
	got, err := SuggestName("推理机", func(k string) bool { return taken[k] })
	if err != nil || got != "推理机 3" {
		t.Errorf("得到 %q, %v", got, err)
	}
	long := strings.Repeat("机", 32)
	got, err = SuggestName(long, func(k string) bool { return k == long })
	if err != nil || len([]rune(got)) != 32 || !strings.HasSuffix(got, " 2") {
		t.Errorf("长名称候选: %q, %v", got, err)
	}
}

func TestNormalizeNote(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"   ":                    "",
		" 部署新版本，用一小时 ":           "部署新版本，用一小时", // 全角标点照原样（NFC，不是 NFKC）
		"a  b":                   "a b",
		"e\u0301":                "\u00e9",
		strings.Repeat("字", 200): strings.Repeat("字", 200),
	} {
		got, err := NormalizeNote(in)
		if err != nil || got != want {
			t.Errorf("NormalizeNote(%q) = %q, %v；预期 %q", in, got, err, want)
		}
	}
	for _, in := range []string{"双向\u202e控制符", "零宽\u200b", "换\n行", "制\t表", "\x00", "\xff", strings.Repeat("字", 201)} {
		if _, err := NormalizeNote(in); err == nil {
			t.Errorf("NormalizeNote(%q) 没有报错", in)
		}
	}
}

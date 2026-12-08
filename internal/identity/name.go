package identity

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// 设备显示名规则（UX-01）：支持中文，1～32 个字符；去首尾空白，Unicode 规范化（NFKC），
// 过滤控制字符与双向文本控制符；同一网络内按规范化后的折叠形式判重。
// 名称只用于显示与判重，不参与任何授权判定：批准按 device_id 与公钥关联。

const (
	NameMinRunes = 1
	NameMaxRunes = 32
)

var (
	ErrNameEmpty   = errors.New("identity: 名称为空")
	ErrNameTooLong = errors.New("identity: 名称超过 32 个字符")
	ErrNameChars   = errors.New("identity: 名称含不允许的字符")
)

// NormalizeName 返回可显示的规范名称与用于判重的键。
// 控制字符、双向控制符、不可见格式字符不是悄悄删掉而是报错：
// 删掉之后的名称不是用户看到并确认的那个。
func NormalizeName(in string) (display, key string, err error) {
	if !utf8.ValidString(in) {
		return "", "", fmt.Errorf("%w: 不是合法的 UTF-8", ErrNameChars)
	}
	s := norm.NFKC.String(strings.TrimSpace(in))
	if s == "" {
		return "", "", ErrNameEmpty
	}
	for _, r := range s {
		switch {
		case unicode.IsControl(r):
			return "", "", fmt.Errorf("%w: 控制字符 U+%04X", ErrNameChars, r)
		case unicode.Is(unicode.Cf, r): // 含 U+202A–202E、U+2066–2069 双向控制符与零宽字符
			return "", "", fmt.Errorf("%w: 不可见格式字符 U+%04X", ErrNameChars, r)
		case unicode.Is(unicode.Co, r), unicode.Is(unicode.Cs, r), r == utf8.RuneError:
			return "", "", fmt.Errorf("%w: U+%04X", ErrNameChars, r)
		case unicode.IsSpace(r) && r != ' ':
			return "", "", fmt.Errorf("%w: 空白字符 U+%04X", ErrNameChars, r)
		}
	}
	s = strings.Join(strings.Fields(s), " ") // 字符检查通过后，连续空格折叠为一个
	if n := utf8.RuneCountInString(s); n > NameMaxRunes {
		return "", "", fmt.Errorf("%w: 当前 %d 个", ErrNameTooLong, n)
	}
	key = norm.NFKC.String(cases.Fold().String(s))
	return s, key, nil
}

// SuggestName 在 base 已被占用时给出一个可用的候选名（“名称 2”“名称 3”…），不静默覆盖。
func SuggestName(base string, taken func(key string) bool) (string, error) {
	display, key, err := NormalizeName(base)
	if err != nil {
		return "", err
	}
	if !taken(key) {
		return display, nil
	}
	for i := 2; i < 1000; i++ {
		suffix := fmt.Sprintf(" %d", i)
		stem := []rune(display)
		if len(stem)+len(suffix) > NameMaxRunes {
			stem = stem[:NameMaxRunes-len(suffix)]
		}
		d, k, err := NormalizeName(string(stem) + suffix)
		if err == nil && !taken(k) {
			return d, nil
		}
	}
	return "", errors.New("identity: 找不到可用名称")
}

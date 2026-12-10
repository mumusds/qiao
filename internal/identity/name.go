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
	s, why := cleanText(norm.NFKC, in)
	if why != "" {
		return "", "", fmt.Errorf("%w: %s", ErrNameChars, why)
	}
	if s == "" {
		return "", "", ErrNameEmpty
	}
	if n := utf8.RuneCountInString(s); n > NameMaxRunes {
		return "", "", fmt.Errorf("%w: 当前 %d 个", ErrNameTooLong, n)
	}
	key = norm.NFKC.String(cases.Fold().String(s))
	return s, key, nil
}

// 申请说明（UX-02“有权查看的申请说明”）：来源端的操作者写给目的端的一句话，可以不写，至多 200 个字符，
// 字符规则与显示名相同，只是规范化用 NFC 而不是 NFKC：说明不用来判重，NFKC 会把中文的全角标点（，：（））
// 改成半角，改掉的不是对方写的样子。它只是给人看的正文：不参与任何判定，不进审计事件，不上传网关（PRIV-01）。
const NoteMaxRunes = 200

var (
	ErrNoteTooLong = errors.New("identity: 申请说明超过 200 个字符")
	ErrNoteChars   = errors.New("identity: 申请说明含不允许的字符")
)

// NormalizeNote 返回规范化的申请说明；只有空白时返回空串（没有说明）。
func NormalizeNote(in string) (string, error) {
	s, why := cleanText(norm.NFC, in)
	if why != "" {
		return "", fmt.Errorf("%w: %s", ErrNoteChars, why)
	}
	if n := utf8.RuneCountInString(s); n > NoteMaxRunes {
		return "", fmt.Errorf("%w: 当前 %d 个", ErrNoteTooLong, n)
	}
	return s, nil
}

// cleanText 是显示名与申请说明共用的规范化：去首尾空白、按 form 做 Unicode 规范化、连续空格折叠为一个。
// 控制字符、不可见格式字符（含 U+202A–202E、U+2066–2069 双向控制符与零宽字符）、私用区、代理区、
// 换行等空格以外的空白一律报错（why 非空），不悄悄删掉。
func cleanText(form norm.Form, in string) (s, why string) {
	if !utf8.ValidString(in) {
		return "", "不是合法的 UTF-8"
	}
	s = form.String(strings.TrimSpace(in))
	for _, r := range s {
		switch {
		case unicode.IsControl(r):
			return "", fmt.Sprintf("控制字符 U+%04X", r)
		case unicode.Is(unicode.Cf, r):
			return "", fmt.Sprintf("不可见格式字符 U+%04X", r)
		case unicode.Is(unicode.Co, r), unicode.Is(unicode.Cs, r), r == utf8.RuneError:
			return "", fmt.Sprintf("U+%04X", r)
		case unicode.IsSpace(r) && r != ' ':
			return "", fmt.Sprintf("空白字符 U+%04X", r)
		}
	}
	return strings.Join(strings.Fields(s), " "), ""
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

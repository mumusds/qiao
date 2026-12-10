// Package diag 是端点诊断包的脱敏、秘密扫描与写出（CL-05、X04、PRIV-01）。
//
// 诊断包先在内存里整份备好，经两道关才写出：
//  1. 脱敏：JSON 里名称像秘密的字段、日志里 名称=值 形式的秘密字段，值换成 [已抹去]；
//  2. 扫描：整包再按已知秘密的格式扫一遍——PEM 私钥、otpauth 链接、本机真实的解锁秘密与待用邀请码、
//     与解锁秘密或邀请码同形的串。命中任何一项就整包不写，并指出在哪个文件、像哪一种秘密（不显示值）。
//
// 写出只写到用户给的、已存在的目录：在其下新建一个子目录（0700），文件逐个以 O_EXCL 新建（0600），不覆盖任何东西。
package diag

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Redacted 是抹去后留下的占位。
const Redacted = "[已抹去]"

// Item 是诊断包里的一个文件。
type Item struct {
	Name     string // 文件名
	What     string // 内容说明，预览时显示
	Data     []byte
	Skipped  string // 非空：没有收集，写明原因；不产生文件
	Redacted int    // 抹去的处数
}

// secretWords：字段名按“_”“-”“.”切开后，任何一段是其中之一，就当作秘密字段。
var secretWords = map[string]bool{
	"token": true, "tokens": true, "invite": true, "secret": true, "secrets": true, "password": true, "passphrase": true,
	"unlock": true, "totp": true, "otp": true, "recovery": true, "private": true, "privkey": true, "cookie": true, "session": true, "code": true, "codes": true,
}

func secretName(k string) bool {
	for _, w := range strings.FieldsFunc(strings.ToLower(k), func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		if secretWords[w] {
			return true
		}
	}
	return false
}

// RedactJSON 把 JSON 里名称像秘密的字段的值换成占位，返回缩进排版后的内容与抹去的处数。
func RedactJSON(data []byte) ([]byte, int, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, 0, err
	}
	n := 0
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				if secretName(k) && val != nil && val != "" {
					t[k] = Redacted
					n++
					continue
				}
				t[k] = walk(val)
			}
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
		}
		return x
	}
	v = walk(v)
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, 0, err
	}
	return append(out, '\n'), n, nil
}

// 日志里的 名称=值 与 "名称":"值"。
var (
	kvText = regexp.MustCompile(`(?i)\b([a-z_.-]*(?:token|invite|secret|password|passphrase|unlock|totp|otp|recovery|cookie|session|code)[a-z_.-]*)=("(?:[^"\\]|\\.)*"|[^\s]+)`)
	kvJSON = regexp.MustCompile(`(?i)"([a-z_.-]*(?:token|invite|secret|password|passphrase|unlock|totp|otp|recovery|cookie|session|code)[a-z_.-]*)"\s*:\s*"(?:[^"\\]|\\.)*"`)
)

// RedactText 抹去日志文字里 名称=值 与 "名称":"值" 形式的秘密字段，返回新内容与抹去的处数。
func RedactText(data []byte) ([]byte, int) {
	n := 0
	data = kvText.ReplaceAllFunc(data, func(m []byte) []byte {
		k := kvText.FindSubmatch(m)[1]
		if !secretName(string(k)) {
			return m
		}
		n++
		return []byte(string(k) + "=" + Redacted)
	})
	data = kvJSON.ReplaceAllFunc(data, func(m []byte) []byte {
		k := kvJSON.FindSubmatch(m)[1]
		if !secretName(string(k)) {
			return m
		}
		n++
		return []byte(`"` + string(k) + `":"` + Redacted + `"`)
	})
	return data, n
}

// 已知秘密的格式。
var shapes = []struct {
	what string
	re   *regexp.Regexp
	ok   func([]byte) bool // 非空时，匹配到的串还须满足它才算
}{
	{"PEM 私钥", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`), nil},
	{"动态码种子链接（otpauth://）", regexp.MustCompile(`(?i)otpauth://`), nil},
	// 本机解锁秘密：32 字节随机数的 base64（不补齐），43 位。补齐的 44 位 base64（如公钥）以“=”结尾，不算；
	// 前面的“=”照常算作分隔（名称=值）。
	// 随机串几乎必然大小写字母与数字都有（缺任一种的概率小于千分之一）；全小写的路径之类因此不会误报。
	{"与解锁秘密同形的 43 位 base64 串", regexp.MustCompile(`(?:^|[^A-Za-z0-9+/_-])[A-Za-z0-9+/]{43}(?:[^A-Za-z0-9+/=_-]|$)`), mixed},
	// 邀请码与动态码种子：20 字节随机数的 base32（不补齐），32 位大写字母与数字 2～7。
	{"与邀请码或动态码种子同形的 32 位 base32 串", regexp.MustCompile(`(?:^|[^A-Za-z0-9+/_-])[A-Z2-7]{32}(?:[^A-Za-z0-9+/=_-]|$)`), nil},
}

func mixed(m []byte) bool {
	var lo, up, dg bool
	for _, c := range m {
		switch {
		case c >= 'a' && c <= 'z':
			lo = true
		case c >= 'A' && c <= 'Z':
			up = true
		case c >= '0' && c <= '9':
			dg = true
		}
	}
	return lo && up && dg
}

func matchShape(data []byte, i int) bool {
	s := shapes[i]
	if s.ok == nil {
		return s.re.Match(data)
	}
	for _, m := range s.re.FindAll(data, -1) {
		if s.ok(m) {
			return true
		}
	}
	return false
}

// Known 是本机真实的秘密值（解锁秘密、待用邀请码），用于逐字查找。值本身不出现在任何输出里。
type Known struct {
	What  string
	Value []byte
}

// Finding 是一处疑似秘密：在哪个文件、像哪一种。不含值。
type Finding struct {
	File string
	What string
}

func (f Finding) String() string { return f.File + "：" + f.What }

// Scan 按已知秘密的格式与本机真实的秘密值扫描整包。
func Scan(items []Item, known []Known) []Finding {
	var out []Finding
	for _, it := range items {
		if it.Skipped != "" {
			continue
		}
		for _, k := range known {
			if v := bytes.TrimSpace(k.Value); len(v) >= 8 && bytes.Contains(it.Data, v) {
				out = append(out, Finding{it.Name, k.What})
			}
		}
		for i := range shapes {
			if matchShape(it.Data, i) {
				out = append(out, Finding{it.Name, shapes[i].what})
			}
		}
	}
	return out
}

// ErrSecret：扫描命中，整包不写。
var ErrSecret = errors.New("诊断包里有疑似秘密，没有写出")

// Write 先扫描整包，命中即返回 ErrSecret 且不建任何文件；否则在 parent（须已存在）下新建 qiao-diag-<时间> 子目录写出，返回其路径。
func Write(parent string, items []Item, known []Known, now time.Time) (string, error) {
	if f := Scan(items, known); len(f) > 0 {
		parts := make([]string, len(f))
		for i := range f {
			parts[i] = f[i].String()
		}
		return "", fmt.Errorf("%w：%s", ErrSecret, strings.Join(parts, "；"))
	}
	st, err := os.Stat(parent)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s 不是目录", parent)
	}
	dir := filepath.Join(parent, "qiao-diag-"+now.Format("20060102-150405"))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	for _, it := range items {
		if it.Skipped != "" {
			continue
		}
		if it.Name == "" || it.Name != filepath.Base(it.Name) || strings.HasPrefix(it.Name, ".") {
			return dir, fmt.Errorf("文件名不合规：%q", it.Name)
		}
		f, err := os.OpenFile(filepath.Join(dir, it.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return dir, err
		}
		_, werr := f.Write(it.Data)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return dir, werr
		}
	}
	return dir, nil
}

// Size 把字节数写成便于阅读的大小。
func Size(n int) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d 字节", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
}

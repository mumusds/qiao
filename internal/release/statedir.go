package release

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// 状态目录不在默认位置时的单元覆盖（ADR 0028“限度”：单元文件写的是默认状态目录）。
//
// 包里的单元照默认目录写，并且原样放进 etc/systemd/system：卸载靠“与包里的相同”认出自己放的单元，
// 升级与回退原子替换它们。所以实际目录不写进单元本身，而是写成 systemd 的覆盖文件
// etc/systemd/system/<单元>.d/10-qiao-state-dir.conf：只重写单元里提到默认目录的那些指令。
// 覆盖文件由单元内容机械生成；Activate 每次替换单元后按新内容重新生成，升级、回退之后仍然对得上。

// DropinName 是覆盖文件名。
const DropinName = "10-qiao-state-dir.conf"

const dropinMarker = "# qiao-state-dir: "

// DefaultStateDirs 是各组件的默认状态目录，即包里的单元所写的目录。
var DefaultStateDirs = map[string]string{
	"qiao-client":  "/var/lib/qiao/client",
	"qiao-gateway": "/var/lib/qiao/gateway",
	"qiao-admin":   "/var/lib/qiao/admin",
}

var stateDirRE = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)

// ValidStateDir 核对状态目录能原样写进单元：绝对路径、已规整，只含字母、数字与 . _ -。
// 空白、引号、% 等在单元里另有含义，一律不收。
func ValidStateDir(dir string) error {
	if !stateDirRE.MatchString(dir) || filepath.Clean(dir) != dir {
		return fmt.Errorf("release: 状态目录 %q 须是规整的绝对路径，各段只含字母、数字与 . _ -", dir)
	}
	return nil
}

// 这些指令可以重复出现并累加，赋空值清空。覆盖时先清空再把这一节里同名的各行全部重写，
// 没提到默认目录的行也照抄，免得清空时丢掉。其余提到默认目录的指令（如 RequiresMountsFor）只追加：
// 多要求一个默认目录所在的挂载点没有害处。
func resettable(key string) bool {
	return key == "ExecStart" || key == "ExecStartPre" || key == "ExecStartPost" || key == "ExecStop" ||
		key == "ReadWritePaths" || key == "ReadOnlyPaths" || key == "InaccessiblePaths" ||
		strings.HasPrefix(key, "Condition") || strings.HasPrefix(key, "Assert")
}

// replaceDir 把 s 里作为完整路径前缀出现的 def 换成 dir（def 之后须是结尾、/ 或空白）。
func replaceDir(s, def, dir string) (string, bool) {
	var b strings.Builder
	hit := false
	for {
		i := strings.Index(s, def)
		if i < 0 {
			break
		}
		rest := s[i+len(def):]
		b.WriteString(s[:i])
		if rest == "" || rest[0] == '/' || rest[0] == ' ' || rest[0] == '\t' {
			b.WriteString(dir)
			hit = true
		} else {
			b.WriteString(def)
		}
		s = rest
	}
	b.WriteString(s)
	return b.String(), hit
}

// stateDirDropin 由单元内容生成覆盖文件；单元没有提到默认目录时返回 nil。
func stateDirDropin(unit []byte, def, dir string) []byte {
	type line struct{ key, val string }
	type section struct {
		name  string
		lines []line
	}
	var secs []*section
	for _, raw := range strings.Split(string(unit), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if l[0] == '[' && l[len(l)-1] == ']' {
			secs = append(secs, &section{name: l})
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || len(secs) == 0 {
			continue
		}
		s := secs[len(secs)-1]
		s.lines = append(s.lines, line{strings.TrimSpace(k), strings.TrimSpace(v)})
	}
	var out bytes.Buffer
	for _, s := range secs {
		var body []string
		var done []string
		for _, l := range s.lines {
			if _, hit := replaceDir(l.val, def, dir); !hit || slices.Contains(done, l.key) {
				continue
			}
			done = append(done, l.key)
			if !resettable(l.key) {
				for _, m := range s.lines {
					if v, hit := replaceDir(m.val, def, dir); hit && m.key == l.key {
						body = append(body, m.key+"="+v)
					}
				}
				continue
			}
			body = append(body, l.key+"=")
			for _, m := range s.lines {
				if m.key == l.key {
					v, _ := replaceDir(m.val, def, dir)
					body = append(body, m.key+"="+v)
				}
			}
		}
		if len(body) > 0 {
			fmt.Fprintf(&out, "%s\n%s\n", s.name, strings.Join(body, "\n"))
		}
	}
	if out.Len() == 0 {
		return nil
	}
	head := "# 由 qiao-install 生成：状态目录不在默认位置时，重写单元里提到默认目录的指令。\n" +
		"# 不要手改；换目录用 qiao-install install --state-dir 重新生成。升级与回退时按新单元重新生成。\n" +
		dropinMarker + dir + "\n"
	return append([]byte(head), out.Bytes()...)
}

func dropinPath(root, unit string) string {
	return filepath.Join(root, UnitDir, unit+".d", DropinName)
}

// ConfiguredStateDir 读出某个单元的覆盖文件里记的状态目录；没有覆盖文件时为空。
func ConfiguredStateDir(root, unit string) (string, error) {
	data, err := os.ReadFile(dropinPath(root, unit))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(data), "\n") {
		if d, ok := strings.CutPrefix(l, dropinMarker); ok {
			if err := ValidStateDir(d); err != nil {
				return "", err
			}
			return d, nil
		}
	}
	return "", fmt.Errorf("release: %s 不是 qiao-install 生成的覆盖文件", dropinPath(root, unit))
}

func removeDropin(root, unit string) error {
	p := dropinPath(root, unit)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	os.Remove(filepath.Dir(p)) // 空了才删得掉：别人放的覆盖文件不动
	return nil
}

// writeDropin 按单元内容为 unit 写覆盖文件；单元没有提到默认目录、或 dir 就是默认目录时删掉覆盖文件。
// 返回是否写了。
func writeDropin(root, component, unit string, data []byte, dir string) (bool, error) {
	def := DefaultStateDirs[component]
	var body []byte
	if dir != def {
		body = stateDirDropin(data, def, dir)
	}
	if body == nil {
		return false, removeDropin(root, unit)
	}
	p := dropinPath(root, unit)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return false, err
	}
	return true, replaceFile(p, body, 0o644)
}

// SetStateDir 让已激活的 res 的各个单元改用状态目录 dir：为提到默认目录的单元写覆盖文件；
// dir 是默认目录时删掉以前写的覆盖文件。返回写了覆盖文件的单元。
func SetStateDir(root string, res *Installed, dir string) ([]string, error) {
	if err := ValidStateDir(dir); err != nil {
		return nil, err
	}
	if _, ok := DefaultStateDirs[res.Component]; !ok {
		return nil, fmt.Errorf("release: 不认识的组件 %q", res.Component)
	}
	var wrote []string
	for _, u := range res.Units {
		data, err := os.ReadFile(filepath.Join(root, res.Dir, "systemd", u))
		if err != nil {
			return wrote, err
		}
		ok, err := writeDropin(root, res.Component, u, data, dir)
		if err != nil {
			return wrote, err
		}
		if ok {
			wrote = append(wrote, u)
		}
	}
	return wrote, nil
}

// componentStateDir 返回组件现有覆盖文件里记的状态目录；一个覆盖文件也没有时为空。
// 新版本新增的单元也要用同一个目录，所以按组件取，不按单元取。
func componentStateDir(root string, units []string) (string, error) {
	for _, u := range units {
		d, err := ConfiguredStateDir(root, u)
		if err != nil || d != "" {
			return d, err
		}
	}
	return "", nil
}

// InstalledStateDir 返回已装组件的覆盖文件里记的状态目录（绝对路径，不含安装根）；没有覆盖文件、
// 或没装这个组件时为空。升级、卸载、退网没有给状态目录时先看它，再取默认目录。
func InstalledStateDir(root, component string) (string, error) {
	v := CurrentVersion(root, component)
	if v == "" {
		return "", nil
	}
	d, err := Describe(root, component, v)
	if err != nil {
		return "", err
	}
	return componentStateDir(root, d.Units)
}

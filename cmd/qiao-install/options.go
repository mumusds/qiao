package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"go.yaml.in/yaml/v3"
)

// 三种给参数的方式（OPS-01、规格 L224）：命令行参数、--config 参数文件（无人值守）、交互向导。
// 三者都落到同一个 flag.FlagSet 上，再走同一条执行路径与同一套预检。

// noConfigKeys 是不能写进参数文件的选项：参数文件本身，以及只该有意执行一次的操作。
var noConfigKeys = map[string]bool{"config": true, "rotate": true, "rejoin": true, "abandon": true}

// maxConfigSize 是参数文件的大小上限；正常的参数文件不到 2 KiB。
const maxConfigSize = 64 << 10

// applyConfig 把参数文件里的值设到 fs 上。文件是一层 YAML 映射（JSON 也可），
// 键与选项名一一对应（不带“--”），值只能是标量。未知的键、重复的键、
// 嵌套、锚点与别名、多个文档都拒绝；与命令行同时给出且值不同时报错。
func applyConfig(fs *flag.FlagSet, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	f.Close()
	if err != nil {
		return err
	}
	if len(data) > maxConfigSize {
		return fmt.Errorf("参数文件 %s 超过 %d KiB", path, maxConfigSize>>10)
	}
	bad := func(line int, format string, a ...any) error {
		return fmt.Errorf("参数文件 %s 第 %d 行："+format, append([]any{path, line}, a...)...)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("参数文件 %s 是空的", path)
		}
		return fmt.Errorf("参数文件 %s：%w", path, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("参数文件 %s 只能有一个文档", path)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("参数文件 %s 须是“选项名: 值”的列表", path)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	seen := map[string]bool{}
	m := doc.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || k.Anchor != "" {
			return bad(k.Line, "键须是选项名")
		}
		name := k.Value
		if seen[name] {
			return bad(k.Line, "%s 重复出现", name)
		}
		seen[name] = true
		fl := fs.Lookup(name)
		if fl == nil {
			return bad(k.Line, "没有 --%s 这个选项", name)
		}
		if noConfigKeys[name] {
			return bad(k.Line, "--%s 只能在命令行上给出", name)
		}
		if tag := v.ShortTag(); v.Kind != yaml.ScalarNode || v.Anchor != "" || (tag != "!!str" && tag != "!!bool" && tag != "!!int") {
			return bad(v.Line, "%s 的值须是一个字符串、数或 true/false", name)
		}
		if set[name] {
			before := fl.Value.String()
			if err := fl.Value.Set(v.Value); err != nil {
				return bad(v.Line, "%s：%v", name, err)
			}
			if after := fl.Value.String(); after != before {
				return bad(v.Line, "%s 是 %q，命令行的 --%s 是 %q；只给一处，或改成一致", name, after, name, before)
			}
			continue
		}
		if err := fs.Set(name, v.Value); err != nil {
			return bad(v.Line, "%s：%v", name, err)
		}
	}
	return nil
}

// onlyLocation 报告命令行是否只给了状态目录（或什么都没给）：这时在终端上进入向导。
func onlyLocation(fs *flag.FlagSet) bool {
	only := true
	fs.Visit(func(f *flag.Flag) {
		if f.Name != "dir" {
			only = false
		}
	})
	return only && fs.NArg() == 0
}

// flagValues 列出 fs 上被设置过的选项及其值，供测试比对三种方式的结果。
func flagValues(fs *flag.FlagSet) map[string]string {
	out := map[string]string{}
	fs.Visit(func(f *flag.Flag) { out[f.Name] = f.Value.String() })
	return out
}

package cli

import (
	"bytes"
	"errors"
	"flag"
	"strings"
	"testing"
	"time"
)

func TestParseArgs(t *testing.T) {
	mk := func() (*flag.FlagSet, *string, *bool, *time.Duration) {
		fs := NewFlagSet("qiao-x", "do", "目录 [--name 值]")
		return fs, fs.String("name", "", "名称"), fs.Bool("yes", false, "不再询问"), fs.Duration("wait", 3*time.Second, "等多久")
	}
	// 选项与位置参数穿插
	fs, name, yes, _ := mk()
	pos, err := ParseArgs(fs, []string{"dist", "--name", "a", "--yes"}, 1)
	if err != nil || len(pos) != 1 || pos[0] != "dist" || *name != "a" || !*yes {
		t.Fatalf("穿插：%v %v %q %v", pos, err, *name, *yes)
	}
	// 多余的位置参数：指出那个词，后面的选项不会被悄悄丢掉
	fs, _, _, _ = mk()
	_, err = ParseArgs(fs, []string{"dist", "oops", "--name", "a"}, 1)
	var ue *UsageError
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), `"oops"`) {
		t.Fatalf("多余参数：%v", err)
	}
	fs, _, _, _ = mk()
	if _, err = ParseArgs(fs, []string{"extra"}, 0); !errors.As(err, &ue) {
		t.Fatalf("不收位置参数时：%v", err)
	}
	// 英文错误换成中文、双横线
	for args, want := range map[string]string{"-bogus": "未知选项 --bogus", "--name": "选项 --name 需要一个值", "--wait=abc": `选项 --wait 的值 "abc" 无效`} {
		fs, _, _, _ = mk()
		if _, err = ParseArgs(fs, []string{args}, 0); !errors.As(err, &ue) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s：%v", args, err)
		}
	}
	// 显式求助
	fs, _, _, _ = mk()
	if _, err = ParseArgs(fs, []string{"--help"}, 0); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("求助：%v", err)
	}
}

func TestPrintUsage(t *testing.T) {
	fs := NewFlagSet("qiao-x", "do", "目录 [--name 值]")
	fs.String("name", "", "名称")
	fs.Bool("yes", false, "不再询问")
	fs.Duration("wait", 3*time.Second, "等多久")
	var b bytes.Buffer
	PrintUsage(&b, fs, "目录 [--name 值]")
	out := b.String()
	for _, want := range []string{"用法：qiao-x do 目录 [--name 值]\n", "  --name 值\n        名称\n", "  --yes\n        不再询问\n", "  --wait 时长\n        等多久（默认 3s）\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("缺 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, "Usage of") || strings.Contains(out, "\n  -name") {
		t.Errorf("仍有英文表头或单横线：\n%s", out)
	}
}

func TestUnknownCommandText(t *testing.T) {
	if s := UnknownCommandText("qiaoctl", "bogus"); !strings.Contains(s, `未知命令 "bogus"`) {
		t.Error(s)
	}
	if s := UnknownCommandText("qiaoctl", "--dir"); !strings.Contains(s, "要写在命令之后") {
		t.Error(s)
	}
	if !IsHelp("--help") || !IsHelp("help") || IsHelp("status") {
		t.Error("IsHelp")
	}
}

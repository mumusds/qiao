package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// 各命令共用的选项解析与帮助（OPS-02）：帮助是中文、选项一律写成双横线；显式求助（-h、--help）写到标准输出、
// 退出码 0；写错选项、多给了位置参数只报那一处，退出码 2（ExitUsage）。

// NewFlagSet 建一个子命令的选项集。synopsis 是用法的第一行里命令名之后的部分（如 "--id 编号 [--for 时长]"），
// 空则写成“[选项]”。解析出错不直接退出，由 ParseFlags 统一处理。
func NewFlagSet(program, cmd, synopsis string) *flag.FlagSet {
	name := program
	if cmd != "" {
		name += " " + cmd
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() { PrintUsage(fs.Output(), fs, synopsis) }
	return fs
}

// PrintUsage 写出一个子命令的用法：一行概要，接着逐个选项（双横线、值的名字、说明、非零的默认值）。
func PrintUsage(w io.Writer, fs *flag.FlagSet, synopsis string) {
	if synopsis == "" {
		synopsis = "[选项]"
	}
	fmt.Fprintf(w, "用法：%s %s\n", fs.Name(), synopsis)
	first := true
	fs.VisitAll(func(f *flag.Flag) {
		if first {
			fmt.Fprint(w, "\n选项：\n")
			first = false
		}
		value, text := flag.UnquoteUsage(f)
		if v, ok := valueNames[value]; ok {
			value = v
		}
		line := "  --" + f.Name
		if value != "" {
			line += " " + value
		}
		fmt.Fprintln(w, line)
		switch f.DefValue {
		case "", "false", "0", "0s":
		default:
			text += "（默认 " + f.DefValue + "）"
		}
		fmt.Fprintln(w, "        "+text)
	})
}

// valueNames 把标准库给的值类型名换成中文。
var valueNames = map[string]string{"string": "值", "int": "数字", "uint": "数字", "int64": "数字", "uint64": "数字", "float": "数字", "duration": "时长", "value": "值"}

// UsageError 是参数错误：退出码 ExitUsage。
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

// Usagef 造一个参数错误。
func Usagef(format string, a ...any) error { return &UsageError{fmt.Sprintf(format, a...)} }

var (
	reUndefined = regexp.MustCompile(`^flag provided but not defined: -+(.+)$`)
	reNeedsArg  = regexp.MustCompile(`^flag needs an argument: -+(.+)$`)
	reInvalid   = regexp.MustCompile(`^invalid (?:boolean )?value (".*") for flag -+([^:]+): `)
)

// ParseArgs 解析 args，选项与位置参数可以穿插（“verify 目录 --选项 值”与“verify --选项 值 目录”都行）。
// 返回位置参数；多于 maxPos 个时报错并指出多出来的那个词。显式求助返回 flag.ErrHelp。
// 标准库的英文错误换成中文，选项名一律写成双横线。
func ParseArgs(fs *flag.FlagSet, args []string, maxPos int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			msg := err.Error()
			switch {
			case reUndefined.MatchString(msg):
				msg = "未知选项 --" + reUndefined.FindStringSubmatch(msg)[1]
			case reNeedsArg.MatchString(msg):
				msg = "选项 --" + reNeedsArg.FindStringSubmatch(msg)[1] + " 需要一个值"
			case reInvalid.MatchString(msg):
				m := reInvalid.FindStringSubmatch(msg)
				msg = "选项 --" + m[2] + " 的值 " + m[1] + " 无效"
			}
			return nil, Usagef("%s（%s --help 查看可用选项）", msg, fs.Name())
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) > maxPos {
		return nil, Usagef("多余的参数 %q：选项要带 -- 前缀，值紧跟在选项后面（%s --help 查看用法）", pos[maxPos], fs.Name())
	}
	return pos, nil
}

// ParseFlags 同 ParseArgs，但自己处理结果：显式求助把用法写到标准输出并以 0 退出；
// 参数错误写一行到标准错误并以 ExitUsage 退出。
func ParseFlags(fs *flag.FlagSet, args []string, maxPos int) []string {
	pos, err := ParseArgs(fs, args, maxPos)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fs.SetOutput(os.Stdout)
		fs.Usage()
		os.Exit(ExitOK)
	case err != nil:
		fmt.Fprintf(os.Stderr, "%s：%v\n", fs.Name(), err)
		os.Exit(ExitUsage)
	}
	return pos
}

// IsHelp 报告命令行的第一个词是不是显式求助。
func IsHelp(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "-help" || arg == "help"
}

// UnknownCommandText 给出“第一个词不是命令”时的一行提示：先说错在哪，再说去哪看。
func UnknownCommandText(program, arg string) string {
	if strings.HasPrefix(arg, "-") {
		return fmt.Sprintf("%s：选项 %s 要写在命令之后：%s <命令> [选项]。运行 %s help 查看全部命令。", program, arg, program, program)
	}
	return fmt.Sprintf("%s：未知命令 %q。运行 %s help 查看全部命令。", program, arg, program)
}

// UnknownCommand 把 UnknownCommandText 写到标准错误并以 ExitUsage 退出。
func UnknownCommand(program, arg string) {
	fmt.Fprintln(os.Stderr, UnknownCommandText(program, arg))
	os.Exit(ExitUsage)
}

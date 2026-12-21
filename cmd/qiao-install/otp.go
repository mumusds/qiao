package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/totp"
)

// 本文件是“凭动态码批准访问申请”在本机的启用、换绑与停用（勘误 D4、ADR 0030）。
//
// 种子每台设备各自一份，用解锁秘密加密存在状态目录里（internal/keystore）。它只在生成时显示一次：
// 终端上显示二维码与手填用的种子，或用 --seed-out（otpauth 地址）、--qr-out（二维码图片）写进仅属主可读的新文件。
// 之后本机不再给出。
// qiaod 启动时读它，所以启用、换绑、停用之后都要重启 qiaod。

const otpUsage = `用法：qiao-install otp <enroll|disable|status> [选项]

  enroll   生成本机的动态码种子并显示一次（二维码与手填种子），供手机认证器录入。
             不在终端上（无人值守）时用 --qr-out 文件.png 写出二维码图片，或 --seed-out 文件 写出 otpauth 地址。
             之后别的设备向本机申请访问具体端口时，附上认证器此刻的六位码即可由本机直接批准；
             全部端口的申请、输错被锁定期间，仍由本机的人查看后批准。已启用时须加 --replace（旧种子立即作废）
  disable  停用：擦除种子。已经凭动态码批准的访问不受影响，要断开请逐条撤回
  status   是否已启用

启用、换绑、停用在重启 qiaod 之后生效。
`

func installOTP(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, otpUsage)
		return cli.ExitUsage, nil
	}
	fs := flag.NewFlagSet(program+" otp "+args[0], flag.ExitOnError)
	dir := fs.String("dir", cli.DefaultClientDir, "端点状态目录")
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件（仅属主可读；与 qiaod 用的是同一个）")
	replace := fs.Bool("replace", false, "enroll：已启用时换一份新种子，旧种子立即作废")
	seedOut := fs.String("seed-out", "", "enroll：不在终端显示，把 otpauth 地址写进这个新文件（仅属主可读；录入认证器后请删除）")
	qrOut := fs.String("qr-out", "", "enroll：不在终端显示，把二维码写成这个新的 PNG 图片（仅属主可读；拷到有屏幕的机器上扫码后请删除）")
	fs.Parse(args[1:])
	path := filepath.Join(*dir, keystore.OTPFileName)
	switch args[0] {
	case "status":
		if _, err := os.Lstat(path); err == nil {
			fmt.Println("凭动态码批准：已启用（重启 qiaod 之后生效；只限具体端口）。")
		} else {
			fmt.Println("凭动态码批准：未启用。")
		}
		return cli.ExitOK, nil
	case "disable":
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			fmt.Println("凭动态码批准本来就没有启用。")
			return cli.ExitOK, nil
		}
		if err := keystore.Erase(path); err != nil {
			return cli.ExitFailed, err
		}
		fmt.Println("已停用凭动态码批准，种子已擦除。重启 qiaod 之后生效；已批准的访问不受影响，要断开请逐条撤回。")
		return cli.ExitOK, nil
	case "enroll":
		return enrollOTP(*dir, *unlockFile, otpOut{seed: *seedOut, qr: *qrOut}, *replace)
	}
	fmt.Fprint(os.Stderr, otpUsage)
	return cli.ExitUsage, nil
}

// otpOut 是种子不在终端显示时的去处：otpauth 地址的文本文件、二维码的 PNG 图片，可以都给。都为空则在终端显示。
type otpOut struct{ seed, qr string }

func (o otpOut) file() bool { return o.seed != "" || o.qr != "" }

// remove 删掉已经写出的文件（启用没有完成时）。
func (o otpOut) remove() {
	for _, p := range []string{o.seed, o.qr} {
		if p != "" {
			os.Remove(p)
		}
	}
}

// writeNew 把含种子的内容写进一个还不存在的文件：仅属主可读，写完刷盘；写不成不留文件。
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("须是一个还不存在的文件：%w", err)
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = syncDir(filepath.Dir(path))
	}
	if werr != nil {
		os.Remove(path)
	}
	return werr
}

// syncDir 把目录项的改动（新建、改名）刷到盘上。
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// inside 报告 p 是否落在目录 dir 里面（按整理后的绝对路径比较）。
func inside(dir, p string) bool {
	d, err1 := filepath.Abs(dir)
	a, err2 := filepath.Abs(p)
	if err1 != nil || err2 != nil {
		return true // 判断不了就当作在里面：拒绝
	}
	rel, err := filepath.Rel(d, a)
	return err != nil || rel == "." || !(rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// enrollOTP 生成种子、加密落盘并显示一次。
func enrollOTP(dir, unlockFile string, out otpOut, replace bool) (int, error) {
	path := filepath.Join(dir, keystore.OTPFileName)
	_, err := os.Lstat(path)
	exists := err == nil
	if exists && !replace {
		return cli.ExitConflict, errors.New("凭动态码批准已经启用。要换一份新种子（旧的立即作废）请加 --replace")
	}
	if !out.file() && !cli.IsTTY(os.Stdout) {
		return cli.ExitUsage, errors.New("种子只显示一次，须在终端上运行；无人值守时写进仅属主可读的新文件：qiao-install otp enroll --qr-out 文件.png（二维码图片）或 --seed-out 文件（otpauth 地址）；安装时是 client --otp-qr-out、--otp-seed-out")
	}
	if out.seed != "" && out.seed == out.qr {
		return cli.ExitUsage, errors.New("--seed-out 与 --qr-out 不能是同一个文件")
	}
	for _, p := range []string{out.seed, out.qr} {
		if p != "" && inside(dir, p) {
			return cli.ExitUsage, fmt.Errorf("含种子的输出文件不能放在状态目录 %s 里面（那里的种子是加密保存的）：%s", dir, p)
		}
	}
	en, err := endpoint.LoadEnrolled(dir, time.Now())
	if err != nil {
		return cli.ExitFailed, fmt.Errorf("本机还没有入网，先完成 qiao-install client：%w", err)
	}
	secret, _, err := cli.Unlock(dir, unlockFile, false)
	if err != nil {
		return cli.ExitUsage, err
	}
	// 解锁秘密要与 qiaod 用的一致，否则 qiaod 读不出种子：用本机授权密钥核对。
	if _, err := keystore.Load(filepath.Join(dir, "auth.key"), secret, core.PurposeDeviceAuth); err != nil {
		return cli.ExitFailed, fmt.Errorf("解锁秘密与本机密钥不符：%w", err)
	}
	seed, err := totp.NewSecret()
	if err != nil {
		return cli.ExitFailed, err
	}
	blob, err := keystore.SealSecret(keystore.PurposeEndpointOTP, seed, secret, keystore.DefaultKDF)
	if err != nil {
		return cli.ExitFailed, err
	}
	uri := totp.URI("qiao", en.State.Name, seed)
	// 先把要给人的那一份准备好，再落盘：写不出去就不启用。
	if out.seed != "" {
		if err := writeNew(out.seed, []byte(uri+"\n")); err != nil {
			return cli.ExitFailed, fmt.Errorf("--seed-out：%w", err)
		}
	}
	if out.qr != "" {
		code, err := qr.Encode(uri, qr.M)
		if err == nil {
			code.Scale = 8 // 每个模块 8 像素：手机对着普通屏幕扫得出
			err = writeNew(out.qr, code.PNG())
		}
		if err != nil {
			if out.seed != "" {
				os.Remove(out.seed)
			}
			return cli.ExitFailed, fmt.Errorf("--qr-out：%w", err)
		}
	}
	// 换绑时新种子先完整写到旁边，再原子地改名顶上：任何时刻 otp.key 要么是完整的旧种子，要么是完整的新种子。
	// 旧文件先另起一个名字留住，顶替之后再擦（改名只是摘掉旧文件，不会覆写它的内容）。
	next, old := path+".new", path+".old"
	_ = keystore.Erase(next) // 上次中断留下的
	_ = keystore.Erase(old)
	err = keystore.Save(next, blob)
	if err == nil && exists {
		err = os.Link(path, old)
	}
	if err == nil {
		err = os.Rename(next, path)
	}
	if err != nil {
		_ = keystore.Erase(next)
		_ = os.Remove(old) // 只是旧文件的另一个名字，旧文件本身不动
		out.remove()
		return cli.ExitFailed, fmt.Errorf("没有改动（原来的状态不变）：%w", err)
	}
	if err := syncDir(dir); err != nil {
		return cli.ExitFailed, fmt.Errorf("新种子已写入，但没能确认落盘（断电后可能丢失；届时重新运行 enroll --replace）：%w", err)
	}
	if exists {
		if err := keystore.Erase(old); err != nil {
			fmt.Fprintf(os.Stderr, "注意：新种子已生效，但旧种子的文件没能擦除，请手工删除 %s：%v\n", old, err)
		}
	}
	if out.file() {
		fmt.Println("已启用凭动态码批准。种子没有在这里显示，写在下面的文件里（仅属主可读）：")
		if out.qr != "" {
			fmt.Printf("  二维码图片：%s（拷到有屏幕的机器上打开，用手机认证器扫描）\n", out.qr)
		}
		if out.seed != "" {
			fmt.Printf("  otpauth 地址：%s（手填种子用）\n", out.seed)
		}
		fmt.Println("这些文件里就是种子：录入认证器后请删除；转交时走你们转交其他秘密的途径，不要经聊天工具、工单或邮件。")
	} else {
		fmt.Printf("已启用凭动态码批准。用手机认证器扫描下面的二维码，或手工添加（名称 %s，基于时间，SHA-1，6 位，30 秒）。\n", en.State.Name)
		fmt.Println("下面的内容只显示这一次，本机之后不再给出；不要截图外传。")
		fmt.Println()
		color := cli.StyleFor(os.Stdout).On
		if code, err := qr.Encode(uri, qr.M); err == nil {
			printQR(os.Stdout, code, color)
		}
		fmt.Printf("\n  种子（手填用）：%s\n\n", groupSeed(totp.EncodeSecret(seed)))
		if !color {
			fmt.Println("这个终端不带颜色：二维码只在深色背景下扫得出，扫不出就手填种子。")
		}
	}
	fmt.Println("重启 qiaod 之后生效。之后别的设备申请访问本机的具体端口时附上认证器此刻的六位码，本机即直接批准；")
	fmt.Println("全部端口的申请仍须在本机查看后批准。手机丢失或怀疑种子泄露：qiao-install otp enroll --replace 或 otp disable。")
	return cli.ExitOK, nil
}

// groupSeed 把 Base32 种子按 4 个字符分组，便于手填。
func groupSeed(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// printQR 用半高块字符把二维码画到终端上：一行字符画两行模块，四周留 2 个模块的静区。
//
// color 为真时显式指定颜色（256 色里的纯黑与纯白）：深色模块黑、浅色模块白，与终端主题无关，深色、浅色背景都能扫。
// 为假时（NO_COLOR、TERM=dumb）不带颜色码，浅色模块画成亮块：只在深色背景的终端上能扫，这时请手填种子。
func printQR(w io.Writer, c *qr.Code, color bool) {
	const quiet = 2
	dark := func(x, y int) bool {
		return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Black(x, y)
	}
	// 亮块字符画的是“前景色”的那一半：带颜色时前景是黑（深色模块），不带颜色时前景是终端的亮色（浅色模块）。
	ink := func(x, y int) bool { return dark(x, y) == color }
	for y := -quiet; y < c.Size+quiet; y += 2 {
		var b strings.Builder
		b.WriteString("  ")
		if color {
			b.WriteString("\x1b[38;5;16;48;5;231m")
		}
		for x := -quiet; x < c.Size+quiet; x++ {
			top, bottom := ink(x, y), ink(x, y+1)
			if y+1 >= c.Size+quiet {
				bottom = !color // 模块行数为奇数时最后半行补成静区
			}
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		if color {
			b.WriteString("\x1b[0m")
		}
		fmt.Fprintln(w, b.String())
	}
}

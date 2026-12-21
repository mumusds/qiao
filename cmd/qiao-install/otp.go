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
// 终端上显示二维码与手填用的种子，或用 --seed-out 写进一个仅属主可读的新文件。之后本机不再给出。
// qiaod 启动时读它，所以启用、换绑、停用之后都要重启 qiaod。

const otpUsage = `用法：qiao-install otp <enroll|disable|status> [选项]

  enroll   生成本机的动态码种子并显示一次（二维码与手填种子），供手机认证器录入。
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
		return enrollOTP(*dir, *unlockFile, *seedOut, *replace)
	}
	fmt.Fprint(os.Stderr, otpUsage)
	return cli.ExitUsage, nil
}

// enrollOTP 生成种子、加密落盘并显示一次。
func enrollOTP(dir, unlockFile, seedOut string, replace bool) (int, error) {
	path := filepath.Join(dir, keystore.OTPFileName)
	_, err := os.Lstat(path)
	exists := err == nil
	if exists && !replace {
		return cli.ExitConflict, errors.New("凭动态码批准已经启用。要换一份新种子（旧的立即作废）请加 --replace")
	}
	if seedOut == "" && !cli.IsTTY(os.Stdout) {
		return cli.ExitUsage, errors.New("种子只显示一次，须在终端上运行；无人值守时把它写进一个仅属主可读的新文件：qiao-install otp enroll --seed-out 文件（安装时：client --otp-seed-out 文件）")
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
	if seedOut != "" {
		f, err := os.OpenFile(seedOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return cli.ExitFailed, fmt.Errorf("--seed-out 须是一个还不存在的文件：%w", err)
		}
		_, werr := io.WriteString(f, uri+"\n")
		if werr == nil {
			werr = f.Sync()
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(seedOut)
			return cli.ExitFailed, werr
		}
	}
	// 换绑时新种子先完整写到旁边，再擦旧的、改名顶上：写新文件失败（磁盘满等）时旧种子原样还在。
	next := path + ".new"
	_ = keystore.Erase(next) // 上次中断留下的
	err = keystore.Save(next, blob)
	if err == nil && exists {
		err = keystore.Erase(path)
	}
	if err == nil {
		err = os.Rename(next, path)
	}
	if err != nil {
		_ = keystore.Erase(next)
		if seedOut != "" {
			os.Remove(seedOut)
		}
		if _, serr := os.Lstat(path); exists && serr != nil {
			return cli.ExitFailed, fmt.Errorf("换绑没有完成，而且旧种子已经擦除：凭动态码批准现在是停用状态，请重新运行 enroll：%w", err)
		}
		return cli.ExitFailed, fmt.Errorf("没有改动（原来的状态不变）：%w", err)
	}
	if seedOut != "" {
		fmt.Printf("已启用凭动态码批准。otpauth 地址已写进 %s（含种子：录入认证器后请删除这个文件）。\n", seedOut)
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

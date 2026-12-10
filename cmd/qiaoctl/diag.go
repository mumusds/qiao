package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/diag"
	"github.com/mumusds/qiao/internal/doctor"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/version"
)

// 本文件是诊断包（CL-05、X04、PRIV-01）：先预览，脱敏并扫描，用户确认后只写到用户给的目录。

// diagLeftOut 是预览与 summary.txt 里写明的“不包含”。
const diagLeftOut = "不包含：私钥与解锁秘密、邀请码、验证码与恢复凭据、业务正文、连接日志、授权日志（授权日志用 qiaoctl audit export 另行导出，带签名）。"

const diagEvents = 200

func diagCmd(fs *flag.FlagSet, dir, socket, tun *string, cl func() *ipc.Client) error {
	out := fs.String("out", "", "写入诊断包的目录（须已存在；在其下新建 qiao-diag-时间 子目录）。不给则只预览")
	yes := fs.Bool("yes", false, "不再询问，直接写入（非交互时必须）")
	logFile := fs.String("log", "", "qiaod 的日志文件；不给则取 journalctl -u qiaod")
	lines := fs.Int("lines", 300, "日志取最后多少行（至多 5000）")
	fs.Parse(os.Args[2:])
	if fs.NArg() > 0 {
		return usageErr("diag 不接受位置参数")
	}
	if *lines < 1 || *lines > 5000 {
		return usageErr("--lines 须在 1～5000")
	}
	interactive := cli.IsTTY(os.Stdin) && cli.IsTTY(os.Stdout)
	if *out != "" && !*yes && !interactive {
		return usageErr("非交互时须加 --yes 才写入；先不加 --out 运行一次看预览")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	now := time.Now()
	items := collectDiag(ctx, cl(), *dir, *socket, *tun, *logFile, *lines, now)
	known := knownSecrets(*dir)
	findings := diag.Scan(items, known)
	diagPreview(os.Stdout, cli.StyleFor(os.Stdout), items, findings)
	if len(findings) > 0 {
		return fmt.Errorf("%w：%d 处，见上", diag.ErrSecret, len(findings))
	}
	if *out == "" {
		fmt.Println("这只是预览，没有写入任何文件。确认无误后加 --out 目录 写入。")
		return nil
	}
	if !*yes {
		fmt.Printf("写入到 %s 下新建的子目录？输入 yes 继续：", *out)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			fmt.Println("已放弃，没有写入。")
			return nil
		}
	}
	path, err := diag.Write(*out, items, known, now)
	if err != nil {
		return err
	}
	fmt.Printf("已写入 %s（目录仅属主可读）。发送前可以再逐个打开看一遍。\n", path)
	return nil
}

// knownSecrets 读出本机真实的解锁秘密与待用邀请码（读得到时，即以 root 运行时），供逐字查找。
func knownSecrets(dir string) []diag.Known {
	var out []diag.Known
	for file, what := range map[string]string{cli.LocalUnlockFile: "本机解锁秘密", "invite.pending": "待用的邀请码"} {
		if data, err := os.ReadFile(filepath.Join(dir, file)); err == nil {
			out = append(out, diag.Known{What: what, Value: data})
		}
	}
	return out
}

func jsonItem(name, what string, v any, err error) diag.Item {
	it := diag.Item{Name: name, What: what}
	if err != nil {
		it.Skipped = err.Error()
		return it
	}
	raw, err := json.Marshal(v)
	if err == nil {
		it.Data, it.Redacted, err = diag.RedactJSON(raw)
	}
	if err != nil {
		it.Skipped = "整理失败：" + err.Error()
	}
	return it
}

func runCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s 失败：%s", name, msg)
	}
	return out.Bytes(), nil
}

// tailFile 取文件最后 n 行，最多读最后 4 MB。
func tailFile(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const window = 4 << 20
	if st, err := f.Stat(); err == nil && st.Size() > window {
		if _, err := f.Seek(st.Size()-window, io.SeekStart); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, window))
	if err != nil {
		return nil, err
	}
	ls := strings.SplitAfter(string(data), "\n")
	if len(ls) > 0 && ls[len(ls)-1] == "" {
		ls = ls[:len(ls)-1]
	}
	return []byte(strings.Join(ls[max(0, len(ls)-n):], "")), nil
}

func collectDiag(ctx context.Context, c *ipc.Client, dir, socket, tun, logFile string, lines int, now time.Time) []diag.Item {
	var items []diag.Item
	// 版本与系统
	var v strings.Builder
	fmt.Fprintf(&v, "%s\n收集时间：%s\n", version.String(program), now.Format(time.RFC3339))
	if k, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		fmt.Fprintf(&v, "内核：%s", k)
	}
	if osr, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(osr), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				fmt.Fprintf(&v, "发行版：%s\n", strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`))
			}
		}
	}
	items = append(items, diag.Item{Name: "version.txt", What: "版本、内核与发行版", Data: []byte(v.String())})

	st, err := c.Status(ctx)
	items = append(items, jsonItem("status.json", "本机服务状态：对端名称、组网地址、指纹、路径与两栏授权", st, err))
	evs, err := c.Events(ctx, 0, 0)
	if len(evs) > diagEvents {
		evs = evs[len(evs)-diagEvents:]
	}
	items = append(items, jsonItem("events.json", fmt.Sprintf("本机事件（最新 %d 条）", diagEvents), evs, err))
	r := doctor.Run(ctx, doctor.Options{Dir: dir, Socket: socket, Tun: tun, Now: now})
	items = append(items, jsonItem("doctor.json", "自检结果", r, nil))

	// 本机网络：含各接口的真实地址与路由
	var nb strings.Builder
	var nerr []string
	for _, args := range [][]string{{"addr"}, {"-4", "route", "show", "table", "all"}, {"-6", "route"}, {"rule"}} {
		out, err := runCmd(ctx, "ip", args...)
		if err != nil {
			nerr = append(nerr, err.Error())
			continue
		}
		fmt.Fprintf(&nb, "$ ip %s\n%s\n", strings.Join(args, " "), out)
	}
	net := diag.Item{Name: "network.txt", What: "本机接口地址、路由与策略路由（含真实地址）", Data: []byte(nb.String())}
	if nb.Len() == 0 {
		net.Skipped = strings.Join(nerr, "；")
	}
	items = append(items, net)

	guard := diag.Item{Name: "nft-guard.txt", What: "出站保护规则（nft 表 " + hostnet.GuardTable + "）"}
	if os.Geteuid() != 0 {
		guard.Skipped = "需要 root"
	} else if out, err := hostnet.ShowGuard(ctx, hostnet.ExecNft); err != nil {
		guard.Skipped = err.Error()
	} else {
		guard.Data = []byte(out)
	}
	items = append(items, guard)

	lg := diag.Item{Name: "qiaod-log.txt", What: fmt.Sprintf("qiaod 日志最后 %d 行（已抹去名称像秘密的字段）", lines)}
	var data []byte
	if logFile != "" {
		lg.What = fmt.Sprintf("%s 最后 %d 行（已抹去名称像秘密的字段）", logFile, lines)
		data, err = tailFile(logFile, lines)
	} else {
		data, err = runCmd(ctx, "journalctl", "-u", "qiaod", "-n", fmt.Sprint(lines), "--no-pager", "-o", "short-iso")
	}
	if err != nil {
		lg.Skipped = err.Error() + "（可用 --log 指定日志文件）"
	} else {
		lg.Data, lg.Redacted = diag.RedactText(data)
	}
	items = append(items, lg)

	var sum strings.Builder
	fmt.Fprintf(&sum, "qiao 诊断包，收集于 %s。\n\n", now.Format(time.RFC3339))
	for _, it := range items {
		if it.Skipped != "" {
			fmt.Fprintf(&sum, "%-14s 未收集：%s\n", it.Name, it.Skipped)
		} else {
			fmt.Fprintf(&sum, "%-14s %s\n", it.Name, it.What)
		}
	}
	fmt.Fprintf(&sum, "\n%s\n收集后按已知秘密的格式扫描过整包，没有发现才写出。\n", diagLeftOut)
	items = append(items, diag.Item{Name: "summary.txt", What: "本清单", Data: []byte(sum.String())})
	return items
}

func diagPreview(w io.Writer, s cli.Style, items []diag.Item, findings []diag.Finding) {
	fmt.Fprintln(w, s.Bold("诊断包预览")+s.Dim("（还没有写入任何文件）"))
	nameW, whatW := 0, 0
	for _, it := range items {
		nameW, whatW = max(nameW, cli.Width(it.Name)), max(whatW, cli.Width(it.What))
	}
	redacted := 0
	for _, it := range items {
		if it.Skipped != "" {
			fmt.Fprintf(w, "  %s  %s\n", cli.Pad(it.Name, nameW), s.Dim("未收集："+it.Skipped))
			continue
		}
		fmt.Fprintf(w, "  %s  %s  %s\n", cli.Pad(it.Name, nameW), cli.Pad(it.What, whatW), s.Dim(diag.Size(len(it.Data))))
		redacted += it.Redacted
	}
	fmt.Fprintln(w, diagLeftOut)
	if redacted > 0 {
		fmt.Fprintf(w, "已抹去 %d 处名称像秘密的字段。\n", redacted)
	}
	if len(findings) == 0 {
		fmt.Fprintln(w, s.OK("✓")+" 按已知秘密的格式扫描整包：没有发现。")
		return
	}
	fmt.Fprintln(w, s.Bad("✗ 发现疑似秘密，诊断包不写出：")) // 只说在哪、像什么，不显示值
	for _, f := range findings {
		fmt.Fprintf(w, "    %s\n", f.String())
	}
	fmt.Fprintln(w, s.Dim("→ 日志里出现秘密本身就是问题：请把这份预览（不含秘密的值）报告给维护者；可用 --log 指定别的日志或减小 --lines 后重试"))
}

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	netmail "net/mail"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/desktopui"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/gateway/conf"
	"github.com/mumusds/qiao/internal/gateway/mail"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/preflight"
)

// 交互安装向导（OPS-01、OPS-05；规格 L224）。
//
// 只在终端上、命令行除 --dir 外什么都没给时进入。每个问题对应一个选项，回答设到同一个
// flag.FlagSet 上，之后与参数方式、参数文件方式走同一条执行路径与同一套预检。
// 每答一项就把回答存进状态目录的进度文件（不含秘密），中断后再运行从断点继续；
// 邀请码在终端上隐藏输入时只留在内存里，续上时要再输一次。

const fileProgress = "install-progress.json"

var (
	errWizardEOF = errors.New("向导中断：已回答的项目已保存，再运行时从断点继续")
	errDeclined  = errors.New("未执行：回答已保存，再运行时从确认这一步继续")
)

// exitError 带上退出码，供向导把预检冲突等结果原样交给 main。
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

type progress struct {
	Kind    string            `json:"kind"`    // gateway 或 client
	Answers map[string]string `json:"answers"` // 问题编号 → 回答；不含秘密
}

type wizard struct {
	dir, kind string
	in        *bufio.Reader
	out       io.Writer
	hidden    func(prompt string) ([]byte, error)
	preflight func(netip.Prefix, string) error
	hostname  func() (string, error)
	sudoUser  string
	p         progress
	resumed   bool
}

func newWizard(dir, kind string) *wizard {
	return &wizard{dir: dir, kind: kind, in: bufio.NewReader(os.Stdin), out: os.Stdout, hidden: cli.ReadHidden,
		preflight: preflightOverlay, hostname: os.Hostname, sudoUser: os.Getenv("SUDO_USER")}
}

func (w *wizard) progressPath() string { return filepath.Join(w.dir, fileProgress) }

// start 打印开场说明，读上次的进度并问是否续上。
func (w *wizard) start(title string) error {
	w.p = progress{Kind: w.kind, Answers: map[string]string{}}
	if err := cli.LockDir(w.dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Fprintf(w.out, "%s。直接回车接受方括号里的默认值；每答一项都保存在 %s（不含秘密），中断后再运行从断点继续。\n\n", title, w.progressPath())
	data, err := os.ReadFile(w.progressPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var p progress
	if err := json.Unmarshal(data, &p); err != nil || p.Kind != w.kind || p.Answers == nil {
		return fmt.Errorf("向导进度文件 %s 认不出来：删掉它再运行，从头开始", w.progressPath())
	}
	fmt.Fprintf(w.out, "上次的向导没有走完（已回答 %d 项）。\n", len(p.Answers))
	cont, err := w.yes("从断点继续？选 n 从头开始", true)
	if err != nil {
		return err
	}
	if !cont {
		return os.Remove(w.progressPath())
	}
	w.p, w.resumed = p, true
	return nil
}

func (w *wizard) save() error {
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		return err
	}
	if err := cli.LockDir(w.dir); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(w.p, "", "  ")
	return writeAtomic(w.progressPath(), append(data, '\n'), 0o600)
}

// finish 在安装做完后删掉进度文件。
func (w *wizard) finish() { _ = os.Remove(w.progressPath()) }

// forget 去掉一项回答（例如“还没有信任根”这种不该记住的回答）。
func (w *wizard) forget(id string) error {
	if _, ok := w.p.Answers[id]; !ok {
		return nil
	}
	delete(w.p.Answers, id)
	return w.save()
}

// get 返回问题 id 的回答：上次答过的直接用并显示出来，否则提问并保存。
func (w *wizard) get(id, label string, ask func() (string, error)) (string, error) {
	if v, ok := w.p.Answers[id]; ok {
		fmt.Fprintf(w.out, "%s：%s（上次的回答）\n", label, showAnswer(v))
		return v, nil
	}
	v, err := ask()
	if err != nil {
		return "", err
	}
	w.p.Answers[id] = v
	return v, w.save()
}

func showAnswer(v string) string {
	switch v {
	case "":
		return "不设"
	case "yes":
		return "是"
	case "no":
		return "否"
	}
	return v
}

func (w *wizard) line(prompt string) (string, error) {
	fmt.Fprint(w.out, prompt)
	s, err := w.in.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		fmt.Fprintln(w.out)
		return "", errWizardEOF
	}
	return strings.TrimSpace(s), nil
}

// text 提问一行文字；空回答取默认值；check 不过时说明原因并重问。
func (w *wizard) text(label, def string, check func(string) error) (string, error) {
	prompt := label + "："
	if def != "" {
		prompt = label + " [" + def + "]："
	}
	for {
		s, err := w.line(prompt)
		if err != nil {
			return "", err
		}
		if s == "" {
			s = def
		}
		if check != nil {
			if err := check(s); err != nil {
				fmt.Fprintf(w.out, "  %v\n", err)
				continue
			}
		}
		return s, nil
	}
}

func (w *wizard) yes(label string, def bool) (bool, error) {
	hint := "[Y/n]"
	if !def {
		hint = "[y/N]"
	}
	for {
		s, err := w.line(label + " " + hint + "：")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(s) {
		case "":
			return def, nil
		case "y", "yes", "是":
			return true, nil
		case "n", "no", "否":
			return false, nil
		}
		fmt.Fprintln(w.out, "  请回答 y 或 n")
	}
}

// yesNo 是 yes 的字符串形式，供保存进度。
func (w *wizard) yesNo(label string, def bool) func() (string, error) {
	return func() (string, error) {
		ok, err := w.yes(label, def)
		return map[bool]string{true: "yes", false: "no"}[ok], err
	}
}

// choose 列出编号选项，返回所选的值。
func (w *wizard) choose(label string, values, texts []string, def int) func() (string, error) {
	return func() (string, error) {
		fmt.Fprintln(w.out, label)
		for i, t := range texts {
			fmt.Fprintf(w.out, "  %d) %s\n", i+1, t)
		}
		for {
			s, err := w.line(fmt.Sprintf("选择 [%d]：", def+1))
			if err != nil {
				return "", err
			}
			if s == "" {
				return values[def], nil
			}
			if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(values) {
				return values[n-1], nil
			}
			fmt.Fprintf(w.out, "  请输入 1～%d\n", len(values))
		}
	}
}

func set(fs *flag.FlagSet, name, value string) {
	if err := fs.Set(name, value); err != nil {
		panic(fmt.Sprintf("向导设置 --%s：%v", name, err)) // 只有选项名写错才会走到这里
	}
}

// confirm 显示等价的命令与对本机的影响，输入 yes 才继续。
func (w *wizard) confirm(cmd string, fs *flag.FlagSet, notes, impact []string) error {
	fmt.Fprintln(w.out, "\n即将执行，等价于：")
	fmt.Fprintln(w.out, "  "+commandLine(cmd, fs))
	for _, n := range notes {
		fmt.Fprintln(w.out, "  "+n)
	}
	fmt.Fprintln(w.out, "对本机的影响：")
	for _, s := range impact {
		fmt.Fprintln(w.out, "  - "+s)
	}
	s, err := w.line("确认执行？输入 yes 执行，其他回答退出：")
	if err != nil {
		return err
	}
	if s != "yes" {
		return errDeclined
	}
	fmt.Fprintln(w.out)
	return nil
}

// commandLine 把 fs 上设置过的选项写成一条等价的命令（不含秘密：秘密只以文件路径出现）。
func commandLine(cmd string, fs *flag.FlagSet) string {
	parts := []string{"qiao-install", cmd}
	fs.Visit(func(f *flag.Flag) {
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() && f.Value.String() == "true" {
			parts = append(parts, "--"+f.Name)
			return
		}
		parts = append(parts, "--"+f.Name, shellQuote(f.Value.String()))
	})
	return strings.Join(parts, " ")
}

func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:@,+=-", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ---- 各项回答的检查 ----

func required(s string) error {
	if s == "" {
		return errors.New("这一项必填")
	}
	return nil
}

func checkHostPort(s string) error {
	_, port, err := net.SplitHostPort(s)
	if err != nil {
		return errors.New("须写成 主机:端口 或 :端口，如 :8443、0.0.0.0:4242")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("端口须是 1～65535")
	}
	return nil
}

func checkHTTPS(s string) error {
	w := conf.Web{Listen: ":1", PublicURL: s}
	if _, err := w.Origin(); err != nil {
		return errors.New("须写成 https://主机或地址[:端口]，不带路径")
	}
	return nil
}

func checkEmail(s string) error {
	a, err := netmail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" {
		return errors.New("须是一个邮箱地址，如 ops@corp.example")
	}
	return nil
}

func checkReadable(s string) error {
	if s == "" {
		return nil
	}
	f, err := os.Open(s)
	if err != nil {
		return fmt.Errorf("打不开：%v", err)
	}
	return f.Close()
}

func checkSecretFile(s string) error {
	if s == "" {
		return nil
	}
	_, err := keystore.ReadSecretFile(s)
	return err
}

func checkNewFile(s string) error {
	if err := required(s); err != nil {
		return err
	}
	if _, err := os.Lstat(s); err == nil {
		return errors.New("文件已存在：换一个新文件名（不覆盖已有文件）")
	}
	if st, err := os.Stat(filepath.Dir(s)); err != nil || !st.IsDir() {
		return errors.New("所在目录不存在")
	}
	return nil
}

func readTrust(path string) (*core.TrustBundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读不了：%v", err)
	}
	t, err := core.ParseTrustBundle(data)
	if err != nil {
		return nil, fmt.Errorf("不是信任根文件：%v", err)
	}
	return t, nil
}

func readBootstrap(path string) (*core.Bootstrap, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读不了：%v", err)
	}
	b, err := core.ParseBootstrap(data)
	if err != nil {
		return nil, fmt.Errorf("不是引导文件：%v", err)
	}
	return b, nil
}

func fingerprintOf(want string) func(string) error {
	return func(s string) error {
		if err := required(s); err != nil {
			return err
		}
		if !core.EqualFingerprint(want, s) {
			return errors.New("与文件的指纹不符：请核对指纹的来源；文件可能被替换过，不要从同一个文件里抄指纹")
		}
		return nil
	}
}

// ---- 网关 ----

// gateway 逐项问网关安装需要的信息。返回 nil 时 g.fs 上已设好选项，由调用方执行。
func (w *wizard) gateway(g *gatewayFlags) error {
	if err := w.start("qiao 网关安装向导"); err != nil {
		return err
	}
	fs := g.fs
	savedTrust, trustErr := os.ReadFile(filepath.Join(g.dir, conf.FileTrust))
	cfg, err := conf.Load(g.dir)
	if errors.Is(err, os.ErrNotExist) {
		cfg = nil
	} else if err != nil {
		return err
	}
	_, keyErr := os.Stat(filepath.Join(g.dir, conf.FileTunnelKey))
	keyMissing := errors.Is(keyErr, os.ErrNotExist)
	_, localErr := os.Stat(filepath.Join(g.dir, cli.LocalUnlockFile))
	haveLocal := localErr == nil

	// 1. 信任根与组网网段（OPS-05）。网段由管理端选定并签进信任根，网关不能自行决定。
	var trust *core.TrustBundle
	if trustErr == nil {
		if trust, err = core.ParseTrustBundle(savedTrust); err != nil {
			return err
		}
		fmt.Fprintf(w.out, "信任根：已登记（网络 %s，第 %d 世代，组网网段 %s）\n", trust.NetworkID, trust.Generation, trust.Overlay)
	} else {
		path, err := w.get("trust", "信任根文件", func() (string, error) {
			fmt.Fprintln(w.out, "信任根文件是管理端运行 qiao-admin init 生成的 trust.json，组网网段也在里面。")
			return w.text("信任根文件路径（还没有就直接回车，先选网段）", "", func(s string) error {
				if s == "" {
					return nil
				}
				_, err := readTrust(s)
				return err
			})
		})
		if err != nil {
			return err
		}
		if path == "" {
			if err := w.forget("trust"); err != nil {
				return err
			}
			cidr, err := w.get("network-cidr", "组网网段", func() (string, error) {
				fmt.Fprintln(w.out, "组网网段：端点的组网地址从这里分配，签发设备后不能再改。须是 RFC 1918 私有网段，且不与本机和各端点已有的网络重叠。")
				return w.text("组网网段", preflight.DefaultOverlay, func(s string) error {
					p, err := preflight.ParseOverlay(s)
					if err != nil {
						return err
					}
					return w.preflight(p, g.tun)
				})
			})
			if err != nil {
				return err
			}
			set(fs, "network-cidr", cidr)
			return nil // 执行路径打印管理端要运行的命令，以“等待管理端”退出
		}
		if trust, err = readTrust(path); err != nil {
			return err
		}
		set(fs, "trust", path)
		fp, err := w.get("trust-fingerprint", "信任根指纹", func() (string, error) {
			return w.text("信任根指纹（管理端 qiao-admin init 显示的，经另一条途径拿到）", "", fingerprintOf(trust.Fingerprint()))
		})
		if err != nil {
			return err
		}
		set(fs, "trust-fingerprint", fp)
		fmt.Fprintf(w.out, "  指纹核对通过：网络 %s，第 %d 世代，组网网段 %s\n", trust.NetworkID, trust.Generation, trust.Overlay)
		if cidr, ok := w.p.Answers["network-cidr"]; ok {
			// 先前在本机选过网段：信任根里的须就是它（执行路径还会再核对一次）。
			fmt.Fprintf(w.out, "组网网段：%s（上次的回答）\n", cidr)
			if p, err := preflight.ParseOverlay(cidr); err != nil || p != trust.Prefix() {
				return &exitError{cli.ExitUsage, fmt.Errorf("信任根里的组网网段是 %s，不是先前选的 %s：请管理端按选定的网段重新 init，或再运行向导选“从头开始”", trust.Prefix(), cidr)}
			}
			set(fs, "network-cidr", cidr)
		}
		if err := w.preflight(trust.Prefix(), g.tun); err != nil {
			return &exitError{cli.ExitConflict, err}
		}
	}

	// 2. 控制服务与隧道。
	listen := ":8443"
	if cfg == nil || cfg.PublicURL == "" {
		pub, err := w.get("public-url", "端点访问网关用的地址", func() (string, error) {
			return w.text("端点访问网关用的地址（https://主机或 IP:端口，如 https://203.0.113.5:8443）", "", checkHTTPS)
		})
		if err != nil {
			return err
		}
		set(fs, "public-url", pub)
		u, _ := url.Parse(pub)
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if listen, err = w.get("listen", "控制服务监听地址", func() (string, error) {
			return w.text("控制服务监听地址", ":"+port, checkHostPort)
		}); err != nil {
			return err
		}
		set(fs, "listen", listen)
		tl, err := w.get("tunnel-listen", "隧道 UDP 监听地址", func() (string, error) {
			return w.text("隧道 UDP 监听地址", fmt.Sprintf("0.0.0.0:%d", defaultTunnelPort), checkHostPort)
		})
		if err != nil {
			return err
		}
		set(fs, "tunnel-listen", tl)
		_, tport, _ := net.SplitHostPort(tl)
		tp, err := w.get("tunnel-public", "端点访问隧道用的地址", func() (string, error) {
			return w.text("端点访问隧道用的 主机:端口", net.JoinHostPort(u.Hostname(), tport), checkHostPort)
		})
		if err != nil {
			return err
		}
		set(fs, "tunnel-public", tp)
		relay, err := w.get("relay", "转发中继", w.yesNo("端点之间直连不通时经网关转发密文（网关看不到明文）？", true))
		if err != nil {
			return err
		}
		if relay == "no" {
			set(fs, "no-relay", "true")
		}
	} else {
		listen = cfg.Listen
		fmt.Fprintf(w.out, "控制服务：已配置（%s，端点访问 %s）\n", cfg.Listen, cfg.PublicURL)
	}

	// 3. 后台网站（WEB-04：首次配置须给恢复凭据的新文件；网页登录等 smtp-test 确认收件后才启用）。
	web := false
	if cfg == nil || cfg.Web == nil {
		ans, err := w.get("web", "后台网站", w.yesNo("现在配置后台网站？管理员用浏览器审批入网、管理设备与授权；也可以以后再配", true))
		if err != nil {
			return err
		}
		web = ans == "yes"
	} else {
		fmt.Fprintf(w.out, "后台网站：已配置（%s）\n", cfg.Web.PublicURL)
	}
	if web {
		if err := w.gatewayWeb(g, listen); err != nil {
			return err
		}
	}

	// 4. 解锁秘密：新建隧道密钥或配置网站时要用。
	switch {
	case haveLocal:
	case keyMissing:
		mode, err := w.get("unlock", "解锁秘密", w.choose("解锁秘密（加密保护网关隧道密钥、网站服务秘密与 SMTP 口令）：",
			[]string{"file", "local"},
			[]string{"用一个仅属主可读的文件（推荐放在另一块磁盘或可移除介质上）", "随机生成，存在状态目录内（保护只相当于文件权限）"}, 0))
		if err != nil {
			return err
		}
		if mode == "local" {
			set(fs, "unlock-local", "true")
			break
		}
		fallthrough
	case web:
		uf, err := w.get("unlock-file", "解锁秘密文件", func() (string, error) {
			return w.text("解锁秘密文件路径", "", func(s string) error {
				if err := required(s); err != nil {
					return err
				}
				return checkSecretFile(s)
			})
		})
		if err != nil {
			return err
		}
		set(fs, "unlock-file", uf)
	}

	// 5. 隧道证书：密钥已在、证书还没装时才问（首次安装后由管理端按公钥签发）。
	if !keyMissing && trust != nil {
		_, pub, perr := keystore.PublicOf(filepath.Join(g.dir, conf.FileTunnelKey))
		pem, cerr := os.ReadFile(filepath.Join(g.dir, conf.FileTunnelCrt))
		if perr == nil && (cerr != nil || checkGatewayCert(trust, pem, pub) != nil) {
			fmt.Fprintf(w.out, "隧道证书：还没有。管理端用 %s 运行 qiao-admin gateway-cert 签发。\n", filepath.Join(g.dir, conf.FileTunnelPub))
			c, err := w.text("管理端签发的网关隧道证书文件（还没有就直接回车）", "", checkReadable)
			if err != nil {
				return err
			}
			if c != "" {
				set(fs, "tunnel-cert", c)
			}
		}
	}

	impact := []string{fmt.Sprintf("状态目录 %s（0700）：信任根、控制通路 TLS 密钥、隧道密钥（用解锁秘密加密）、库、引导文件；已有的密钥与数据不变", g.dir)}
	ports := []string{"控制 TCP " + listen}
	if cfg == nil || cfg.TunnelListen == "" {
		ports = append(ports, "隧道 UDP "+fs.Lookup("tunnel-listen").Value.String())
	}
	if web {
		ports = append(ports, "后台网站 TCP "+fs.Lookup("web-listen").Value.String())
	}
	impact = append(impact, "服务启动后监听："+strings.Join(ports, "、"), "不改路由、DNS 与防火墙，不建网络接口")
	var notes []string
	if web && fs.Lookup("smtp-username").Value.String() != "" && fs.Lookup("smtp-password-file").Value.String() == "" {
		notes = append(notes, "SMTP 口令会在执行时在终端上隐藏输入，不出现在命令里")
	}
	return w.confirm("gateway", fs, notes, impact)
}

// gatewayWeb 问后台网站与 SMTP 的各项。
func (w *wizard) gatewayWeb(g *gatewayFlags, listen string) error {
	fs := g.fs
	ask := func(id, label, def string, check func(string) error, keepEmpty bool) (string, error) {
		v, err := w.get(id, label, func() (string, error) { return w.text(label, def, check) })
		if err == nil && (v != "" || keepEmpty) {
			set(fs, id, v)
		}
		return v, err
	}
	wl, err := ask("web-listen", "后台网站监听地址（独立的管理入口，不与控制端口合用）", ":9443", func(s string) error {
		if err := checkHostPort(s); err != nil {
			return err
		}
		if s == listen {
			return errors.New("不能与控制服务用同一个监听地址")
		}
		return nil
	}, true)
	if err != nil {
		return err
	}
	host := "localhost"
	if pub := fs.Lookup("public-url").Value.String(); pub != "" {
		if u, err := url.Parse(pub); err == nil {
			host = u.Hostname()
		}
	}
	_, wport, _ := net.SplitHostPort(wl)
	if _, err := ask("web-url", "浏览器访问后台网站用的地址", "https://"+net.JoinHostPort(host, wport), checkHTTPS, true); err != nil {
		return err
	}
	if _, err := ask("site-name", "站点名（显示在邮件与页面上；直接回车不设）", "", nil, false); err != nil {
		return err
	}
	if _, err := ask("admin-email", "首位管理员的邮箱", "", checkEmail, true); err != nil {
		return err
	}
	sa, err := ask("smtp-addr", "内网 SMTP 服务器（主机:端口）", "", checkHostPort, true)
	if err != nil {
		return err
	}
	defTLS := mail.TLSStartTLS
	if _, p, _ := net.SplitHostPort(sa); p == "465" {
		defTLS = mail.TLSImplicit
	}
	tlsMode, err := ask("smtp-tls", "SMTP 加密方式（starttls、implicit；none 只用于本机测试）", defTLS, func(s string) error {
		switch s {
		case mail.TLSStartTLS, mail.TLSImplicit, mail.TLSNone:
			return nil
		}
		return errors.New("须是 starttls、implicit 或 none")
	}, true)
	if err != nil {
		return err
	}
	if _, err := ask("smtp-from", "发件地址", "", checkEmail, true); err != nil {
		return err
	}
	if tlsMode != mail.TLSNone {
		su, err := ask("smtp-username", "SMTP 用户名（不认证就直接回车）", "", nil, false)
		if err != nil {
			return err
		}
		if su != "" {
			if _, err := ask("smtp-password-file", "存放 SMTP 口令的文件（仅属主可读；直接回车则执行时在终端上隐藏输入）", "", checkSecretFile, false); err != nil {
				return err
			}
		}
		if _, err := ask("smtp-ca-file", "校验 SMTP 服务器证书用的 CA 文件（PEM；用系统自带的就直接回车）", "", checkReadable, false); err != nil {
			return err
		}
	}
	_, err = ask("recovery-out", "把独立恢复凭据写进这个新文件（仅属主可读；写完转存到离线处）", "", checkNewFile, true)
	return err
}

// ---- 端点 ----

// client 逐项问端点入网需要的信息。返回 nil 时 c.fs 上已设好选项（邀请码可能在 c.invite 里），由调用方执行。
func (w *wizard) client(c *clientFlags) error {
	if err := w.start("qiao 端点安装向导"); err != nil {
		return err
	}
	fs := c.fs
	boot, bootErr := endpoint.LoadBootstrap(c.dir)
	st, _ := endpoint.LoadState(c.dir)
	fresh := st == nil || st.Phase == endpoint.PhaseNone
	_, invErr := os.Stat(filepath.Join(c.dir, "invite.pending"))
	_, localErr := os.Stat(filepath.Join(c.dir, cli.LocalUnlockFile))
	_, keyErr := os.Stat(filepath.Join(c.dir, "tunnel.key"))

	// 1. 引导文件与信任根指纹。
	if bootErr == nil {
		fmt.Fprintf(w.out, "引导信息：已保存（网络 %s，组网网段 %s，网关 %s）\n", boot.Trust.NetworkID, boot.Trust.Overlay, boot.GatewayURL)
	} else {
		bp, err := w.get("bootstrap", "引导文件", func() (string, error) {
			return w.text("引导文件路径（网关安装后生成的 bootstrap.json，由管理员分发）", "", func(s string) error {
				if err := required(s); err != nil {
					return err
				}
				_, err := readBootstrap(s)
				return err
			})
		})
		if err != nil {
			return err
		}
		if boot, err = readBootstrap(bp); err != nil {
			return err
		}
		set(fs, "bootstrap", bp)
		fp, err := w.get("trust-fingerprint", "信任根指纹", func() (string, error) {
			return w.text("信任根指纹（管理员经另一条途径告诉你的）", "", fingerprintOf(boot.Trust.Fingerprint()))
		})
		if err != nil {
			return err
		}
		set(fs, "trust-fingerprint", fp)
		fmt.Fprintf(w.out, "  指纹核对通过：网络 %s，组网网段 %s，网关 %s\n", boot.Trust.NetworkID, boot.Trust.Overlay, boot.GatewayURL)
	}
	if err := w.preflight(boot.Trust.Prefix(), c.tun); err != nil {
		return &exitError{cli.ExitConflict, err}
	}
	if st != nil && st.Phase == endpoint.PhasePending {
		fmt.Fprintf(w.out, "入网申请：已提交（编号 %s），这次去领取身份。\n", st.EnrollmentID)
	}

	// 2. 邀请码与设备名称：只在还没提交申请时问。
	if fresh && errors.Is(invErr, os.ErrNotExist) {
		inv, err := w.get("invite-file", "邀请码文件", func() (string, error) {
			return w.text("邀请码文件（仅属主可读；直接回车则在这里隐藏输入邀请码）", "", checkSecretFile)
		})
		if err != nil {
			return err
		}
		if inv != "" {
			set(fs, "invite-file", inv)
		} else {
			if w.resumed {
				fmt.Fprintln(w.out, "邀请码不保存在进度里，请再输入一次。")
			}
			for c.invite == "" {
				b, err := w.hidden("邀请码（输入时不显示）：")
				if err != nil {
					return err
				}
				c.invite = strings.TrimSpace(string(b))
			}
		}
	}
	if fresh {
		host, _ := w.hostname()
		name, err := w.get("name", "设备名称", func() (string, error) {
			return w.text("设备名称（管理员审批与对端列表里显示的名字）", host, func(s string) error {
				if err := required(s); err != nil {
					return err
				}
				_, _, err := identity.NormalizeName(s)
				return err
			})
		})
		if err != nil {
			return err
		}
		set(fs, "name", name)
	}

	// 3. 解锁秘密：每次运行都要（领取身份时解开本机密钥）。
	if localErr != nil {
		mode := "file"
		if errors.Is(keyErr, os.ErrNotExist) {
			var err error
			if mode, err = w.get("unlock", "解锁秘密", w.choose("解锁秘密（加密保护本机密钥；qiaod 每次启动都要用）：",
				[]string{"file", "local"},
				[]string{"用一个仅属主可读的文件（推荐放在另一块磁盘或可移除介质上）", "随机生成，存在状态目录内（保护只相当于文件权限）"}, 0)); err != nil {
				return err
			}
		}
		if mode == "local" {
			set(fs, "unlock-local", "true")
		} else {
			uf, err := w.get("unlock-file", "解锁秘密文件", func() (string, error) {
				return w.text("解锁秘密文件路径", "", func(s string) error {
					if err := required(s); err != nil {
						return err
					}
					return checkSecretFile(s)
				})
			})
			if err != nil {
				return err
			}
			set(fs, "unlock-file", uf)
		}
	}

	// 4. 操作界面与操作者（OPS-03、ADR 0012）。
	ui, err := w.get("ui", "操作界面", w.choose("操作界面：", []string{desktopui.ModeAuto, desktopui.ModeCLI, desktopui.ModeTray},
		[]string{"auto：有 GTK 4 的桌面就装托盘，否则只用 qiaoctl", "cli：只用 qiaoctl", "tray：必须装托盘"}, 0))
	if err != nil {
		return err
	}
	set(fs, "ui", ui)
	op, err := w.get("operator", "加进操作组的账户", func() (string, error) {
		check := func(s string) error {
			if s == "" {
				return nil
			}
			if _, err := user.Lookup(s); err != nil {
				return fmt.Errorf("本机没有账户 %s", s)
			}
			return nil
		}
		if u := w.sudoUser; u != "" && u != "root" && check(u) == nil {
			ok, err := w.yes(fmt.Sprintf("把账户 %s 加进操作组 %s（可以用托盘或 qiaoctl 批准、拒绝、撤回）？", u, ipc.DefaultOperatorGroup), true)
			if err != nil || !ok {
				return "", err
			}
			return u, nil
		}
		return w.text("加进操作组的本机账户（可以批准、拒绝、撤回；直接回车跳过）", "", check)
	})
	if err != nil {
		return err
	}
	if op != "" {
		set(fs, "operator", op)
	}

	// 5. 凭动态码批准（勘误 D4）：还没启用时问一次。
	otp := "no"
	if _, oerr := os.Stat(filepath.Join(c.dir, keystore.OTPFileName)); errors.Is(oerr, os.ErrNotExist) {
		if otp, err = w.get("otp", "凭动态码批准", w.yesNo("启用凭动态码批准？（用手机认证器录入本机的种子；以后从你别的设备申请访问本机的具体端口时，输入六位动态码即可，不必到本机点接受）", false)); err != nil {
			return err
		}
		if otp == "yes" {
			set(fs, "otp", "true")
		}
	}

	impact := []string{fmt.Sprintf("状态目录 %s（0700）：本机密钥（用解锁秘密加密）、引导信息、身份与授权库；已有的密钥与身份不变", c.dir)}
	if otp == "yes" {
		impact = append(impact, "入网完成后生成本机的动态码种子（加密存在状态目录内），并在终端显示一次二维码与种子")
	}
	if fresh {
		impact = append(impact, fmt.Sprintf("向网关 %s 提交入网申请；管理员批准后再运行一次领取身份", boot.GatewayURL))
	}
	impact = append(impact, fmt.Sprintf("qiaod 运行时新增隧道接口 %s 与一条 %s 路由，并装入针对该网段的出站保护；默认路由、DNS 与其他流量不变", c.tun, boot.Trust.Overlay))
	if op != "" || c.dir == cli.DefaultClientDir {
		g := fmt.Sprintf("本机账户组 %s 与 %s（已有则不动）", c.readGroup, c.opGroup)
		if op != "" {
			g += fmt.Sprintf("，把 %s 加进 %s", op, c.opGroup)
		}
		impact = append(impact, g)
	}
	var notes []string
	if c.invite != "" {
		notes = append(notes, "邀请码是在终端上输入的，只在内存里，不出现在命令里")
	}
	return w.confirm("client", fs, notes, impact)
}

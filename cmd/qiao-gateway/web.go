package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/conf"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	"github.com/mumusds/qiao/internal/gateway/mail"
	"github.com/mumusds/qiao/internal/gateway/setup"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/gateway/web"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/release"
	"github.com/mumusds/qiao/internal/store"
)

// webEnv 是网站相关子命令共用的上下文。
type webEnv struct {
	dir    string
	cfg    *conf.Config
	db     *store.DB
	unlock []byte
	keys   *keystore.Master
}

func openWeb(ctx context.Context, dir, unlockFile string, create bool) (*webEnv, error) {
	cfg, _, db, err := open(ctx, dir)
	if err != nil {
		return nil, err
	}
	unlock, _, err := cli.Unlock(dir, unlockFile, false)
	if err != nil {
		db.Close()
		return nil, err
	}
	keys, err := setup.WebKeys(dir, unlock, create)
	debug.FreeOSMemory()
	if err != nil {
		db.Close()
		return nil, err
	}
	return &webEnv{dir, cfg, db, unlock, keys}, nil
}

// auth 给控制台子命令用。它们自己不连 SMTP：要发的信（如控制台恢复的通知）在同一事务里放进库里的加密队列，
// 由运行中的网关每秒取出投递；网关没在运行时等它启动，过期未投的丢弃。
func (e *webEnv) auth() (*auth.Service, error) {
	return setup.NewAuth(e.db, e.keys, mail.NewQueue(e.db, e.keys.Box("mail"), nil, time.Now, slog.Default()), e.cfg.Web)
}

func webSet(dir string, args []string) error {
	fs := flag.NewFlagSet(program+" web-set", flag.ExitOnError)
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件")
	listen := fs.String("listen", "", "网站监听地址，如 10.0.0.5:9443（管理入口，不与设备控制端口合用）")
	publicURL := fs.String("public-url", "", "浏览器访问网站用的地址，如 https://admin.corp.example:9443")
	site := fs.String("site-name", "", "邮件与页面上显示的站点名")
	cert := fs.String("tls-cert", "", "网站证书文件（PEM）；不给则沿用控制服务的自签证书")
	key := fs.String("tls-key", "", "网站私钥文件（PEM）")
	fs.Parse(args)
	ctx := context.Background()
	e, err := openWeb(ctx, dir, *unlockFile, true)
	if err != nil {
		return err
	}
	defer e.db.Close()
	w := e.cfg.Web
	if w == nil {
		w = &conf.Web{}
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["listen"] {
		w.Listen = *listen
	}
	if set["public-url"] {
		w.PublicURL = strings.TrimRight(*publicURL, "/")
	}
	if set["site-name"] {
		w.SiteName = *site
	}
	if set["tls-cert"] || set["tls-key"] {
		w.TLSCert, w.TLSKey = *cert, *key
	}
	if err := w.Validate(); err != nil {
		return err
	}
	if w.Listen == e.cfg.Listen {
		return errors.New("网站不能与设备控制服务用同一个监听地址")
	}
	e.cfg.Web = w
	if err := conf.Save(dir, e.cfg); err != nil {
		return err
	}
	fmt.Printf("网站配置已保存：监听 %s，访问地址 %s。\n", w.Listen, w.PublicURL)
	if !w.Enabled {
		fmt.Println("网页登录尚未启用：配置 SMTP（smtp-set）、添加管理账号（account add），再用 smtp-test 试发并确认收件。")
	} else {
		fmt.Println("重启 qiao-gateway 后生效。")
	}
	return nil
}

func smtpSet(dir string, args []string) error {
	fs := flag.NewFlagSet(program+" smtp-set", flag.ExitOnError)
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件")
	addr := fs.String("addr", "", "内网 SMTP 服务器 host:port")
	mode := fs.String("tls", mail.TLSStartTLS, "starttls / implicit / none（none 只用于本机测试，且不能带凭据）")
	from := fs.String("from", "", "发件地址")
	user := fs.String("username", "", "SMTP 用户名；空则不认证")
	pwFile := fs.String("password-file", "", "存放 SMTP 口令的文件（仅属主可读）；不给则在终端上隐藏输入")
	ca := fs.String("ca-file", "", "校验服务器证书用的 CA（PEM）；空则用系统信任库")
	name := fs.String("server-name", "", "证书上的名字；空则取 addr 的主机部分")
	timeout := fs.String("timeout", "", "一次投递的时限，如 15s（1s～5m）；不给则沿用现有配置，没有则取默认 15s")
	fs.Parse(args)
	ctx := context.Background()
	e, err := openWeb(ctx, dir, *unlockFile, true)
	if err != nil {
		return err
	}
	defer e.db.Close()
	sc := mail.Config{Addr: *addr, TLS: *mode, From: *from, Username: *user, CAFile: *ca, ServerName: *name, Timeout: *timeout}
	if sc.Timeout == "" && e.cfg.SMTP != nil {
		sc.Timeout = e.cfg.SMTP.Timeout
	}
	if err := sc.Validate(); err != nil {
		return err
	}
	var pw []byte
	if sc.Username != "" {
		if *pwFile != "" {
			pw, err = keystore.ReadSecretFile(*pwFile)
		} else {
			pw, err = cli.ReadHidden("SMTP 口令：")
		}
		if err != nil {
			return err
		}
		if len(pw) == 0 {
			return errors.New("口令为空")
		}
	}
	if err := setup.SaveSMTP(dir, e.cfg, sc, pw, e.unlock); err != nil {
		return err
	}
	fmt.Printf("SMTP 配置已保存（%s，%s）。口令加密存放，不在配置文件里。\n下一步：qiao-gateway smtp-test --to <你的邮箱>，确认收件后才启用网页登录。\n", sc.Addr, sc.TLS)
	return nil
}

func smtpTest(dir string, args []string) error {
	fs := flag.NewFlagSet(program+" smtp-test", flag.ExitOnError)
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件")
	to := fs.String("to", "", "收测试邮件的邮箱")
	confirm := fs.Bool("confirm", false, "只做确认：从标准输入读收到的验证码")
	fs.Parse(args)
	ctx := context.Background()
	e, err := openWeb(ctx, dir, *unlockFile, false)
	if err != nil {
		return err
	}
	defer e.db.Close()
	if !*confirm {
		if *to == "" {
			return cli.Usagef("需要 --to")
		}
		sender, err := setup.Sender(dir, e.cfg, e.unlock)
		if err != nil {
			return err
		}
		if err := setup.BeginSMTPTest(ctx, dir, e.cfg, e.keys, sender, *to); err != nil {
			var me *mail.Error
			if errors.As(err, &me) {
				return fmt.Errorf("试发失败（%s）：%v", mail.ClassText[me.Class], me.Err)
			}
			return err
		}
		fmt.Printf("测试邮件已交给 %s。\n", e.cfg.SMTP.Addr)
		if !cli.IsTTY(os.Stdin) {
			fmt.Println("收到后运行 qiao-gateway smtp-test --confirm，并从标准输入给出邮件里的验证码。")
			return nil
		}
		fmt.Print("请输入邮件里的验证码：")
	}
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if err := setup.ConfirmSMTPTest(dir, e.cfg, e.keys, strings.TrimSpace(line)); err != nil {
		return err
	}
	fmt.Println("收件已确认，网页登录已启用。重启 qiao-gateway 后网站开始监听。")
	return nil
}

func mailStatus(dir string, args []string) error {
	fs := flag.NewFlagSet(program+" mail-status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "输出 JSON")
	fs.Parse(args)
	ctx := context.Background()
	cfg, _, db, err := open(ctx, dir)
	if err != nil {
		return err
	}
	defer db.Close()
	st, err := mail.NewQueue(db, nil, nil, time.Now, slog.Default()).Status(ctx)
	if err != nil {
		return err
	}
	st.Configured = cfg.SMTP != nil
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(struct {
			mail.Status
			Healthy    bool `json:"healthy"`
			WebEnabled bool `json:"web_enabled"`
		}{st, st.Healthy(), cfg.Web != nil && cfg.Web.Enabled})
	}
	ts := func(u int64) string {
		if u == 0 {
			return "—"
		}
		return time.Unix(u, 0).Format(time.RFC3339)
	}
	fmt.Printf("SMTP：%s\n网页登录：%s\n待投递：%d 封\n最近成功：%s\n最近失败：%s\n",
		map[bool]string{true: "已配置", false: "未配置"}[st.Configured], map[bool]string{true: "已启用", false: "未启用"}[cfg.Web != nil && cfg.Web.Enabled],
		st.Pending, ts(st.LastOKAt), ts(st.LastErrorAt))
	if !st.Healthy() {
		fmt.Printf("当前故障：%s\n", st.LastError)
	}
	return nil
}

const accountUsage = "用法：qiao-gateway account <add|list|disable|enable|role|recover> [选项]（account <子命令> --help 查看选项）"

var accountCmds = []string{"add", "list", "disable", "enable", "role", "recover"}

func account(dir string, args []string) error {
	if len(args) == 0 {
		return cli.Usagef("%s", accountUsage)
	}
	// 求助与写错的子命令在打开网关的库、要解锁秘密之前就答复。
	switch sub := args[0]; {
	case cli.IsHelp(sub):
		fmt.Println(accountUsage)
		return nil
	case !slices.Contains(accountCmds, sub):
		return cli.Usagef("未知的 account 子命令 %q。%s", sub, accountUsage)
	}
	fs := flag.NewFlagSet(program+" account "+args[0], flag.ExitOnError)
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件")
	email := fs.String("email", "", "账号邮箱")
	credFile := fs.String("credential-file", "", "recover：独立恢复凭据文件（仅属主可读）")
	newEmail := fs.String("new-email", "", "recover：同时把登录邮箱改为这个地址（原地址已收不到信时）")
	role := fs.String("role", "", "角色：admin（管理员）/ operator（受限操作者）/ auditor（只读审计员）")
	asJSON := fs.Bool("json", false, "输出 JSON")
	fs.Parse(args[1:])
	ctx := context.Background()
	e, err := openWeb(ctx, dir, *unlockFile, true)
	if err != nil {
		return err
	}
	defer e.db.Close()
	svc, err := e.auth()
	if err != nil {
		return err
	}
	find := func() (*auth.Account, error) {
		norm, err := auth.NormalizeEmail(*email)
		if err != nil {
			return nil, err
		}
		list, err := svc.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		for i := range list {
			if list[i].Email == norm {
				return &list[i], nil
			}
		}
		return nil, auth.ErrNoAccount
	}
	note := func(action, object string) {
		svc.Log(ctx, auth.Op{Actor: "console", Action: action, Object: object, Result: "ok", Detail: "网关主机控制台", Source: "local"})
	}
	switch args[0] {
	case "add":
		if *role == "" {
			return cli.Usagef("需要 --role")
		}
		a, err := svc.AddAccount(ctx, *email, auth.Role(*role))
		if err != nil {
			return err
		}
		note("account.add", a.Email+"（"+auth.RoleText[a.Role]+"）")
		fmt.Printf("已添加 %s（%s）。\n", a.Email, auth.RoleText[a.Role])
	case "list":
		list, err := svc.Accounts(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(list)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "邮箱\t角色\t状态\t动态码")
		for _, a := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Email, auth.RoleText[a.Role], map[bool]string{true: "已停用", false: "可用"}[a.Disabled], map[bool]string{true: "已开启", false: "未开启"}[a.TOTP])
		}
		tw.Flush()
	case "disable", "enable":
		a, err := find()
		if err != nil {
			return err
		}
		if err := svc.SetAccount(ctx, a.ID, a.Role, args[0] == "disable"); err != nil {
			return err
		}
		note("account."+args[0], a.Email)
		fmt.Printf("%s 已%s；它的现有会话已全部作废。\n", a.Email, map[string]string{"disable": "停用", "enable": "恢复"}[args[0]])
	case "role":
		a, err := find()
		if err != nil {
			return err
		}
		if err := svc.SetAccount(ctx, a.ID, auth.Role(*role), a.Disabled); err != nil {
			return err
		}
		note("account.role", a.Email+"（"+auth.RoleText[auth.Role(*role)]+"）")
		fmt.Printf("%s 的角色改为 %s；它的现有会话已全部作废。\n", a.Email, auth.RoleText[auth.Role(*role)])
	case "recover":
		// 邮箱与认证器都失去时（WEB-03）：只在网关主机上，凭安装时登记的独立恢复凭据。
		if *credFile == "" {
			return cli.Usagef("需要 --credential-file：独立恢复凭据只从文件读，不从参数或终端读")
		}
		cred, err := keystore.ReadSecretFile(*credFile)
		if err != nil {
			return err
		}
		a, err := svc.ConsoleRecover(ctx, *email, string(cred), *newEmail)
		if err != nil {
			svc.Log(ctx, auth.Op{Actor: "console", Action: "account.recover", Object: *email, Result: "failed", Detail: err.Error(), Source: "local"})
			return err
		}
		obj := a.Email
		if *newEmail != "" {
			obj = *email + " → " + a.Email
		}
		note("account.recover", obj)
		fmt.Printf("已用独立恢复凭据恢复 %s：动态码与恢复码已清除，全部会话已退出；通知邮件已放进发信队列，由运行中的网关投递。\n", a.Email)
		fmt.Println("这份独立恢复凭据已经用掉。请立即运行 qiao-gateway recovery-credential --out <新文件> 重新生成，并离线保存。")
		fmt.Println("该账号下次用邮件验证码登录后，应在“账号安全”里重新开启动态码。")
	default:
		return cli.Usagef("%s", accountUsage)
	}
	return nil
}

func recoveryCredential(dir string, args []string) error {
	fs := flag.NewFlagSet(program+" recovery-credential", flag.ExitOnError)
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件")
	out := fs.String("out", "", "写入恢复凭据的新文件（仅属主可读）")
	fs.Parse(args)
	if *out == "" {
		return cli.Usagef("需要 --out：恢复凭据只写进文件，不打印到终端或日志")
	}
	ctx := context.Background()
	e, err := openWeb(ctx, dir, *unlockFile, true)
	if err != nil {
		return err
	}
	defer e.db.Close()
	svc, err := e.auth()
	if err != nil {
		return err
	}
	raw, err := svc.NewRecoveryCredential(ctx)
	if err != nil {
		return err
	}
	if err := cli.WriteSecretFile(*out, []byte(raw+"\n")); err != nil {
		return fmt.Errorf("凭据已登记但写文件失败，它无法再次导出：%w", err)
	}
	svc.Log(ctx, auth.Op{Actor: "console", Action: "recovery.credential", Result: "ok", Detail: "网关主机控制台", Source: "local"})
	fmt.Printf("独立恢复凭据已写入 %s。网关只保存它的验证值，无法再次导出；请把文件转移到离线介质保管后从本机删除。\n", *out)
	return nil
}

// startWeb 起邮件队列与网站。网站未启用时返回 nil。
func startWeb(ctx context.Context, dir, unlockFile string, cfg *conf.Config, db *store.DB, control tls.Certificate, syn *gwsync.Service, enr *enroll.Service, log *slog.Logger, gwCertNotAfter int64, relayLimited func() []web.RelayHit, releaseTrust func() (*release.Trust, error)) (*http.Server, error) {
	if cfg.Web == nil || !cfg.Web.Enabled {
		log.Info("后台网站未启用（配置 SMTP 并用 qiao-gateway smtp-test 确认收件后启用）")
		return nil, nil
	}
	origin, err := cfg.Web.Origin()
	if err != nil {
		return nil, err
	}
	unlock, _, err := cli.Unlock(dir, unlockFile, false)
	if err != nil {
		return nil, err
	}
	keys, err := setup.WebKeys(dir, unlock, false)
	if err != nil {
		return nil, err
	}
	sender, err := setup.Sender(dir, cfg, unlock)
	debug.FreeOSMemory()
	if err != nil {
		return nil, err
	}
	queue := mail.NewQueue(db, keys.Box("mail"), sender, time.Now, log)
	go queue.Run(ctx)
	svc, err := setup.NewAuth(db, keys, queue, cfg.Web)
	if err != nil {
		return nil, err
	}
	// 管理接口上的策略发布、草稿签署与拒绝也进网站的操作记录。
	// 续证、改名同样进操作记录：旧名、旧证书在这里查得到（T19）。
	opLog := func(ctx context.Context, action, object, result, detail, source string) {
		if err := svc.Log(ctx, auth.Op{Actor: "qiao-admin", Action: action, Object: object, Result: result, Detail: detail, Source: source}); err != nil {
			log.Warn("写操作记录失败", "error", err)
		}
	}
	syn.SetEventLog(opLog)
	enr.SetEventLog(opLog)
	preN, preWindow := cfg.Web.PreLogin(0, 0) // 0 取网站的默认值（15 分钟 60 次）
	site, err := web.New(web.Config{Auth: svc, Mail: queue, Net: syn, Enroll: enr, StaleAfter: cfg.StaleAfter(gwsync.DefaultStaleAfter), DirectoryVisible: cfg.DirectoryVisible(), Origin: origin, Site: svc.Options().SiteName, Log: log, MinResponse: conf.Dur(cfg.Web.MinResponse, 400*time.Millisecond), PreLoginN: preN, PreLoginWindow: preWindow,
		CertWarnBefore: cfg.CertWarnBefore(conf.DefaultCertWarnBefore), GatewayCertNotAfter: gwCertNotAfter, RelayLimited: relayLimited, ReleaseTrust: releaseTrust})
	if err != nil {
		return nil, err
	}
	cert := control
	if cfg.Web.TLSCert != "" {
		if cert, err = tls.LoadX509KeyPair(cfg.Web.TLSCert, cfg.Web.TLSKey); err != nil {
			return nil, fmt.Errorf("载入网站证书失败：%w", err)
		}
	}
	srv := &http.Server{
		Handler:           site,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	ln, err := net.Listen("tcp", cfg.Web.Listen)
	if err != nil {
		return nil, fmt.Errorf("网站监听失败：%w", err)
	}
	log.Info("后台网站已启动", "listen", cfg.Web.Listen, "url", cfg.Web.PublicURL, "smtp", sender != nil, "own_cert", cfg.Web.TLSCert != "")
	go func() {
		if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
			log.Error("后台网站停止", "error", err)
		}
	}()
	return srv, nil
}

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/conf"
	"github.com/mumusds/qiao/internal/gateway/mail"
	"github.com/mumusds/qiao/internal/gateway/setup"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

type webOpts struct {
	set               map[string]bool
	listen, url, site string
	admin             string
	smtp              mail.Config
	pwFile            string
	recoveryOut       string
	unlockFile        string
}

type noMail struct{}

func (noMail) Enqueue(*sql.Tx, string, string, string, time.Time) error {
	return errors.New("安装器不发信")
}

// installWeb 配置后台网站：监听与访问地址、首位管理员、SMTP、独立恢复凭据。
// 没有给任何网站选项且此前也没配置过时什么都不做。它只改 cfg，由调用方保存。
// 网页登录保持未启用，直到 qiao-gateway smtp-test 试发并确认收件（WEB-04）。
func installWeb(ctx context.Context, dir string, cfg *conf.Config, db *store.DB, unlock []byte, o webOpts) (notes []string, err error) {
	wantWeb := o.set["web-listen"] || o.set["web-url"] || o.set["site-name"]
	wantSMTP := o.set["smtp-addr"] || o.set["smtp-from"] || o.set["smtp-username"] || o.set["smtp-password-file"] || o.set["smtp-tls"] || o.set["smtp-ca-file"]
	if !wantWeb && !wantSMTP && o.admin == "" && o.recoveryOut == "" {
		if cfg.Web == nil {
			notes = append(notes, "后台网站：未配置（需要时用 --web-listen、--web-url、--admin-email 与 --smtp-* 再运行一次，或用 qiao-gateway web-set）")
		}
		return notes, nil
	}
	if unlock == nil { // 重复执行时隧道密钥已在，调用方没有取解锁秘密
		if unlock, _, err = cli.Unlock(dir, o.unlockFile, false); err != nil {
			return nil, err
		}
	}
	keys, err := setup.WebKeys(dir, unlock, true)
	if err != nil {
		return nil, err
	}
	first := cfg.Web == nil
	if wantWeb || first {
		w := cfg.Web
		if w == nil {
			w = &conf.Web{}
		}
		if o.set["web-listen"] {
			w.Listen = o.listen
		}
		if o.set["web-url"] {
			w.PublicURL = strings.TrimRight(o.url, "/")
		}
		if o.set["site-name"] {
			w.SiteName = o.site
		}
		if err := w.Validate(); err != nil {
			return nil, fmt.Errorf("后台网站需要 --web-listen 与 --web-url：%w", err)
		}
		if w.Listen == cfg.Listen {
			return nil, errors.New("后台网站不能与设备控制服务用同一个监听地址")
		}
		cfg.Web = w
	}
	svc, err := setup.NewAuth(db, keys, noMail{}, cfg.Web)
	if err != nil {
		return nil, err
	}
	if o.admin != "" {
		switch a, err := svc.AddAccount(ctx, o.admin, auth.RoleAdmin); {
		case errors.Is(err, auth.ErrExists):
		case err != nil:
			return nil, err
		default:
			svc.Log(ctx, auth.Op{Actor: "console", Action: "account.add", Object: a.Email + "（" + auth.RoleText[auth.RoleAdmin] + "）", Result: "ok", Detail: "安装器", Source: "local"})
		}
	}
	accts, err := svc.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	if len(accts) == 0 {
		return nil, errors.New("配置后台网站需要 --admin-email：登录名单里至少要有一位管理员")
	}
	if wantSMTP {
		var pw []byte
		if o.smtp.Username != "" {
			if o.pwFile != "" {
				pw, err = keystore.ReadSecretFile(o.pwFile)
			} else {
				pw, err = cli.ReadHidden("SMTP 口令：")
			}
			if err != nil {
				return nil, err
			}
		}
		if err := setup.SaveSMTP(dir, cfg, o.smtp, pw, unlock); err != nil {
			return nil, err
		}
	}
	// 独立恢复凭据：只在第一次生成，只写进文件，网关只留验证值（WEB-03）。
	raw, err := svc.NewRecoveryCredential(ctx)
	switch {
	case err == nil && o.recoveryOut == "":
		// 没处写：撤回刚登记的验证值，让操作者带着 --recovery-out 重来，而不是留下一份没人拿到的凭据。
		db.Update(ctx, func(tx *sql.Tx) error { _, e := tx.Exec(`delete from recovery_credential`); return e })
		return nil, errors.New("首次配置后台网站需要 --recovery-out：独立恢复凭据只写进文件，不打印到终端")
	case err == nil:
		if werr := cli.WriteSecretFile(o.recoveryOut, []byte(raw+"\n")); werr != nil {
			db.Update(ctx, func(tx *sql.Tx) error { _, e := tx.Exec(`delete from recovery_credential`); return e })
			return nil, fmt.Errorf("写恢复凭据文件失败：%w", werr)
		}
		notes = append(notes, fmt.Sprintf("独立恢复凭据：已写入 %s（只此一份，网关无法再次导出；请转移到离线介质后从本机删除）", o.recoveryOut))
	case o.recoveryOut != "":
		notes = append(notes, "独立恢复凭据：此前已生成，未重新生成")
	}
	state := "未启用"
	if cfg.Web.Enabled {
		state = "已启用"
	}
	notes = append([]string{fmt.Sprintf("后台网站：%s（访问 %s），管理账号 %d 个，网页登录%s", cfg.Web.Listen, cfg.Web.PublicURL, len(accts), state)}, notes...)
	switch {
	case cfg.SMTP == nil:
		notes = append(notes, "邮件：尚未配置 SMTP（--smtp-addr --smtp-from，或 qiao-gateway smtp-set）；配置并试发确认后才启用网页登录")
	case !cfg.Web.Enabled:
		notes = append(notes, fmt.Sprintf("邮件：SMTP %s 已保存。下一步运行 qiao-gateway smtp-test --to <邮箱>，回填收到的验证码后网页登录才启用", cfg.SMTP.Addr))
	}
	return notes, nil
}

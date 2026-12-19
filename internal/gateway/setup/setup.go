// Package setup 汇集后台网站的安装与运维步骤：服务秘密、SMTP 配置与试发、管理账号。
// qiao-install 与 qiao-gateway 的子命令共用它，避免两处各写一套。
package setup

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/conf"
	"github.com/mumusds/qiao/internal/gateway/mail"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// WebKeys 载入网站服务秘密；create 为真且文件不存在时生成。
// 它与任何签名密钥、隧道密钥无关：只用来给验证码与恢复码算摘要、加密动态码种子与待投递邮件。
func WebKeys(dir string, unlock []byte, create bool) (*keystore.Master, error) {
	path := filepath.Join(dir, conf.FileWebKey)
	raw, err := keystore.LoadSecret(path, unlock, keystore.PurposeWebSecret)
	if errors.Is(err, os.ErrNotExist) && create {
		if raw, err = keystore.NewSecret(32); err != nil {
			return nil, err
		}
		blob, err := keystore.SealSecret(keystore.PurposeWebSecret, raw, unlock, keystore.DefaultKDF)
		if err != nil {
			return nil, err
		}
		if err := keystore.Save(path, blob); err != nil {
			return nil, err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("后台网站尚未初始化（先运行 qiao-gateway web-set）")
	} else if err != nil {
		return nil, fmt.Errorf("打不开网站服务秘密：%w", err)
	}
	return keystore.NewMaster(raw)
}

// SaveSMTP 写入 SMTP 配置；password 非空时加密保存到 smtp.cred，为空且配置了用户名时保留已有的口令文件。
// 更换 SMTP 配置后须重新试发才启用网页登录。
func SaveSMTP(dir string, cfg *conf.Config, sc mail.Config, password, unlock []byte) error {
	if err := sc.Validate(); err != nil {
		return err
	}
	path := filepath.Join(dir, conf.FileSMTPCred)
	switch {
	case sc.Username == "":
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	case len(password) > 0:
		blob, err := keystore.SealSecret(keystore.PurposeSMTP, password, unlock, keystore.DefaultKDF)
		if err != nil {
			return err
		}
		// 先把新口令写成旁边的文件再改名顶替：写到一半出错时旧口令原样还在（Save 不覆盖已有文件，所以先清掉上次留下的）。
		next := path + ".new"
		os.Remove(next)
		if err := keystore.Save(next, blob); err != nil {
			return err
		}
		if err := os.Rename(next, path); err != nil {
			os.Remove(next)
			return err
		}
		if err := conf.SyncDir(dir); err != nil {
			return err
		}
	default:
		if _, err := os.Lstat(path); err != nil {
			return errors.New("配置了 SMTP 用户名但没有给口令")
		}
	}
	cfg.SMTP = &sc
	if cfg.Web != nil {
		cfg.Web.Enabled = false
	}
	os.Remove(filepath.Join(dir, pendingFile))
	return conf.Save(dir, cfg)
}

// Sender 按配置建立投递器；没有配置 SMTP 时返回 nil。
func Sender(dir string, cfg *conf.Config, unlock []byte) (*mail.Sender, error) {
	if cfg.SMTP == nil {
		return nil, nil
	}
	var pw []byte
	if cfg.SMTP.Username != "" {
		var err error
		if pw, err = keystore.LoadSecret(filepath.Join(dir, conf.FileSMTPCred), unlock, keystore.PurposeSMTP); err != nil {
			return nil, fmt.Errorf("打不开 SMTP 口令：%w", err)
		}
	}
	return mail.NewSender(*cfg.SMTP, pw)
}

// AuthOptions 由配置得出登录参数。配置只能比默认更严，放宽会被 auth.Options.Validate 拒绝。
func AuthOptions(w *conf.Web) auth.Options {
	o := auth.DefaultOptions()
	if w == nil {
		return o
	}
	if w.SiteName != "" {
		o.SiteName = w.SiteName
	}
	o.CodeTTL = conf.Dur(w.CodeTTL, o.CodeTTL)
	o.ResendAfter = conf.Dur(w.ResendAfter, o.ResendAfter)
	o.SessionIdle = conf.Dur(w.SessionIdle, o.SessionIdle)
	o.SessionMax = conf.Dur(w.SessionMax, o.SessionMax)
	if w.CodeAttempts > 0 {
		o.CodeAttempts = w.CodeAttempts
	}
	return o
}

// NewAuth 建立登录服务。
func NewAuth(db *store.DB, keys *keystore.Master, mailer auth.Mailer, w *conf.Web) (*auth.Service, error) {
	return auth.New(db, keys, mailer, time.Now, AuthOptions(w))
}

const (
	pendingFile = "smtp-test.pending"
	testTTL     = 10 * time.Minute
)

type pending struct {
	MAC     string `json:"mac"`
	Expires int64  `json:"expires"`
	Tries   int    `json:"tries"`
}

// BeginSMTPTest 向 to 同步投递一封带随机码的测试邮件。失败时返回的 *mail.Error 带有故障类别。
// 码本身不落盘，只存带密钥的摘要；确认见 ConfirmSMTPTest（WEB-04：安装时试发并确认收件后才启用网页登录）。
func BeginSMTPTest(ctx context.Context, dir string, cfg *conf.Config, keys *keystore.Master, sender *mail.Sender, to string) error {
	if sender == nil {
		return errors.New("还没有配置 SMTP（qiao-gateway smtp-set）")
	}
	norm, err := auth.NormalizeEmail(to)
	if err != nil {
		return err
	}
	code, err := auth.NewCode(8)
	if err != nil {
		return err
	}
	site := "qiao"
	if cfg.Web != nil && cfg.Web.SiteName != "" {
		site = cfg.Web.SiteName
	}
	body := fmt.Sprintf("用途：确认网关能通过内网邮件服务器投递\n站点：%s\n验证码：%s\n\n%d 分钟内有效。请把它填回正在等待的 qiao-gateway smtp-test 命令。\n", site, code, int(testTTL/time.Minute))
	if err := sender.Send(ctx, norm, mail.Compose(cfg.SMTP.From, norm, fmt.Sprintf("【%s】邮件投递测试", site), body, time.Now())); err != nil {
		return err
	}
	p := pending{MAC: hex.EncodeToString(keys.MAC("smtp-test", []byte(code))), Expires: time.Now().Add(testTTL).Unix(), Tries: 5}
	return writePending(dir, &p)
}

func writePending(dir string, p *pending) error {
	data, _ := json.Marshal(p)
	return store.WriteFileAtomic(filepath.Join(dir, pendingFile), data, 0o600)
}

// ConfirmSMTPTest 核对操作者回填的码；一致则启用网页登录。
func ConfirmSMTPTest(dir string, cfg *conf.Config, keys *keystore.Master, code string) error {
	path := filepath.Join(dir, pendingFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return errors.New("没有待确认的试发（先运行 qiao-gateway smtp-test --to 邮箱）")
	}
	var p pending
	if json.Unmarshal(data, &p) != nil || time.Now().Unix() >= p.Expires || p.Tries <= 0 {
		os.Remove(path)
		return errors.New("试发已过期或尝试次数用尽，请重新试发")
	}
	want, _ := hex.DecodeString(p.MAC)
	if subtle.ConstantTimeCompare(want, keys.MAC("smtp-test", []byte(code))) != 1 {
		p.Tries--
		if err := writePending(dir, &p); err != nil {
			return err
		}
		return errors.New("验证码不对")
	}
	os.Remove(path)
	if cfg.Web == nil {
		return errors.New("邮件投递已确认，但还没有配置网站地址（qiao-gateway web-set）")
	}
	cfg.Web.Enabled = true
	return conf.Save(dir, cfg)
}

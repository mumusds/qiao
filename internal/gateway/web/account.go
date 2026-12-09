package web

import (
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"

	"rsc.io/qr"

	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/mail"
)

func (s *Server) routesAccount() {
	s.mux.HandleFunc("GET /account", s.accountPage)
	s.mux.HandleFunc("POST /account/totp/start", s.totpStart)
	s.mux.HandleFunc("POST /account/totp/begin", s.totpBegin)
	s.mux.HandleFunc("POST /account/totp/confirm", s.totpConfirm)
}

func (s *Server) routesPages() {
	s.mux.HandleFunc("GET /overview", s.overviewPage)
}

func (s *Server) overviewPage(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok {
		return
	}
	st, err := s.cfg.Mail.Status(r.Context())
	if err != nil {
		s.cfg.Log.Error("读取邮件状态失败", "error", err)
	}
	s.render(w, http.StatusOK, "overview", struct {
		page
		Mail      *mail.Status
		MailClass string
	}{s.base(r, "总览", se, ""), &st, mail.ClassText[mail.Class(st.LastClass)]})
}

type accountData struct {
	page
	Pending     bool
	IdleMinutes int
	MaxUntil    string
}

func (s *Server) accountView(w http.ResponseWriter, r *http.Request, se *auth.Session, flash string) {
	// 开启动态码的确认邮件绑定当前会话：以会话的防伪令牌作“浏览器标识”，换了会话就得重新来。
	pend, err := s.cfg.Auth.Pending(r.Context(), auth.PurposeTOTPEnroll, se.CSRF)
	if err != nil {
		s.cfg.Log.Error("读取挑战失败", "error", err)
	}
	p := s.base(r, "账号安全", se, "")
	p.Flash = flash
	s.render(w, http.StatusOK, "account", accountData{p, pend != nil, int(s.cfg.Auth.Options().SessionIdle.Minutes()), se.MaxUntil.Format("2006-01-02 15:04")})
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	if se, _, ok := s.authed(w, r); ok {
		s.accountView(w, r, se, "")
	}
}

// totpStart 发出“开启动态码”的确认邮件（WEB-03：先核验新鲜的邮件挑战）。
func (s *Server) totpStart(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	if se.TOTP {
		redirect(w, r, "/account")
		return
	}
	if _, err := s.cfg.Auth.Start(r.Context(), auth.PurposeTOTPEnroll, se.Email, se.CSRF, source(r)); err != nil {
		s.cfg.Log.Error("发起开启动态码失败", "error", err)
	}
	redirect(w, r, "/account")
}

// totpBegin 核对确认邮件里的码，生成种子并只在这一次应答里显示。
func (s *Server) totpBegin(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	setup, err := s.cfg.Auth.BeginTOTP(r.Context(), se, se.CSRF, r.PostForm.Get("code"))
	if err != nil {
		msg := "验证码不正确或已失效。"
		switch {
		case errors.Is(err, auth.ErrTOTPState):
			msg = "动态码已经开启。"
		case errors.Is(err, auth.ErrTooManyTries):
			msg = "尝试次数过多，请稍后再试。"
		case !errors.Is(err, auth.ErrBadCode):
			s.cfg.Log.Error("生成动态码种子失败", "error", err)
			msg = "服务暂时不可用，请稍后再试。"
		}
		s.log(r, se.Email, string(se.Role), "totp.begin", "", "failed", msg)
		s.accountView(w, r, se, msg)
		return
	}
	code, err := qr.Encode(setup.URI, qr.M)
	if err != nil {
		s.cfg.Log.Error("生成二维码失败", "error", err)
		http.Error(w, "页面出错", http.StatusInternalServerError)
		return
	}
	s.log(r, se.Email, string(se.Role), "totp.begin", "", "ok", "已生成种子，待确认")
	s.render(w, http.StatusOK, "totp_setup", struct {
		page
		QR     template.URL
		Secret string
	}{s.base(r, "绑定认证器", se, ""), template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())), setup.Secret})
}

// totpConfirm 用首个动态码完成绑定，显示一次恢复码。
func (s *Server) totpConfirm(w http.ResponseWriter, r *http.Request) {
	se, tok, ok := s.authed(w, r)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	codes, err := s.cfg.Auth.ConfirmTOTP(r.Context(), se, tok, r.PostForm.Get("code"))
	switch {
	case errors.Is(err, auth.ErrBadCode):
		s.log(r, se.Email, string(se.Role), "totp.confirm", "", "failed", "动态码不正确")
		p := s.base(r, "绑定认证器", se, "")
		p.Err = true
		s.render(w, http.StatusOK, "totp_setup", struct {
			page
			QR     template.URL
			Secret string
		}{p, "", ""})
	case err != nil:
		msg := "这一步现在不能完成，请重新开始。"
		if errors.Is(err, auth.ErrTooManyTries) {
			msg = "尝试次数过多，请稍后再试。"
		}
		s.log(r, se.Email, string(se.Role), "totp.confirm", "", "failed", msg)
		s.accountView(w, r, se, msg)
	default:
		s.log(r, se.Email, string(se.Role), "totp.enable", "", "ok", "已开启动态码，其他会话已退出")
		s.render(w, http.StatusOK, "totp_done", struct {
			page
			Codes []string
		}{s.base(r, "动态码已开启", se, ""), codes})
	}
}

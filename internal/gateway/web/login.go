package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/mumusds/qiao/internal/gateway/auth"
)

func (s *Server) routesAuth() {
	s.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if se, _ := s.session(r); se != nil {
			redirect(w, r, "/overview")
			return
		}
		redirect(w, r, "/login")
	})
	s.mux.HandleFunc("GET /login", s.loginPage)
	s.mux.HandleFunc("GET /login/code", s.codePage)
	s.mux.HandleFunc("GET /login/totp", s.totpPage)
	s.mux.HandleFunc("POST /v1/auth/email/start", s.emailStart)
	s.mux.HandleFunc("POST /v1/auth/email/verify", s.emailVerify)
	s.mux.HandleFunc("POST /v1/auth/totp/verify", s.totpVerify)
	s.mux.HandleFunc("POST /v1/auth/logout", s.logout)
}

func (s *Server) mailOK(r *http.Request) bool {
	st, err := s.cfg.Mail.Status(r.Context())
	return err == nil && st.Configured && st.Healthy()
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if se, _ := s.session(r); se != nil && r.URL.Query().Get("new") == "" {
		redirect(w, r, "/overview")
		return
	}
	b := s.browser(w, r)
	s.render(w, http.StatusOK, "login", struct {
		page
		MailOK bool
	}{s.base(r, "登录", nil, preCSRF(b)), s.mailOK(r)})
}

func (s *Server) codePage(w http.ResponseWriter, r *http.Request) {
	b, email := cookie(r, cookiePre), unb64(cookie(r, cookieMail))
	if b == "" || email == "" {
		redirect(w, r, "/login")
		return
	}
	p := s.base(r, "输入验证码", nil, preCSRF(b))
	p.Err = r.URL.Query().Get("e") != ""
	s.render(w, http.StatusOK, "code", struct {
		page
		Masked string
	}{p, auth.MaskEmail(email)})
}

// emailStart 发起或重发登录验证码。无论邮箱是否在名单里，应答都一样（WEB-02）。
func (s *Server) emailStart(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	b := cookie(r, cookiePre)
	if b == "" {
		redirect(w, r, "/login")
		return
	}
	if !s.post(w, r, preCSRF(b), "") {
		return
	}
	defer s.pad(start)
	email := r.PostForm.Get("email")
	if r.PostForm.Get("again") != "" {
		email = unb64(cookie(r, cookieMail))
	}
	if email == "" || len(email) > 254 {
		redirect(w, r, "/login")
		return
	}
	if _, err := s.cfg.Auth.Start(r.Context(), auth.PurposeLogin, email, b, source(r)); err != nil {
		s.cfg.Log.Error("发起登录失败", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "暂时无法登录", "服务暂时不可用，请稍后再试。已建立的组网连接不受影响。", "/login", "返回")
		return
	}
	s.setCookie(w, cookieMail, b64(email), 15*time.Minute)
	redirect(w, r, "/login/code")
}

// emailVerify 核对邮件验证码。成功后发新的会话 cookie（登录后轮换，旧的登录前标识随之作废）。
func (s *Server) emailVerify(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	b := cookie(r, cookiePre)
	if b == "" {
		redirect(w, r, "/login")
		return
	}
	if !s.post(w, r, preCSRF(b), "") {
		return
	}
	defer s.pad(start)
	res, err := s.cfg.Auth.VerifyLogin(r.Context(), b, r.PostForm.Get("code"), source(r))
	if errors.Is(err, auth.ErrBadCode) {
		// 不记邮箱：未知邮箱的尝试不该在记录里与真实账号区分开，也避免把误填的内容留下来。
		s.log(r, "", "", "login.email", "", "failed", "验证码不正确或已失效")
		redirect(w, r, "/login/code?e=1")
		return
	}
	if err != nil {
		s.cfg.Log.Error("核对验证码失败", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "暂时无法登录", "服务暂时不可用，请稍后再试。", "/login", "返回")
		return
	}
	s.setCookie(w, cookiePre, "", 0)
	s.setCookie(w, cookieMail, "", 0)
	s.setCookie(w, cookieSession, res.Token, 0)
	if res.Stage == auth.StageTOTP {
		s.log(r, res.Email, "", "login.email", "", "ok", "邮件验证通过，待动态码")
		redirect(w, r, "/login/totp")
		return
	}
	s.log(r, res.Email, "", "login", "", "ok", "邮件验证码")
	redirect(w, r, "/overview")
}

func (s *Server) totpPage(w http.ResponseWriter, r *http.Request) {
	se, _ := s.session(r)
	switch {
	case se == nil:
		redirect(w, r, "/login")
		return
	case se.Stage == auth.StageFull:
		redirect(w, r, "/overview")
		return
	}
	p := s.base(r, "动态码二次验证", nil, se.CSRF)
	p.Err = r.URL.Query().Get("e") != ""
	s.render(w, http.StatusOK, "totp", p)
}

// totpVerify 用受限凭据加动态码换管理会话。
func (s *Server) totpVerify(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	se, tok := s.session(r)
	if se == nil || se.Stage != auth.StageTOTP {
		redirect(w, r, "/login")
		return
	}
	if !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	defer s.pad(start)
	full, err := s.cfg.Auth.VerifyTOTP(r.Context(), tok, r.PostForm.Get("code"))
	switch {
	case errors.Is(err, auth.ErrBadCode):
		s.log(r, se.Email, "", "login.totp", "", "failed", "动态码不正确")
		redirect(w, r, "/login/totp?e=1")
	case errors.Is(err, auth.ErrNoSession):
		s.log(r, se.Email, "", "login.totp", "", "failed", "受限凭据已失效")
		s.setCookie(w, cookieSession, "", 0)
		redirect(w, r, "/login")
	case err != nil:
		s.cfg.Log.Error("核对动态码失败", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "暂时无法登录", "服务暂时不可用，请稍后再试。", "/login", "返回")
	default:
		s.setCookie(w, cookieSession, full, 0)
		s.log(r, se.Email, string(se.Role), "login", "", "ok", "邮件验证码 + 动态码")
		redirect(w, r, "/overview")
	}
}

// logout 作废会话（管理会话或受限凭据都可以）。
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	se, tok := s.session(r)
	if se == nil {
		s.setCookie(w, cookieSession, "", 0)
		redirect(w, r, "/login")
		return
	}
	if !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	if err := s.cfg.Auth.Logout(r.Context(), tok); err != nil {
		s.cfg.Log.Error("注销失败", "error", err)
	}
	s.log(r, se.Email, string(se.Role), "logout", "", "ok", "")
	s.setCookie(w, cookieSession, "", 0)
	redirect(w, r, "/login")
}

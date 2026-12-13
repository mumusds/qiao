package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/mumusds/qiao/internal/control"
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
	s.mux.HandleFunc("GET /login/recover", s.recoverPage)
	s.mux.HandleFunc("POST /v1/auth/recover", s.recoverCode)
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
		MailOK  bool
		CodeTTL string
	}{s.base(r, "登录", nil, preCSRF(b)), s.mailOK(r), control.DurationText(s.cfg.Auth.Options().CodeTTL)})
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
		MailOK bool
		Held   bool   // 刚才那一次没有发信（间隔不足或配额用尽）；对名单内外的邮箱一样
		Resend string // 重新发送的最小间隔
	}{p, auth.MaskEmail(email), s.mailOK(r), r.URL.Query().Get("held") != "", control.DurationText(s.cfg.Auth.Options().ResendAfter)})
}

// emailStart 发起或重发登录验证码。无论邮箱是否在名单里，应答都一样（WEB-02）。
func (s *Server) emailStart(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	b := cookie(r, cookiePre)
	if b == "" {
		redirect(w, r, "/login")
		return
	}
	if s.preLimited(w, r) || !s.post(w, r, preCSRF(b), "") {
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
	ch, err := s.cfg.Auth.Start(r.Context(), auth.PurposeLogin, email, b, limitKey(r))
	if err != nil {
		s.cfg.Log.Error("发起登录失败", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "暂时无法登录", "服务暂时不可用，请稍后再试。已建立的组网连接不受影响。", "/login", "返回")
		return
	}
	s.setCookie(w, cookieMail, b64(email), 15*time.Minute)
	if ch != nil && ch.Held {
		// 没有发信时照实说（间隔与配额对名单内外的邮箱一样计数，这句话不泄露邮箱是否在名单里）。
		redirect(w, r, "/login/code?held=1")
		return
	}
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
	if s.preLimited(w, r) || !s.post(w, r, preCSRF(b), "") {
		return
	}
	defer s.pad(start)
	res, err := s.cfg.Auth.VerifyLogin(r.Context(), b, r.PostForm.Get("code"), limitKey(r))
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
		s.log(r, res.Email, string(res.Role), "login.email", "", "ok", "邮件验证通过，待动态码")
		redirect(w, r, "/login/totp")
		return
	}
	s.log(r, res.Email, string(res.Role), "login", "", "ok", "邮件验证码")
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
	case se.Stage == auth.StageRecover:
		redirect(w, r, "/login/recover")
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
		s.log(r, se.Email, string(se.Role), "login.totp", "", "failed", "动态码不正确")
		redirect(w, r, "/login/totp?e=1")
	case errors.Is(err, auth.ErrNoSession):
		s.log(r, se.Email, string(se.Role), "login.totp", "", "failed", "受限凭据已失效")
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

// recoverPage 是丢了认证器时的入口：受限凭据（邮件码刚通过）在这里提交一枚恢复码；
// 已进入受限恢复会话的，在这里重新生成配对二维码。
func (s *Server) recoverPage(w http.ResponseWriter, r *http.Request) {
	se, _ := s.session(r)
	switch {
	case se == nil:
		redirect(w, r, "/login")
		return
	case se.Stage == auth.StageFull:
		redirect(w, r, "/overview")
		return
	}
	p := s.base(r, "用恢复码登录", nil, se.CSRF)
	p.Err = r.URL.Query().Get("e") != ""
	s.render(w, http.StatusOK, "recover", struct {
		page
		Recovering bool
	}{p, se.Stage == auth.StageRecover})
}

// recoverCode 用一枚恢复码把受限凭据换成受限恢复会话（WEB-03），并立即给出新认证器的配对资料。
// 受限恢复会话只能为本账号换绑认证器；换绑完成后才得到管理会话。
func (s *Server) recoverCode(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	se, tok := s.session(r)
	if se == nil || se.Stage == auth.StageFull {
		redirect(w, r, "/login")
		return
	}
	if !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	defer s.pad(start)
	if se.Stage == auth.StageTOTP {
		rtok, err := s.cfg.Auth.RecoverWithCode(r.Context(), tok, r.PostForm.Get("code"))
		switch {
		case errors.Is(err, auth.ErrBadCode):
			s.log(r, se.Email, string(se.Role), "login.recover", "", "failed", "恢复码不正确或已用过")
			redirect(w, r, "/login/recover?e=1")
			return
		case errors.Is(err, auth.ErrNoSession):
			s.log(r, se.Email, string(se.Role), "login.recover", "", "failed", "受限凭据已失效")
			s.setCookie(w, cookieSession, "", 0)
			redirect(w, r, "/login")
			return
		case err != nil:
			s.cfg.Log.Error("核对恢复码失败", "error", err)
			s.message(w, r, http.StatusServiceUnavailable, "暂时无法登录", "服务暂时不可用，请稍后再试。", "/login", "返回")
			return
		}
		s.log(r, se.Email, string(se.Role), "login.recover", "", "ok", "邮件验证码 + 恢复码，进入受限恢复流程（只能换绑认证器）")
		if se = s.rotated(w, r, rtok); se == nil {
			redirect(w, r, "/login")
			return
		}
	}
	setup, err := s.cfg.Auth.RecoverSetup(r.Context(), se)
	if err != nil {
		msg := "服务暂时不可用，请稍后再试。"
		if errors.Is(err, auth.ErrTooManyTries) {
			msg = "尝试次数过多，请稍后再试。"
		} else {
			s.cfg.Log.Error("生成恢复用的种子失败", "error", err)
		}
		s.message(w, r, http.StatusOK, "没有完成", msg, "/login/recover", "返回")
		return
	}
	s.log(r, se.Email, string(se.Role), "totp.begin", "", "ok", "恢复流程：已生成新种子，待确认")
	s.setupView(w, r, se, "绑定新的认证器", setup)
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

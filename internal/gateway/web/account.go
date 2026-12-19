package web

import (
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"

	"rsc.io/qr"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/gateway/auth"
)

func (s *Server) routesAccount() {
	s.mux.HandleFunc("GET /account", s.accountPage)
	s.mux.HandleFunc("POST /account/totp/start", s.totpStart)
	s.mux.HandleFunc("POST /account/totp/begin", s.totpBegin)
	s.mux.HandleFunc("POST /account/totp/confirm", s.totpConfirm)
	s.mux.HandleFunc("GET /account/op/{op}", s.opPage)
	s.mux.HandleFunc("POST /account/op/{op}/start", s.opStart)
	s.mux.HandleFunc("POST /account/op/{op}/confirm", s.opConfirm)
}

type accountData struct {
	page
	Pending     bool
	Done        string // 刚完成的操作（绿色提示）
	CodesLeft   int
	IdleMinutes int
	MaxUntil    string
}

func (s *Server) accountView(w http.ResponseWriter, r *http.Request, se *auth.Session, flash, done string) {
	// 开启动态码的确认邮件绑定当前会话：以会话的防伪令牌作“浏览器标识”，换了会话就得重新来。
	pend, err := s.cfg.Auth.Pending(r.Context(), auth.PurposeTOTPEnroll, se.CSRF)
	if err != nil {
		s.cfg.Log.Error("读取挑战失败", "error", err)
	}
	left := 0
	if se.TOTP {
		if left, err = s.cfg.Auth.CodesLeft(r.Context(), se.AccountID); err != nil {
			s.cfg.Log.Error("读取恢复码失败", "error", err)
		}
	}
	p := s.base(r, "账号安全", se, "")
	p.Flash = flash
	s.render(w, http.StatusOK, "account", accountData{p, pend != nil, done, left, int(s.cfg.Auth.Options().SessionIdle.Minutes()), se.MaxUntil.Format("2006-01-02 15:04 MST")})
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	if se, _, ok := s.authed(w, r); ok {
		s.accountView(w, r, se, "", "")
	}
}

// rotated 换上新的会话令牌并取回新会话：登录要素变了，服务端已作废本账号的全部旧令牌。
func (s *Server) rotated(w http.ResponseWriter, r *http.Request, tok string) *auth.Session {
	s.setCookie(w, cookieSession, tok, 0)
	se, err := s.cfg.Auth.Session(r.Context(), tok)
	if err != nil {
		s.cfg.Log.Error("读取新会话失败", "error", err)
		return nil
	}
	return se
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
	ch, err := s.cfg.Auth.Start(r.Context(), auth.PurposeTOTPEnroll, se.Email, se.CSRF, limitKey(r))
	switch {
	case err != nil:
		s.cfg.Log.Error("发起开启动态码失败", "error", err)
		s.accountView(w, r, se, "确认邮件没有发出：服务暂时不可用，请稍后再试。", "")
	case ch != nil && ch.Held:
		s.accountView(w, r, se, s.heldText(), "")
	default:
		redirect(w, r, "/account")
	}
}

// heldText 说明“这一次没有发信”。
func (s *Server) heldText() string {
	return "这一次没有发出新的确认邮件：距上次发送不到 " + control.DurationText(s.cfg.Auth.Options().ResendAfter) +
		"，或短时间内发送次数过多。已收到的验证码在有效期内仍然可用；没有收到时请稍后再试。"
}

// setupView 显示配对二维码与密钥（只此一次）。se 为受限恢复会话时不显示导航。
func (s *Server) setupView(w http.ResponseWriter, r *http.Request, se *auth.Session, title string, setup *auth.TOTPSetup) {
	code, err := qr.Encode(setup.URI, qr.M)
	if err != nil {
		s.cfg.Log.Error("生成二维码失败", "error", err)
		http.Error(w, "页面出错", http.StatusInternalServerError)
		return
	}
	s.render(w, http.StatusOK, "totp_setup", struct {
		page
		QR     template.URL
		Secret string
	}{s.base(r, title, se, se.CSRF), template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())), setup.Secret})
}

// totpBegin 核对确认邮件里的码，生成种子并只在这一次应答里显示。
func (s *Server) totpBegin(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	setup, err := s.cfg.Auth.BeginTOTP(r.Context(), se, se.CSRF, r.PostForm.Get("code"))
	if err != nil {
		msg := s.codeErr(err, "生成动态码种子失败")
		if errors.Is(err, auth.ErrTOTPState) {
			msg = "动态码已经开启。"
		}
		s.log(r, se.Email, string(se.Role), "totp.begin", "", "failed", msg)
		s.accountView(w, r, se, msg, "")
		return
	}
	s.log(r, se.Email, string(se.Role), "totp.begin", "", "ok", "已生成种子，待确认")
	s.setupView(w, r, se, "绑定认证器", setup)
}

// totpConfirm 用新认证器上的首个动态码完成绑定（开启、换绑，或恢复流程里的换绑），显示一次恢复码，
// 并换发会话令牌。
func (s *Server) totpConfirm(w http.ResponseWriter, r *http.Request) {
	se, _ := s.session(r)
	switch {
	case se == nil:
		redirect(w, r, "/login")
		return
	case se.Stage == auth.StageTOTP:
		redirect(w, r, "/login/totp")
		return
	}
	if !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	action, title := "totp.enable", "动态码已开启"
	switch {
	case se.Stage == auth.StageRecover:
		action, title = "totp.recover", "认证器已更换"
	case se.TOTP:
		action, title = "totp.rebind", "认证器已更换"
	}
	codes, tok, err := s.cfg.Auth.ConfirmTOTP(r.Context(), se, r.PostForm.Get("code"))
	switch {
	case errors.Is(err, auth.ErrBadCode):
		s.log(r, se.Email, string(se.Role), action, "", "failed", "动态码不正确")
		p := s.base(r, "绑定认证器", se, se.CSRF)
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
		} else if errors.Is(err, auth.ErrPendingExpired) {
			msg = "新认证器没有在有效期内确认，没有更换：旧认证器照常有效。请重新开始更换。"
		} else if !errors.Is(err, auth.ErrTOTPState) && !errors.Is(err, auth.ErrNoSession) {
			s.cfg.Log.Error("确认动态码失败", "error", err)
		}
		s.log(r, se.Email, string(se.Role), action, "", "failed", msg)
		if se.Stage != auth.StageFull {
			s.message(w, r, http.StatusOK, "没有完成", msg, "/login/recover", "返回")
			return
		}
		s.accountView(w, r, se, msg, "")
	default:
		s.log(r, se.Email, string(se.Role), action, "", "ok", "新认证器已确认，旧恢复码作废，本账号的会话已全部换发")
		s.codesView(w, r, s.rotated(w, r, tok), title, codes)
	}
}

func (s *Server) codesView(w http.ResponseWriter, r *http.Request, se *auth.Session, title string, codes []string) {
	s.render(w, http.StatusOK, "totp_done", struct {
		page
		Codes []string
	}{s.base(r, title, se, ""), codes})
}

// codeErr 把核对失败的错误换成给人看的话；服务自身的错误记日志。
func (s *Server) codeErr(err error, what string) string {
	switch {
	case errors.Is(err, auth.ErrBadCode):
		return "验证码或动态码不正确，或已失效。多次错误后须重新发送确认邮件。"
	case errors.Is(err, auth.ErrTooManyTries):
		return "尝试次数过多，请稍后再试。"
	case errors.Is(err, auth.ErrTOTPState):
		return "动态码的当前状态不允许这个操作。"
	case errors.Is(err, auth.ErrExists):
		return "这个邮箱已被别的账号使用。"
	case errors.Is(err, auth.ErrBadEmail):
		return "邮箱格式不正确。"
	case errors.Is(err, auth.ErrSameEmail):
		return "新邮箱与当前邮箱相同。"
	}
	s.cfg.Log.Error(what, "error", err)
	return "服务暂时不可用，请稍后再试。"
}

// secOp 是账号安全页上要邮件确认的一项操作（WEB-03，ADR 0021）。
type secOp struct {
	purpose, title, intro, button string
	totp                          bool // 只在已开启动态码时可做
	danger                        bool
}

var secOps = map[string]secOp{
	"rebind":  {auth.PurposeTOTPRebind, "更换认证器", "换手机或换认证器 App 时用。先填邮件验证码与旧认证器上的动态码，再扫描新的二维码；新认证器确认之前，旧的照常有效。完成后旧认证器与旧恢复码作废，其他浏览器上的会话退出。", "继续", true, false},
	"codes":   {auth.PurposeRecoveryCodes, "重新生成恢复码", "恢复码用完、遗失，或网关从备份恢复之后用。新生成 10 个，旧的全部作废。", "生成新的恢复码", true, false},
	"disable": {auth.PurposeTOTPDisable, "关闭动态码", "关闭后登录只要邮件验证码：邮箱被他人控制时将挡不住登录。恢复码随之作废，其他浏览器上的会话退出。", "关闭动态码", true, true},
	"email":   {auth.PurposeEmailOld, "更换登录邮箱", "向原地址与新地址各发一个验证码，两个都要填对；已开启动态码时还要当前动态码。改完后通知原地址，其他浏览器上的会话退出。原地址已收不到信时，请联系能登录网关主机的管理员。", "更换邮箱", false, false},
}

type opData struct {
	page
	Op, Intro, Button string
	Danger, Pending   bool
	Email, OldMasked  string
	CodeTTL           string
}

func (s *Server) op(w http.ResponseWriter, r *http.Request) (*auth.Session, string, secOp, bool) {
	se, _, ok := s.authed(w, r)
	if !ok {
		return nil, "", secOp{}, false
	}
	name := r.PathValue("op")
	op, found := secOps[name]
	if !found {
		http.NotFound(w, r)
		return nil, "", secOp{}, false
	}
	if op.totp && !se.TOTP {
		redirect(w, r, "/account")
		return nil, "", secOp{}, false
	}
	return se, name, op, true
}

func (s *Server) opView(w http.ResponseWriter, r *http.Request, se *auth.Session, name string, op secOp, flash, email string) {
	pend, err := s.cfg.Auth.Pending(r.Context(), op.purpose, se.CSRF)
	if err != nil {
		s.cfg.Log.Error("读取挑战失败", "error", err)
	}
	p := s.base(r, op.title, se, "")
	p.Flash = flash
	s.render(w, http.StatusOK, "secure_op", opData{p, name, op.intro, op.button, op.danger, pend != nil, email, auth.MaskEmail(se.Email), control.DurationText(s.cfg.Auth.Options().CodeTTL)})
}

func (s *Server) opPage(w http.ResponseWriter, r *http.Request) {
	if se, name, op, ok := s.op(w, r); ok {
		s.opView(w, r, se, name, op, "", "")
	}
}

// opStart 发出确认邮件。码绑定用途与本会话；更换邮箱时新旧两个地址各一封。
func (s *Server) opStart(w http.ResponseWriter, r *http.Request) {
	se, name, op, ok := s.op(w, r)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	email := r.PostForm.Get("email")
	ch, err := s.cfg.Auth.StartSecure(r.Context(), se, op.purpose, email, limitKey(r))
	if err != nil {
		s.opView(w, r, se, name, op, s.codeErr(err, "发起账号安全操作失败"), email)
		return
	}
	flash := ""
	if ch != nil && ch.Held {
		flash = s.heldText()
	}
	s.opView(w, r, se, name, op, flash, email)
}

// opConfirm 核对邮件码（更换邮箱时两个）与当前动态码，做这项操作。
func (s *Server) opConfirm(w http.ResponseWriter, r *http.Request) {
	se, name, op, ok := s.op(w, r)
	if !ok || !s.post(w, r, se.CSRF, se.Email) {
		return
	}
	ctx, f := r.Context(), r.PostForm
	role := string(se.Role)
	fail := func(action string, err error) {
		msg := s.codeErr(err, "账号安全操作失败")
		s.log(r, se.Email, role, action, "", "failed", msg)
		s.opView(w, r, se, name, op, msg, f.Get("email"))
	}
	switch name {
	case "rebind":
		setup, err := s.cfg.Auth.BeginRebind(ctx, se, f.Get("code"), f.Get("totp"))
		if err != nil {
			fail("totp.begin", err)
			return
		}
		s.log(r, se.Email, role, "totp.begin", "", "ok", "换绑：已生成新种子，待确认；旧认证器在确认前仍有效")
		s.setupView(w, r, se, "绑定新的认证器", setup)
	case "codes":
		codes, err := s.cfg.Auth.RenewCodes(ctx, se, f.Get("code"), f.Get("totp"))
		if err != nil {
			fail("totp.codes", err)
			return
		}
		s.log(r, se.Email, role, "totp.codes", "", "ok", "旧恢复码全部作废")
		s.codesView(w, r, se, "恢复码已重新生成", codes)
	case "disable":
		tok, err := s.cfg.Auth.DisableTOTP(ctx, se, f.Get("code"), f.Get("totp"))
		if err != nil {
			fail("totp.disable", err)
			return
		}
		s.log(r, se.Email, role, "totp.disable", "", "ok", "恢复码作废，本账号的会话已全部换发")
		if se = s.rotated(w, r, tok); se == nil {
			redirect(w, r, "/login")
			return
		}
		s.accountView(w, r, se, "", "动态码已关闭。登录只需邮件验证码；已给你的邮箱发了通知。")
	case "email":
		old := se.Email
		tok, err := s.cfg.Auth.ChangeEmail(ctx, se, f.Get("email"), f.Get("code"), f.Get("code_new"), f.Get("totp"))
		if err != nil {
			fail("account.email", err)
			return
		}
		if se = s.rotated(w, r, tok); se == nil {
			redirect(w, r, "/login")
			return
		}
		s.log(r, old, role, "account.email", se.Email, "ok", "新旧地址均已验证，已通知原地址")
		s.accountView(w, r, se, "", "登录邮箱已改为 "+se.Email+"。已给原地址发了通知。")
	}
}

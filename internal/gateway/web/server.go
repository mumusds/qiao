package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	"github.com/mumusds/qiao/internal/gateway/mail"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/ratelimit"
	"github.com/mumusds/qiao/internal/recovery"
	"github.com/mumusds/qiao/internal/release"
	"github.com/mumusds/qiao/internal/store"
	webassets "github.com/mumusds/qiao/web"
)

// Cookie 名。__Host- 前缀要求 Secure、Path=/、不带 Domain，浏览器因此不接受子域或明文页面改写它。
const (
	cookieSession = "__Host-qiao_s" // 会话令牌（或邮件码已过、动态码待验的受限凭据）
	cookiePre     = "__Host-qiao_b" // 登录前的浏览器标识：验证码挑战绑定它
	cookieMail    = "__Host-qiao_m" // 本浏览器刚才填写的邮箱，只用于“重新发送”与页面回显
)

// MailStatus 是页面要看的邮件队列状态。
type MailStatus interface {
	Status(ctx context.Context) (mail.Status, error)
}

// Network 是网站要看的组网状态与策略草稿（由网关的同步服务实现）。
// 网站经它只能读状态、提交或撤回草稿；它没有任何签名或发布策略的入口。
type Network interface {
	Devices(ctx context.Context) ([]gwsync.Device, error)
	RevokedDevices() []gwsync.Device
	// 已申请退网、还没有被撤销的设备（CL-06）。撤销在签发端做，网站只列出。
	Leaves(ctx context.Context) ([]control.LeaveItem, error)
	// 最近一次加密备份与它的读回核验（L152）；没做过时为 nil。
	LastBackup(ctx context.Context) (*gwsync.BackupRecord, error)
	Policy(ctx context.Context) (*gwsync.PolicyView, error)
	DraftHead(ctx context.Context) (gwsync.Head, error)
	ParseDraft(body []byte) ([]control.DraftRule, error)
	SubmitDraft(ctx context.Context, expect gwsync.Head, rules []control.DraftRule, note, author string) (*gwsync.Draft, error)
	Drafts(ctx context.Context, pendingOnly bool, limit int) ([]gwsync.Draft, error)
	Draft(ctx context.Context, id int64) (*gwsync.Draft, error)
	ResolveDraft(ctx context.Context, id int64, state, by, reason string, resultVersion uint64) error
	// 设备签名上报的授权事件（ADR 0017）。只读：网站没有批准、撤回授权的入口。
	Grants(ctx context.Context) ([]gwsync.GrantView, error)
	AuditEvents(ctx context.Context, device string, limit int) ([]gwsync.AuditEvent, error)
	AuditGaps(ctx context.Context) ([]gwsync.AuditGap, error)
	AuditRejects(ctx context.Context, limit int) ([]gwsync.AuditReject, error)
	// 网关是否处于从备份恢复后的恢复模式（T10、ADR 0020）。
	Recovery() recovery.State
	// 网关健康（GW-06）：库的写入健康（store.Health），签名器最近推来的状态证明的时刻。
	Storage() store.Health
	Freshness(ctx context.Context) (gwsync.Freshness, error)
}

// Enrollments 是待审批的入网申请（只读；批准与签发在 qiao-admin）。
type Enrollments interface {
	Pending(ctx context.Context) ([]enroll.Enrollment, error)
}

// Config 是网站的运行参数。
type Config struct {
	Auth   *auth.Service
	Mail   MailStatus
	Net    Network
	Enroll Enrollments
	// StaleAfter、DirectoryVisible 只用于页面上的说明文字。
	StaleAfter       time.Duration
	DirectoryVisible bool
	Origin           string // https://主机[:端口]；非 GET 请求的 Origin 必须等于它
	Site             string
	Log              *slog.Logger
	// MinResponse 是登录接口的响应时间下限，用来盖住“是否真的发了信”造成的时间差。
	MinResponse time.Duration
	// PreLoginN、PreLoginWindow：同一来源（IPv4 地址或 IPv6 /64）没有登录身份时提交登录表单的频率上限（WEB-02）。
	// 超出回 429，不发信、不核对、不写操作记录。0 取默认：15 分钟 60 次，高于同一来源的发信与验证配额之和。
	PreLoginN      int
	PreLoginWindow time.Duration
	// CertWarnBefore：证书剩余有效期不足这么久时提示续证（devices.cert_warn_before）。
	// GatewayCertNotAfter 是网关自己隧道证书的截止时间（Unix 秒）；0 表示还没有证书，-1 表示证书验不过。
	CertWarnBefore      time.Duration
	GatewayCertNotAfter int64
	// RelayLimited 列出最近被中继限速丢过包的节点（GW-02）；nil 表示网关没有开中继。
	RelayLimited func() []RelayHit
	// ReleaseTrust 读本机的发布信任（安装器保存的发布根与高水位），维护页显示发布根指纹（L152）。
	// 返回 nil, nil 表示这台主机没有从发行包装过；nil 函数同样处理。
	ReleaseTrust func() (*release.Trust, error)
}

// RelayHit 是一台最近因中继限速被丢过包的节点：组网地址、这段时间累计丢弃的包数、最后一次丢弃的时刻（Unix 秒）。
type RelayHit struct {
	IP    netip.Addr
	Drops uint64
	Last  int64
}

// Server 是后台网站。
type Server struct {
	cfg  Config
	tpl  *template.Template
	mux  *http.ServeMux
	now  func() time.Time
	wait func(time.Duration)
	lim  *ratelimit.Limiter // 未登录来源的表单提交限速
}

// 表单大小上限。草稿正文上限 64 KiB（见 sync.ParseDraft），经表单编码后汉字约膨胀到三倍，所以草稿表单单独放宽。
const (
	formLimit      = 64 << 10
	draftFormLimit = 256 << 10
)

// 未登录来源提交登录表单的默认上限。
const (
	defaultPreLoginN      = 60
	defaultPreLoginWindow = 15 * time.Minute
)

// New 建立网站。
func New(cfg Config) (*Server, error) {
	if cfg.Auth == nil || cfg.Mail == nil || cfg.Net == nil || cfg.Enroll == nil || cfg.Origin == "" || cfg.Log == nil {
		return nil, errors.New("web: 配置不完整")
	}
	if cfg.Site == "" {
		cfg.Site = "qiao"
	}
	if cfg.PreLoginN <= 0 {
		cfg.PreLoginN = defaultPreLoginN
	}
	if cfg.PreLoginWindow <= 0 {
		cfg.PreLoginWindow = defaultPreLoginWindow
	}
	tpl, err := template.New("").Funcs(funcs).ParseFS(webassets.FS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, tpl: tpl, mux: http.NewServeMux(), now: time.Now, wait: time.Sleep, lim: ratelimit.New()}
	static, err := fs.Sub(webassets.FS, "static")
	if err != nil {
		return nil, err
	}
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	s.routesAuth()
	s.routesAccount()
	s.routesPages()
	return s, nil
}

var funcs = template.FuncMap{
	"ts": func(unix int64) string {
		if unix == 0 {
			return "—"
		}
		// 带时区名：网站没有脚本，时间是网关主机的时区，管理员不在同一时区时要看得出来。
		return time.Unix(unix, 0).Format("2006-01-02 15:04:05 MST")
	},
	"dur": func(sec uint64) string { return "最长 " + control.DurationText(time.Duration(sec)*time.Second) },
	"add": func(a, b int) int { return a + b },
}

// ServeHTTP 加上安全响应头后分发。
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	// 只允许本站资源；二维码以 data: 图片内联。没有脚本。
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	if len(r.URL.Path) < 8 || r.URL.Path[:8] != "/static/" {
		h.Set("Cache-Control", "no-store")
	} else {
		h.Set("Cache-Control", "private, max-age=300")
	}
	s.mux.ServeHTTP(w, r)
}

// ---------- 公共辅助 ----------

func source(r *http.Request) string {
	// 只取连接的对端地址；不信任 X-Forwarded-For 之类可由客户端伪造的头。
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limitKey 是限速用的来源键：IPv4 整个地址，IPv6 取 /64（一个终端能随意换 /64 内的地址）。
// 操作记录里仍记完整的对端地址（source）。
func limitKey(r *http.Request) string { return enroll.SourceKey(r.RemoteAddr) }

// preLimited 给没有登录身份的表单提交限速。它排在 Origin、防伪令牌的检查之前：
// 那两项不通过时会写一条“伪造请求”记录，不先限速，任何人都能无限地往库里写。
// 超限时已写出 429；这一次请求不写任何记录。
func (s *Server) preLimited(w http.ResponseWriter, r *http.Request) bool {
	if s.lim.Allow("pre/"+limitKey(r), ratelimit.Limit{N: s.cfg.PreLoginN, Window: s.cfg.PreLoginWindow}, s.now()) {
		return false
	}
	w.Header().Set("Retry-After", "60")
	s.message(w, r, http.StatusTooManyRequests, "请求太频繁", "这个网络地址短时间内提交了太多次登录请求，请过一会儿再试。已建立的组网连接不受影响。", "/login", "返回")
	return true
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if value == "" {
		c.MaxAge = -1
	} else if maxAge > 0 {
		c.MaxAge = int(maxAge / time.Second)
	}
	http.SetCookie(w, c)
}

func cookie(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

func newID() string { return auth.NewToken() }

// browser 返回登录前的浏览器标识；没有就发一个。
func (s *Server) browser(w http.ResponseWriter, r *http.Request) string {
	if b := cookie(r, cookiePre); len(b) >= 32 && len(b) <= 128 {
		return b
	}
	b := newID()
	s.setCookie(w, cookiePre, b, 24*time.Hour)
	return b
}

// preCSRF 是登录前表单的防伪令牌：由浏览器标识导出，别的站点读不到这个 cookie，也就算不出它。
func preCSRF(browser string) string {
	h := sha256.Sum256([]byte("qiao-pre-csrf:" + browser))
	return hex.EncodeToString(h[:16])
}

func same(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// post 校验一个非 GET 请求：Origin 必须是本站，表单里的令牌必须与 want 一致。
// 不通过时已写出 403，并留一条记录。
func (s *Server) post(w http.ResponseWriter, r *http.Request, want, actor string) bool {
	return s.postN(w, r, want, actor, formLimit)
}

// postN 同 post，表单大小上限由调用者给。
func (s *Server) postN(w http.ResponseWriter, r *http.Request, want, actor string, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			s.message(w, r, http.StatusRequestEntityTooLarge, "内容太长", "提交的内容超过了这个表单能接受的长度，没有保存。请用浏览器的后退键回到上一页，删减后再提交。", "/", "返回首页")
			return false
		}
		s.message(w, r, http.StatusBadRequest, "请求无效", "这个请求的内容读不出来，没有处理。请返回上一页重试。", "/", "返回")
		return false
	}
	reason := ""
	switch {
	case r.Header.Get("Origin") != s.cfg.Origin:
		reason = "origin"
	case !same(want, r.PostForm.Get("csrf")):
		reason = "csrf"
	}
	if reason == "" {
		return true
	}
	s.log(r, actor, "", "request.forged", r.URL.Path, "denied", reason)
	s.message(w, r, http.StatusForbidden, "请求被拒绝", "这个请求不是从本站页面发出的，或页面已过期。请返回后刷新再试。", "/", "返回")
	return false
}

func (s *Server) log(r *http.Request, actor, role, action, object, result, detail string) {
	if actor == "" {
		actor = "-"
	}
	if err := s.cfg.Auth.Log(r.Context(), auth.Op{Actor: actor, Role: role, Action: action, Object: object, Result: result, Detail: detail, Source: source(r)}); err != nil {
		s.cfg.Log.Warn("写操作记录失败", "error", err)
	}
}

// pad 把处理时间垫到下限。
func (s *Server) pad(start time.Time) {
	if d := s.cfg.MinResponse - s.now().Sub(start); d > 0 {
		s.wait(d)
	}
}

type navItem struct {
	Href, Text string
	On         bool
	Badge      int         // 这一页上等人处理的事项数；0 不显示
	BadgeText  string      // 角标的含义，给读屏软件与悬停提示
	roles      []auth.Role // 空：所有角色可见
}

var nav = []navItem{{Href: "/overview", Text: "总览"}, {Href: "/devices", Text: "设备"}, {Href: "/grants", Text: "授权"}, {Href: "/policy", Text: "访问策略"}, {Href: "/audit", Text: "审计"}, {Href: "/maintenance", Text: "维护"},
	{Href: "/accounts", Text: "账号管理", roles: []auth.Role{auth.RoleAdmin}}, {Href: "/account", Text: "账号安全"}}

// page 是所有模板共用的数据。
type page struct {
	Title, Site string
	Sess        *auth.Session
	RoleText    string
	CSRF        string
	Nav         []navItem
	Err         bool
	Flash       string
	D           any
}

func (s *Server) base(r *http.Request, title string, se *auth.Session, csrf string) page {
	p := page{Title: title, Site: s.cfg.Site, CSRF: csrf}
	if se != nil && se.Stage == auth.StageFull {
		p.Sess, p.RoleText, p.CSRF = se, auth.RoleText[se.Role], se.CSRF
		for _, n := range nav {
			if len(n.roles) > 0 && !has(n.roles, se.Role) {
				continue
			}
			n.On = r.URL.Path == n.Href || (len(r.URL.Path) > len(n.Href) && r.URL.Path[:len(n.Href)+1] == n.Href+"/")
			// 角标只是提示“这一页有事等人处理”，取不到就不显示，不影响页面。
			switch n.Href {
			case "/devices":
				// 待审批的入网申请与待撤销的退网设备；提示文字只写有的那几类。
				var what []string
				if es, err := s.cfg.Enroll.Pending(r.Context()); err == nil && len(es) > 0 {
					n.Badge += len(es)
					what = append(what, "待审批的入网申请")
				}
				if ls, err := s.cfg.Net.Leaves(r.Context()); err == nil && len(ls) > 0 {
					n.Badge += len(ls)
					what = append(what, "待撤销的退网设备")
				}
				n.BadgeText = strings.Join(what, "与")
			case "/policy":
				if ds, err := s.cfg.Net.Drafts(r.Context(), true, 200); err == nil {
					n.Badge, n.BadgeText = len(ds), "待签署的策略草稿"
				}
			}
			p.Nav = append(p.Nav, n)
		}
	}
	return p
}

func has(rs []auth.Role, r auth.Role) bool {
	for _, x := range rs {
		if x == r {
			return true
		}
	}
	return false
}

// render 先渲染到缓冲区：模板出错时不会发出半截页面。
func (s *Server) render(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := s.tpl.ExecuteTemplate(&buf, name, data); err != nil {
		s.cfg.Log.Error("渲染页面失败", "page", name, "error", err)
		http.Error(w, "页面出错", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func (s *Server) message(w http.ResponseWriter, r *http.Request, status int, title, msg, backHref, backText string) {
	s.render(w, status, "message", struct {
		page
		Message, BackHref, BackText string
	}{s.base(r, title, nil, ""), msg, backHref, backText})
}

func redirect(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// session 取当前请求的会话（任何阶段）；没有时返回 nil。
func (s *Server) session(r *http.Request) (*auth.Session, string) {
	tok := cookie(r, cookieSession)
	if tok == "" {
		return nil, ""
	}
	se, err := s.cfg.Auth.Session(r.Context(), tok)
	if err != nil {
		if !errors.Is(err, auth.ErrNoSession) {
			s.cfg.Log.Error("读取会话失败", "error", err)
		}
		return nil, ""
	}
	return se, tok
}

// authed 要求一个完整的管理会话，且角色在 roles 之内（roles 为空表示任何角色）。
// 不满足时已写出应答：未登录跳登录页，受限凭据跳动态码页，受限恢复会话跳恢复页，角色不符 403 并留痕（越权留痕）。
func (s *Server) authed(w http.ResponseWriter, r *http.Request, roles ...auth.Role) (*auth.Session, string, bool) {
	se, tok := s.session(r)
	switch {
	case se == nil:
		if r.Method == http.MethodGet {
			redirect(w, r, "/login")
		} else {
			s.message(w, r, http.StatusUnauthorized, "需要登录", "会话已失效，请重新登录。", "/login", "去登录")
		}
		return nil, "", false
	case se.Stage == auth.StageRecover:
		redirect(w, r, "/login/recover")
		return nil, "", false
	case se.Stage != auth.StageFull:
		redirect(w, r, "/login/totp")
		return nil, "", false
	case len(roles) > 0 && !has(roles, se.Role):
		s.log(r, se.Email, string(se.Role), "access.denied", r.Method+" "+r.URL.Path, "denied", "角色无此权限")
		s.render(w, http.StatusForbidden, "message", struct {
			page
			Message, BackHref, BackText string
		}{s.base(r, "没有权限", se, ""), "你的角色（" + auth.RoleText[se.Role] + "）不能做这个操作。这次尝试已记录。", "/overview", "返回总览"})
		return nil, "", false
	}
	return se, tok, true
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
func unb64(s string) string {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) > 254 {
		return ""
	}
	return string(b)
}

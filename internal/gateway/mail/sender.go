package mail

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"syscall"
	"time"
)

// 传输安全方式。
const (
	TLSStartTLS = "starttls" // 明文连接后升级（常见于 587 端口）；服务器不支持即失败，不降级
	TLSImplicit = "implicit" // 连接即 TLS（常见于 465 端口）
	TLSNone     = "none"     // 不加密。只用于开发期的本地测试接收器；此时不发送任何凭据
)

// Config 是 SMTP 服务器的配置。不含口令。
type Config struct {
	Addr       string `json:"addr"`                  // host:port
	TLS        string `json:"tls"`                   // starttls / implicit / none
	Username   string `json:"username,omitempty"`    // 空：不认证
	From       string `json:"from"`                  // 发件地址
	CAFile     string `json:"ca_file,omitempty"`     // 校验服务器证书用的 CA（PEM）；空则用系统信任库
	ServerName string `json:"server_name,omitempty"` // 证书上的名字；空则取 addr 的主机部分
	// Timeout 是一次投递（连接、TLS、认证与发信全程）的时限，如 "15s"；空则取 DefaultTimeout。
	// 超时按连不上处理：留在队列里重试，直到验证码过期（WEB-04、T18）。
	Timeout string `json:"timeout,omitempty"`
}

// DefaultTimeout 是一次投递的默认时限（docs/dev/10）。
const DefaultTimeout = 15 * time.Second

// timeout 给出配置的时限；空或不合法时取默认（Validate 已拒绝不合法的值）。
func (c *Config) timeout() time.Duration {
	if d, err := time.ParseDuration(c.Timeout); err == nil && d > 0 {
		return d
	}
	return DefaultTimeout
}

// Validate 检查配置。
func (c *Config) Validate() error {
	host, _, err := net.SplitHostPort(c.Addr)
	if err != nil || host == "" {
		return fmt.Errorf("mail: SMTP 地址须为 host:port")
	}
	switch c.TLS {
	case TLSStartTLS, TLSImplicit, TLSNone:
	default:
		return fmt.Errorf("mail: tls 须为 starttls、implicit 或 none")
	}
	if !validAddr(c.From) {
		return fmt.Errorf("mail: 发件地址不合法")
	}
	if c.TLS == TLSNone && c.Username != "" {
		return fmt.Errorf("mail: 不加密的连接上不发送凭据：请改用 starttls 或 implicit，或去掉用户名")
	}
	if c.Timeout != "" {
		if d, err := time.ParseDuration(c.Timeout); err != nil || d < time.Second || d > 5*time.Minute {
			return fmt.Errorf("mail: timeout 须为 1s 到 5m 之间的时长，如 15s")
		}
	}
	return nil
}

func validAddr(s string) bool {
	at := strings.LastIndexByte(s, '@')
	return at > 0 && at < len(s)-1 && len(s) <= 254 && !strings.ContainsAny(s, " \r\n\t<>,;:\"()[]\\") && strings.IndexByte(s, '@') == at
}

// Class 是投递失败的分类（WEB-04：安装诊断可区分连接、TLS、认证、排队或退信）。
type Class string

const (
	ClassConnect   Class = "connect"   // 连不上、超时、服务器不应答
	ClassTLS       Class = "tls"       // 不支持加密、证书校验失败、握手失败
	ClassAuth      Class = "auth"      // 认证失败
	ClassTemporary Class = "temporary" // 服务器暂时拒收（4xx）：留在队列里重试
	ClassRejected  Class = "rejected"  // 服务器永久拒收（5xx，退信）
	ClassExpired   Class = "expired"   // 在队列里等到过期，没有投递
)

// ClassText 是各分类给人看的说明。
var ClassText = map[Class]string{
	ClassConnect: "连不上 SMTP 服务器", ClassTLS: "TLS 失败（不支持加密或证书校验未通过）", ClassAuth: "SMTP 认证失败",
	ClassTemporary: "服务器暂时拒收，已排队重试", ClassRejected: "服务器拒收（退信）", ClassExpired: "排队超过有效期，未投递",
}

// Error 是一次投递失败。
type Error struct {
	Class     Class
	Temporary bool // 值得重试
	Err       error
}

func (e *Error) Error() string { return fmt.Sprintf("%s：%v", ClassText[e.Class], e.Err) }
func (e *Error) Unwrap() error { return e.Err }

// Sender 向配置的 SMTP 服务器投递邮件。
type Sender struct {
	cfg      Config
	password []byte
	roots    *x509.CertPool
	Timeout  time.Duration
}

// NewSender 建立投递器。password 可以为空（不认证）。
func NewSender(cfg Config, password []byte) (*Sender, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	s := &Sender{cfg: cfg, password: password, Timeout: cfg.timeout()}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("mail: 读不了 CA 文件：%w", err)
		}
		s.roots = x509.NewCertPool()
		if !s.roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("mail: CA 文件里没有可用的证书")
		}
	}
	return s, nil
}

func (s *Sender) String() string   { return "mail.Sender(" + s.cfg.Addr + ")" }
func (s *Sender) GoString() string { return s.String() }

func (s *Sender) tlsConfig() *tls.Config {
	name := s.cfg.ServerName
	if name == "" {
		name, _, _ = net.SplitHostPort(s.cfg.Addr)
	}
	return &tls.Config{ServerName: name, RootCAs: s.roots, MinVersion: tls.VersionTLS12}
}

// byCode 按 SMTP 应答码归类。
func byCode(err error, def Class) *Error {
	var te *textproto.Error
	if errors.As(err, &te) {
		if te.Code >= 500 {
			return &Error{Class: ClassRejected, Err: fmt.Errorf("服务器应答 %d", te.Code)}
		}
		if te.Code >= 400 {
			return &Error{Class: ClassTemporary, Temporary: true, Err: fmt.Errorf("服务器应答 %d", te.Code)}
		}
	}
	return &Error{Class: def, Temporary: def == ClassConnect, Err: errors.New(brief(err))}
}

// interrupted 报告一次失败是不是时限到了或连接断了（而不是服务器明确说了“不”）。
// 这类失败按连不上处理：邮件留在队列里重试（WEB-04、T18），不因为服务器卡了一下就把验证码邮件丢掉。
func interrupted(ctx context.Context, err error) bool {
	var ne net.Error
	return ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// tlsErr 给 TLS 握手阶段的失败分类：证书验不过、协议谈不拢是永久的（不降级、不重试）；握手途中超时或断线是临时的。
func tlsErr(ctx context.Context, err error) *Error {
	var ce *tls.CertificateVerificationError
	if !errors.As(err, &ce) && interrupted(ctx, err) {
		return &Error{Class: ClassConnect, Temporary: true, Err: errors.New(brief(err))}
	}
	return &Error{Class: ClassTLS, Err: errors.New(brief(err))}
}

// brief 去掉错误文字里可能带出的服务器横幅等长内容。
func brief(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// Send 投递一封已排好版的邮件。失败时返回 *Error。
func (s *Sender) Send(ctx context.Context, to string, msg []byte) error {
	if !validAddr(to) {
		return &Error{Class: ClassRejected, Err: errors.New("收件地址不合法")}
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", s.cfg.Addr)
	if err != nil {
		return &Error{Class: ClassConnect, Temporary: true, Err: errors.New(brief(err))}
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	host, _, _ := net.SplitHostPort(s.cfg.Addr)
	if s.cfg.TLS == TLSImplicit {
		tc := tls.Client(conn, s.tlsConfig())
		if err := tc.HandshakeContext(ctx); err != nil {
			return tlsErr(ctx, err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return byCode(err, ClassConnect)
	}
	defer c.Close()
	if err := c.Hello("qiao-gateway"); err != nil {
		return byCode(err, ClassConnect)
	}
	if s.cfg.TLS == TLSStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return &Error{Class: ClassTLS, Err: errors.New("服务器不支持 STARTTLS；不降级为明文")}
		}
		if err := c.StartTLS(s.tlsConfig()); err != nil {
			return tlsErr(ctx, err)
		}
	}
	if s.cfg.Username != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return &Error{Class: ClassAuth, Err: errors.New("服务器不接受认证")}
		}
		// PlainAuth 自己也拒绝在未加密的连接上发送口令。
		if err := c.Auth(smtp.PlainAuth("", s.cfg.Username, string(s.password), host)); err != nil {
			var te *textproto.Error
			switch {
			case interrupted(ctx, err):
				return &Error{Class: ClassConnect, Temporary: true, Err: errors.New(brief(err))}
			case errors.As(err, &te) && te.Code >= 400 && te.Code < 500:
				return &Error{Class: ClassTemporary, Temporary: true, Err: fmt.Errorf("服务器应答 %d", te.Code)}
			}
			return &Error{Class: ClassAuth, Err: errors.New(brief(err))}
		}
	}
	if err := c.Mail(s.cfg.From); err != nil {
		return byCode(err, ClassConnect)
	}
	if err := c.Rcpt(to); err != nil {
		return byCode(err, ClassConnect)
	}
	w, err := c.Data()
	if err != nil {
		return byCode(err, ClassConnect)
	}
	if _, err := w.Write(msg); err != nil {
		return &Error{Class: ClassConnect, Temporary: true, Err: errors.New(brief(err))}
	}
	if err := w.Close(); err != nil {
		return byCode(err, ClassConnect)
	}
	c.Quit()
	return nil
}

// Compose 排出一封纯文本邮件。只有收发件人、主题、日期与正文：没有图片、链接跟踪或多余的头（WEB-01）。
func Compose(from, to, subject, body string, now time.Time) []byte {
	var id [12]byte
	rand.Read(id[:])
	domain := from[strings.LastIndexByte(from, '@')+1:]
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n", from, to,
		mime.BEncoding.Encode("utf-8", subject), now.UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700"), hex.EncodeToString(id[:]), domain)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\nAuto-Submitted: auto-generated\r\n\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return []byte(b.String())
}

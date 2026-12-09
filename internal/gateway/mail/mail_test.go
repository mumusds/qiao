package mail

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/test/tools/smtpsink/sink"
)

var bg = context.Background()

// startSink 起一个本机测试接收器，返回地址与 CA 文件。
func startSink(t *testing.T, s *sink.Server) (addr, ca string) {
	t.Helper()
	dir := t.TempDir()
	s.Dir = filepath.Join(dir, "mail")
	cert, pem, err := sink.SelfSigned("127.0.0.1", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	s.Cert = &cert
	ca = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.Serve(ln)
	return ln.Addr().String(), ca
}

func classOf(t *testing.T, err error) (Class, bool) {
	t.Helper()
	var me *Error
	if !errors.As(err, &me) {
		t.Fatalf("不是分类错误: %v", err)
	}
	return me.Class, me.Temporary
}

func mailsIn(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(b))
	}
	return out
}

// WEB-04：TLS、认证成功；校验失败、认证失败、退信、临时失败、连不上各自分类。
func TestSendClasses(t *testing.T) {
	srv := &sink.Server{RequireTLS: true, User: "gw", Pass: "s3cret-pass", RejectRcpt: "bounce"}
	addr, ca := startSink(t, srv)
	msg := Compose("gw@qiao.test", "a@x.test", "【站点】验证码", "验证码：12345678\n", time.Unix(1_800_000_000, 0))
	mk := func(c Config, pw string) *Sender {
		t.Helper()
		c.Addr, c.From = addr, "gw@qiao.test"
		s, err := NewSender(c, []byte(pw))
		if err != nil {
			t.Fatal(err)
		}
		s.Timeout = 5 * time.Second
		return s
	}
	good := mk(Config{TLS: TLSStartTLS, Username: "gw", CAFile: ca}, "s3cret-pass")
	if err := good.Send(bg, "a@x.test", msg); err != nil {
		t.Fatalf("正常投递: %v", err)
	}
	got := mailsIn(t, srv.Dir)
	if len(got) != 1 || !strings.Contains(got[0], base64.StdEncoding.EncodeToString([]byte("验证码：12345678\n"))) {
		t.Fatalf("收到 %d 封: %q", len(got), got)
	}

	// 证书不被信任（没给 CA）：TLS 类，且不降级。
	if c, _ := classOf(t, mk(Config{TLS: TLSStartTLS, Username: "gw"}, "s3cret-pass").Send(bg, "a@x.test", msg)); c != ClassTLS {
		t.Errorf("证书不可信归为 %s", c)
	}
	// 名字不符。
	if c, _ := classOf(t, mk(Config{TLS: TLSStartTLS, Username: "gw", CAFile: ca, ServerName: "other.test"}, "s3cret-pass").Send(bg, "a@x.test", msg)); c != ClassTLS {
		t.Errorf("名字不符归为 %s", c)
	}
	// 口令错。错误文字里不带口令。
	err := mk(Config{TLS: TLSStartTLS, Username: "gw", CAFile: ca}, "wrong-pass-zzz").Send(bg, "a@x.test", msg)
	if c, tmp := classOf(t, err); c != ClassAuth || tmp {
		t.Errorf("口令错归为 %s 临时=%v", c, tmp)
	}
	if strings.Contains(err.Error(), "wrong-pass-zzz") {
		t.Error("错误文字带出了口令")
	}
	// 退信：永久失败。
	if c, tmp := classOf(t, good.Send(bg, "bounce@x.test", msg)); c != ClassRejected || tmp {
		t.Errorf("退信归为 %s 临时=%v", c, tmp)
	}
	// 临时失败。
	srv.TempFail.Store(1)
	if c, tmp := classOf(t, good.Send(bg, "a@x.test", msg)); c != ClassTemporary || !tmp {
		t.Errorf("451 归为 %s 临时=%v", c, tmp)
	}
	// 连不上。
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	s, _ := NewSender(Config{Addr: dead, TLS: TLSStartTLS, From: "gw@qiao.test"}, nil)
	if c, tmp := classOf(t, s.Send(bg, "a@x.test", msg)); c != ClassConnect || !tmp {
		t.Errorf("连不上归为 %s 临时=%v", c, tmp)
	}
	if len(mailsIn(t, srv.Dir)) != 1 {
		t.Errorf("失败的投递也被收下了")
	}
}

// 服务器不提供 STARTTLS 时不降级成明文。
func TestNoDowngrade(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	plain := &sink.Server{Dir: t.TempDir()} // 没有证书：不通告 STARTTLS
	go plain.Serve(ln)
	s, _ := NewSender(Config{Addr: ln.Addr().String(), TLS: TLSStartTLS, From: "gw@qiao.test"}, nil)
	if c, _ := classOf(t, s.Send(bg, "a@x.test", []byte("x"))); c != ClassTLS {
		t.Errorf("归为 %s", c)
	}
	if plain.Count() != 0 {
		t.Error("明文投出去了")
	}
}

func TestImplicitTLS(t *testing.T) {
	srv := &sink.Server{Implicit: true}
	addr, ca := startSink(t, srv)
	s, err := NewSender(Config{Addr: addr, TLS: TLSImplicit, From: "gw@qiao.test", CAFile: ca}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(bg, "a@x.test", Compose("gw@qiao.test", "a@x.test", "s", "b", time.Now())); err != nil {
		t.Fatal(err)
	}
	if srv.Count() != 1 {
		t.Errorf("收到 %d 封", srv.Count())
	}
}

func TestConfigValidate(t *testing.T) {
	ok := Config{Addr: "smtp.corp.test:587", TLS: TLSStartTLS, From: "gw@corp.test"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Config{
		"无端口":       {Addr: "smtp.corp.test", TLS: TLSStartTLS, From: "gw@corp.test"},
		"未知 TLS 模式": {Addr: "h:25", TLS: "opportunistic", From: "gw@corp.test"},
		"发件人注入":     {Addr: "h:25", TLS: TLSStartTLS, From: "gw@corp.test\r\nBcc: x@y.test"},
		"明文带凭据":     {Addr: "h:25", TLS: TLSNone, From: "gw@corp.test", Username: "u"},
	} {
		if c.Validate() == nil {
			t.Errorf("%s 被接受", name)
		}
	}
}

type qenv struct {
	db   *store.DB
	q    *Queue
	now  time.Time
	path string
}

func newQueueEnv(t *testing.T, sender *Sender) *qenv {
	t.Helper()
	e := &qenv{now: time.Unix(1_800_000_000, 0), path: filepath.Join(t.TempDir(), "gw.db")}
	ms := []store.Migration{{Version: 1, SQL: `create table _p1(x integer) strict`}, {Version: 2, SQL: `create table _p2(x integer) strict`}, {Version: 3, SQL: `create table _p3(x integer) strict`}, auth.Migration}
	db, err := store.Open(bg, e.path, ms)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	keys, _ := keystore.NewMaster(bytes.Repeat([]byte{9}, 32))
	e.db = db
	e.q = NewQueue(db, keys.Box("mail"), sender, func() time.Time { return e.now }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return e
}

func (e *qenv) put(t *testing.T, to, body string, ttl time.Duration) {
	t.Helper()
	if err := e.db.Update(bg, func(tx *sql.Tx) error { return e.q.Enqueue(tx, to, "主题", body, e.now.Add(ttl)) }); err != nil {
		t.Fatal(err)
	}
}

func (e *qenv) pending(t *testing.T) int {
	t.Helper()
	st, err := e.q.Status(bg)
	if err != nil {
		t.Fatal(err)
	}
	return st.Pending
}

// WEB-02、WEB-04：队列里的正文加密；送达即清；临时失败重试；过期不投；退信丢弃并记类别。
func TestQueue(t *testing.T) {
	srv := &sink.Server{RejectRcpt: "bounce"}
	addr, ca := startSink(t, srv)
	sender, err := NewSender(Config{Addr: addr, TLS: TLSStartTLS, From: "gw@qiao.test", CAFile: ca}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := newQueueEnv(t, sender)

	e.put(t, "a@x.test", "验证码：87654321", 5*time.Minute)
	for _, suf := range []string{"", "-wal"} {
		b, _ := os.ReadFile(e.path + suf)
		if bytes.Contains(b, []byte("87654321")) || bytes.Contains(b, []byte("a@x.test")) {
			t.Errorf("库文件%s里有明文正文或收件人", suf)
		}
	}
	if n, err := e.q.Flush(bg); err != nil || n != 1 {
		t.Fatalf("Flush: %d %v", n, err)
	}
	st, _ := e.q.Status(bg)
	if srv.Count() != 1 || st.Pending != 0 || !st.Healthy() || st.LastOKAt == 0 {
		t.Fatalf("送达后: 收 %d，状态 %+v", srv.Count(), st)
	}

	// 临时失败：留在队列，稍后重试成功。
	srv.TempFail.Store(1)
	e.put(t, "a@x.test", "b", 5*time.Minute)
	e.q.Flush(bg)
	st, _ = e.q.Status(bg)
	if st.Pending != 1 || st.Healthy() || Class(st.LastClass) != ClassTemporary {
		t.Fatalf("临时失败后: %+v", st)
	}
	if n, _ := e.q.Flush(bg); n != 0 {
		t.Errorf("没到重试时间就重试了")
	}
	e.now = e.now.Add(3 * time.Second)
	e.q.Flush(bg)
	st, _ = e.q.Status(bg)
	if st.Pending != 0 || !st.Healthy() || srv.Count() != 2 {
		t.Fatalf("重试后: %+v 收 %d", st, srv.Count())
	}

	// 退信：不重试，记为退信。
	e.put(t, "bounce@x.test", "b", 5*time.Minute)
	e.q.Flush(bg)
	st, _ = e.q.Status(bg)
	if st.Pending != 0 || Class(st.LastClass) != ClassRejected || st.Healthy() {
		t.Fatalf("退信后: %+v", st)
	}
	if strings.Contains(st.LastError, "bounce@x.test") {
		t.Error("状态里带出了收件人")
	}
}

// WEB-04：SMTP 不可达期间积压的验证码，恢复后已过期的不再投递。
func TestQueueDropsExpired(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()
	down, _ := NewSender(Config{Addr: dead, TLS: TLSNone, From: "gw@qiao.test"}, nil)
	down.Timeout = 2 * time.Second
	e := newQueueEnv(t, down)
	e.put(t, "a@x.test", "old", 5*time.Minute)
	e.q.Flush(bg)
	st, _ := e.q.Status(bg)
	if st.Pending != 1 || Class(st.LastClass) != ClassConnect {
		t.Fatalf("不可达时: %+v", st)
	}

	srv := &sink.Server{}
	addr, _ := startSink(t, srv)
	up, _ := NewSender(Config{Addr: addr, TLS: TLSNone, From: "gw@qiao.test"}, nil)
	e.q.sender = up
	e.now = e.now.Add(6 * time.Minute)
	e.q.Flush(bg)
	st, _ = e.q.Status(bg)
	if srv.Count() != 0 || st.Pending != 0 || Class(st.LastClass) != ClassExpired {
		t.Fatalf("恢复后投了过期邮件: 收 %d，%+v", srv.Count(), st)
	}
}

// 没有配置 SMTP 时入队不报错，邮件到期清掉。
func TestQueueWithoutSender(t *testing.T) {
	e := newQueueEnv(t, nil)
	e.put(t, "a@x.test", "x", time.Minute)
	if _, err := e.q.Flush(bg); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.q.Status(bg); st.Configured || st.Pending != 1 {
		t.Fatalf("%+v", st)
	}
	e.now = e.now.Add(2 * time.Minute)
	e.q.Flush(bg)
	if e.pending(t) != 0 {
		t.Error("过期邮件没清")
	}
}

// T18：投递时限可配置。服务器慢但在时限内：送达；超过时限：按连不上归类、值得重试。
func TestConfigTimeout(t *testing.T) {
	base := Config{Addr: "127.0.0.1:25", TLS: TLSNone, From: "gw@qiao.test"}
	for _, v := range []string{"0s", "500ms", "abc", "10m", "-1s"} {
		c := base
		c.Timeout = v
		if c.Validate() == nil {
			t.Errorf("timeout %q 应被拒绝", v)
		}
	}
	if s, err := NewSender(base, nil); err != nil || s.Timeout != DefaultTimeout {
		t.Fatalf("默认时限 %v（%v）", s.Timeout, err)
	}

	srv := &sink.Server{}
	srv.Delay.Store(int64(1500 * time.Millisecond))
	addr, _ := startSink(t, srv)
	msg := Compose("gw@qiao.test", "a@x.test", "【站点】验证码", "验证码：12345678\n", time.Unix(1_800_000_000, 0))
	send := func(timeout string) error {
		c := Config{Addr: addr, TLS: TLSNone, From: "gw@qiao.test", Timeout: timeout}
		s, err := NewSender(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		return s.Send(bg, "a@x.test", msg)
	}
	if err := send("5s"); err != nil {
		t.Fatalf("慢但在时限内：%v", err)
	}
	c, temp := classOf(t, send("1s"))
	if c != ClassConnect || !temp {
		t.Fatalf("超时归为 %s（重试 %v）", c, temp)
	}
	if n := len(mailsIn(t, srv.Dir)); n != 1 {
		t.Fatalf("收到 %d 封，预期 1", n)
	}
}

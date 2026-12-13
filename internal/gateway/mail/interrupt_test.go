package mail

import (
	"bufio"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/test/tools/smtpsink/sink"
)

// fakeSMTP 起一个只会说开场白的服务器：EHLO 之后按 at 指定的阶段卡住（hang）或断开连接。
func fakeSMTP(t *testing.T, implicit bool, at string, hang bool) (addr, ca string) {
	t.Helper()
	cert, pem, err := sink.SelfSigned("127.0.0.1", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	ca = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); ln.Close() })
	stop := func(c net.Conn) {
		if hang {
			<-done
		}
		c.Close()
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				if implicit {
					if at == "tls" {
						stop(c)
						return
					}
					tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
					if tc.Handshake() != nil {
						c.Close()
						return
					}
					c = tc
				}
				r := bufio.NewReader(c)
				c.Write([]byte("220 fake ESMTP\r\n"))
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						c.Close()
						return
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "EHLO"):
						c.Write([]byte("250-fake\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n"))
					case cmd == "STARTTLS":
						c.Write([]byte("220 go ahead\r\n"))
						stop(c)
						return
					case strings.HasPrefix(cmd, "AUTH"):
						stop(c)
						return
					default:
						c.Write([]byte("250 ok\r\n"))
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), ca
}

// WEB-04、T18：TLS 握手或认证途中服务器卡到时限、或连接断了，按连不上处理（临时失败，留在队列里重试），
// 不当成证书或口令的问题把验证码邮件丢掉。
func TestInterruptedHandshakeAndAuthAreTemporary(t *testing.T) {
	msg := Compose("gw@qiao.test", "a@x.test", "验证码", "12345678\n", time.Unix(1_800_000_000, 0))
	for _, tc := range []struct {
		name     string
		implicit bool
		at       string
		hang     bool
	}{
		{"STARTTLS 握手时断开", false, "tls", false},
		{"STARTTLS 握手卡到时限", false, "tls", true},
		{"隐式 TLS 握手时断开", true, "tls", false},
		{"隐式 TLS 握手卡到时限", true, "tls", true},
		{"认证时断开", true, "auth", false},
		{"认证卡到时限", true, "auth", true},
	} {
		addr, ca := fakeSMTP(t, tc.implicit, tc.at, tc.hang)
		mode := TLSStartTLS
		if tc.implicit {
			mode = TLSImplicit
		}
		s, err := NewSender(Config{Addr: addr, TLS: mode, From: "gw@qiao.test", Username: "gw", CAFile: ca}, []byte("s3cret-pass"))
		if err != nil {
			t.Fatal(err)
		}
		s.Timeout = 400 * time.Millisecond
		if c, tmp := classOf(t, s.Send(bg, "a@x.test", msg)); c != ClassConnect || !tmp {
			t.Errorf("%s：归为 %s 临时=%v，预期 %s 临时", tc.name, c, tmp, ClassConnect)
		}
	}
}

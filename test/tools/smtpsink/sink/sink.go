// Package sink 是开发期用的测试邮件接收器：接受发来的邮件并按序存成文件，不转发。
// 可选 STARTTLS / 隐式 TLS（自签证书）、AUTH PLAIN、按收件人退信、前若干封暂时拒收、延迟应答。不得用于生产。
package sink

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Server 是一个测试接收器。
type Server struct {
	Dir        string           // 邮件存放目录
	Cert       *tls.Certificate // 非 nil：支持 STARTTLS
	Implicit   bool             // 连接即 TLS（须有 Cert）
	RequireTLS bool             // 未加密时拒绝 MAIL
	User, Pass string           // 非空：MAIL 之前必须 AUTH PLAIN 通过
	RejectRcpt string           // 收件地址含此串时 550
	TempFail   atomic.Int64     // 前 N 次 DATA 应答 451
	Delay      atomic.Int64     // 每个连接先等这么多纳秒再打招呼：模拟慢的或卡住的服务器（T18）
	seq        atomic.Int64
}

// SelfSigned 生成一张给 hosts 用的自签证书，返回证书与其 PEM（客户端当作 CA 使用）。
func SelfSigned(hosts ...string) (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "smtpsink.qiao.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// Serve 在 ln 上接受连接，直到 ln 关闭。
func (s *Server) Serve(ln net.Listener) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	// 接着目录里已有的编号往下写：收信桩重启（模拟 SMTP 故障与恢复）后不覆盖先前收到的邮件。
	if old, _ := filepath.Glob(filepath.Join(s.Dir, "*.eml")); len(old) > 0 {
		for _, p := range old {
			var n int64
			if _, err := fmt.Sscanf(filepath.Base(p), "%d.eml", &n); err == nil && n > s.seq.Load() {
				s.seq.Store(n)
			}
		}
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

// Count 返回已存下的邮件数。
func (s *Server) Count() int { return int(s.seq.Load()) }

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	if d := time.Duration(s.Delay.Load()); d > 0 {
		time.Sleep(d)
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	secure := false
	if s.Implicit && s.Cert != nil {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*s.Cert}})
		if tc.Handshake() != nil {
			return
		}
		c, secure = tc, true
	}
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	say := func(lines ...string) {
		for _, l := range lines {
			w.WriteString(l + "\r\n")
		}
		w.Flush()
	}
	say("220 smtpsink.qiao.test ESMTP")
	var from string
	var rcpt []string
	authed := s.User == ""
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			ext := []string{"250-smtpsink.qiao.test"}
			if s.Cert != nil && !secure {
				ext = append(ext, "250-STARTTLS")
			}
			if s.User != "" {
				ext = append(ext, "250-AUTH PLAIN")
			}
			say(append(ext, "250 8BITMIME")...)
		case strings.HasPrefix(cmd, "HELO"):
			say("250 smtpsink.qiao.test")
		case cmd == "STARTTLS":
			if s.Cert == nil || secure {
				say("502 not available")
				continue
			}
			say("220 go ahead")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*s.Cert}})
			if tc.Handshake() != nil {
				return
			}
			c, secure = tc, true
			r, w = bufio.NewReader(c), bufio.NewWriter(c)
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			arg := strings.TrimSpace(line[len("AUTH PLAIN"):])
			if arg == "" {
				say("334 ")
				arg, _ = r.ReadString('\n')
				arg = strings.TrimSpace(arg)
			}
			raw, _ := base64.StdEncoding.DecodeString(arg)
			parts := strings.Split(string(raw), "\x00")
			if !secure || s.User == "" || len(parts) != 3 || parts[1] != s.User || parts[2] != s.Pass {
				say("535 5.7.8 authentication failed")
				continue
			}
			authed = true
			say("235 ok")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			if s.RequireTLS && !secure {
				say("530 5.7.0 must issue STARTTLS first")
				continue
			}
			if !authed {
				say("530 5.7.0 authentication required")
				continue
			}
			from = strings.TrimSpace(line[len("MAIL FROM:"):])
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			to := strings.TrimSpace(line[len("RCPT TO:"):])
			if s.RejectRcpt != "" && strings.Contains(to, s.RejectRcpt) {
				say("550 5.1.1 no such user")
				continue
			}
			rcpt = append(rcpt, to)
			say("250 ok")
		case cmd == "DATA":
			if len(rcpt) == 0 {
				say("503 need RCPT")
				continue
			}
			say("354 go ahead")
			var body strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				body.WriteString(strings.TrimPrefix(l, "."))
			}
			if s.TempFail.Load() > 0 {
				s.TempFail.Add(-1)
				say("451 4.3.0 try again later")
				from, rcpt = "", nil
				continue
			}
			name := filepath.Join(s.Dir, fmt.Sprintf("%04d.eml", s.seq.Add(1)))
			content := fmt.Sprintf("X-Envelope-From: %s\r\nX-Envelope-To: %s\r\nX-Sink-TLS: %v\r\n%s", from, strings.Join(rcpt, ","), secure, body.String())
			if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
				say("451 cannot store")
				return
			}
			from, rcpt = "", nil
			say("250 stored")
		case cmd == "RSET":
			from, rcpt = "", nil
			say("250 ok")
		case cmd == "NOOP":
			say("250 ok")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("502 not implemented")
		}
	}
}

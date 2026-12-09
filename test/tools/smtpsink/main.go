// smtpsink 是实验网节点 S 上的测试邮件接收器：接受发来的邮件并按序存成文件，不转发。
// 仅用于开发期验证“验证码邮件确实发出、内容不含多余信息”以及 TLS、认证、退信、暂时拒收各类情形。不得用于生产。
//
// 用法: smtpsink [选项] <监听地址:端口> <存放目录>
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"github.com/mumusds/qiao/test/tools/smtpsink/sink"
)

func main() {
	tlsHosts := flag.String("tls", "", "启用 STARTTLS：证书上的主机名或地址，逗号分隔")
	caOut := flag.String("ca-out", "", "把自签证书（PEM）写到这个文件，供客户端校验")
	implicit := flag.Bool("implicit", false, "连接即 TLS（须同时给 --tls）")
	requireTLS := flag.Bool("require-tls", false, "未加密时拒收")
	auth := flag.String("auth", "", "要求 AUTH PLAIN：用户名:口令（仅测试）")
	reject := flag.String("reject-rcpt", "", "收件地址含此串时退信（550）")
	tempFail := flag.Int64("temp-fail", 0, "前 N 封暂时拒收（451）")
	delay := flag.Duration("delay", 0, "每个连接先等这么久再打招呼（模拟慢的或卡住的服务器）")
	flag.Parse()
	if flag.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "用法: smtpsink [选项] <监听地址:端口> <存放目录>")
		os.Exit(2)
	}
	s := &sink.Server{Dir: flag.Arg(1), Implicit: *implicit, RequireTLS: *requireTLS, RejectRcpt: *reject}
	s.TempFail.Store(*tempFail)
	s.Delay.Store(int64(*delay))
	if *auth != "" {
		s.User, s.Pass, _ = strings.Cut(*auth, ":")
	}
	if *tlsHosts != "" {
		// 给了 --ca-out 且上次留下了证书与私钥时沿用：重启接收器不该让客户端手里的 CA 失效。
		keyFile := *caOut + ".key"
		if cert, err := tls.LoadX509KeyPair(*caOut, keyFile); *caOut != "" && err == nil {
			s.Cert = &cert
		} else {
			cert, certPEM, err := sink.SelfSigned(strings.Split(*tlsHosts, ",")...)
			if err != nil {
				log.Fatal(err)
			}
			s.Cert = &cert
			if *caOut != "" {
				der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
				if err != nil {
					log.Fatal(err)
				}
				if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
					log.Fatal(err)
				}
				if err := os.WriteFile(*caOut, certPEM, 0o644); err != nil {
					log.Fatal(err)
				}
			}
		}
	}
	ln, err := net.Listen("tcp", flag.Arg(0))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("READY")
	log.Fatal(s.Serve(ln))
}

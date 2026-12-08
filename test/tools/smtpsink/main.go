// smtpsink 是实验网节点 S 上的测试邮件接收器：接受任何发来的邮件并按序存成文件，不转发。
// 仅用于开发期验证“验证码邮件确实发出、内容不含多余信息”。不支持 TLS 与认证，不得用于生产。
package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

var seq atomic.Int64

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "用法: smtpsink <监听地址:端口> <存放目录>")
		os.Exit(2)
	}
	if err := os.MkdirAll(os.Args[2], 0o700); err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("READY")
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(c, os.Args[2])
	}
}

func serve(c net.Conn, dir string) {
	defer c.Close()
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	say := func(s string) { w.WriteString(s + "\r\n"); w.Flush() }
	say("220 smtpsink.qiao.test ESMTP")
	var from string
	var rcpt []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 smtpsink.qiao.test")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			from = strings.TrimSpace(line[len("MAIL FROM:"):])
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			rcpt = append(rcpt, strings.TrimSpace(line[len("RCPT TO:"):]))
			say("250 ok")
		case cmd == "DATA":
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
			name := filepath.Join(dir, fmt.Sprintf("%04d.eml", seq.Add(1)))
			content := fmt.Sprintf("X-Envelope-From: %s\r\nX-Envelope-To: %s\r\n%s", from, strings.Join(rcpt, ","), body.String())
			if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
				say("451 cannot store")
				return
			}
			from, rcpt = "", nil
			say("250 stored")
		case cmd == "RSET":
			from, rcpt = "", nil
			say("250 ok")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("502 not implemented")
		}
	}
}

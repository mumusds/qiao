// smtpsend 用标准库 net/smtp 发一封测试邮件，验证网关所在节点到自管 SMTP 的发送路径。
package main

import (
	"fmt"
	"net/smtp"
	"os"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "用法: smtpsend <服务器:端口> <发件人> <收件人> <正文>")
		os.Exit(2)
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: qiao test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", os.Args[2], os.Args[3], os.Args[4])
	if err := smtp.SendMail(os.Args[1], nil, os.Args[2], []string{os.Args[3]}, []byte(msg)); err != nil {
		fmt.Fprintln(os.Stderr, "发送失败:", err)
		os.Exit(1)
	}
	fmt.Println("SENT")
}

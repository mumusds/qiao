//go:build qiaofault

package main

import (
	"os"
	"syscall"
)

// 中断注入（T31，dev/08“在写入决定 / 应用规则 / 签发回执三处注入崩溃”）。只在 -tags qiaofault 的实验构建里有；
// make build 检查正式构建不带这个标签。
//
// 环境变量 QIAO_FAULT 等于某个点名时，进程走到该点立即用 SIGKILL 杀死自己：不跑任何清理，等同崩溃。
// 实验脚本重启时不带这个变量，所以同一个点不会在重启后再次触发。
func faultPoint(name string) {
	if want := os.Getenv("QIAO_FAULT"); want != "" && want == name {
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {} // 等信号送达
	}
}

const faultBuild = true

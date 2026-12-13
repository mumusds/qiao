package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// 以子进程重跑测试程序自身，走真正的 main：退出码与输出流只有这样才看得到。
func TestMain(m *testing.M) {
	if os.Getenv("QIAO_GATEWAY_TEST_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runMain(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "QIAO_GATEWAY_TEST_MAIN=1")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		code = ee.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	return code, out.String(), errb.String()
}

// 命令行约定（OPS-02）：显式求助写标准输出、退出 0；参数错误写标准错误、退出 2，并先说错在哪。
func TestCommandLineConventions(t *testing.T) {
	dir := t.TempDir() // 空目录：任何真去打开网关的命令都会以 1 失败，借此确认下面几种情形没有走到那一步
	for _, help := range []string{"help", "--help", "-h"} {
		code, out, errOut := runMain(t, help)
		if code != 0 || !strings.Contains(out, "用法：qiao-gateway <命令>") || errOut != "" {
			t.Errorf("%s：退出码 %d，stdout %q，stderr %q", help, code, out, errOut)
		}
	}
	if code, out, errOut := runMain(t); code != 2 || out != "" || !strings.Contains(errOut, "用法：") {
		t.Errorf("不带命令：%d %q %q", code, out, errOut)
	}
	code, _, errOut := runMain(t, "sevre")
	if code != 2 || !strings.HasPrefix(errOut, `qiao-gateway：未知命令 "sevre"`) || strings.Count(errOut, "\n") != 1 {
		t.Errorf("未知命令：%d %q", code, errOut)
	}
	for _, help := range []string{"-h", "--help", "help"} {
		code, out, errOut := runMain(t, "account", "--dir", dir, help)
		if code != 0 || !strings.Contains(out, "account <add|list|disable|enable|role|recover>") || errOut != "" {
			t.Errorf("account %s：退出码 %d，stdout %q，stderr %q", help, code, out, errOut)
		}
	}
	for name, args := range map[string][]string{
		"account 不带子命令":    {"account", "--dir", dir},
		"account 子命令写错":    {"account", "--dir", dir, "delete"},
		"backup 缺 --out":   {"backup", "--dir", dir},
		"restore 缺 --from": {"restore", "--dir", dir},
		"invite 缺 --out":   {"invite", "--dir", dir},
	} {
		if code, out, errOut := runMain(t, args...); code != 2 || out != "" || !strings.HasPrefix(errOut, "qiao-gateway：") {
			t.Errorf("%s：退出码 %d，stdout %q，stderr %q", name, code, out, errOut)
		}
	}
	// 对照：参数齐全但网关没装，是运行失败（1），不是参数错误。
	if code, _, _ := runMain(t, "account", "--dir", dir, "list"); code != 1 {
		t.Errorf("没装网关时 account list 应以 1 退出，实际 %d", code)
	}
}

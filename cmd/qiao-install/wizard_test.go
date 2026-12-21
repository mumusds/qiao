package main

import (
	"bufio"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// 三种给参数的方式落到同一组选项上（OPS-01、规格 L224；T20）。

func scripted(dir, kind string, lines ...string) (*wizard, *strings.Builder) {
	out := &strings.Builder{}
	r := bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	w := &wizard{dir: dir, kind: kind, in: r, out: out,
		hidden: func(string) ([]byte, error) {
			s, err := r.ReadString('\n')
			if err != nil {
				return nil, errWizardEOF
			}
			return []byte(strings.TrimSpace(s)), nil
		},
		preflight: func(netip.Prefix, string) error { return nil },
		hostname:  func() (string, error) { return "test-host", nil }}
	return w, out
}

func secretFile(t *testing.T, dir, name, value string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "install.yml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGatewayThreeWays(t *testing.T) {
	g1, _, _, t1, _, _ := trusts(t)
	base := t.TempDir()
	dir := filepath.Join(base, "g")
	unlock := secretFile(t, base, "unlock", "unlock-secret-for-tests")
	pw := secretFile(t, base, "smtp-pw", "pw-value-for-tests")
	rec := filepath.Join(base, "recovery.txt")
	fp := t1.Fingerprint()

	args := []string{"--dir", dir, "--trust", g1, "--trust-fingerprint", fp,
		"--public-url", "https://203.0.113.5:8443", "--listen", ":8443", "--tunnel-listen", "0.0.0.0:4242", "--tunnel-public", "203.0.113.5:4242",
		"--web-listen", ":9443", "--web-url", "https://203.0.113.5:9443", "--admin-email", "ops@corp.example",
		"--smtp-addr", "mail.corp.example:587", "--smtp-tls", "starttls", "--smtp-from", "qiao@corp.example",
		"--smtp-username", "qiao", "--smtp-password-file", pw, "--recovery-out", rec, "--unlock-file", unlock}
	a := newGatewayFlags()
	if err := a.fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	want := flagValues(a.fs)

	// 参数文件：键与选项名一一对应；--dir 留在命令行上。
	c := newGatewayFlags()
	cfgPath := writeConfig(t, "# 网关无人值守安装\ntrust: "+g1+"\ntrust-fingerprint: \""+fp+"\"\npublic-url: https://203.0.113.5:8443\nlisten: \":8443\"\n"+
		"tunnel-listen: 0.0.0.0:4242\ntunnel-public: 203.0.113.5:4242\nweb-listen: \":9443\"\nweb-url: https://203.0.113.5:9443\n"+
		"admin-email: ops@corp.example\nsmtp-addr: mail.corp.example:587\nsmtp-tls: starttls\nsmtp-from: qiao@corp.example\n"+
		"smtp-username: qiao\nsmtp-password-file: "+pw+"\nrecovery-out: "+rec+"\nunlock-file: "+unlock+"\n")
	if err := c.fs.Parse([]string{"--dir", dir, "--config", cfgPath}); err != nil {
		t.Fatal(err)
	}
	if err := applyConfig(c.fs, cfgPath); err != nil {
		t.Fatal(err)
	}
	got := flagValues(c.fs)
	delete(got, "config")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("参数文件与命令行不同：\n%v\n%v", got, want)
	}

	// 向导：同样的回答，回车接受默认值。
	answers := []string{g1, "wrong-fingerprint", fp, "http://203.0.113.5:8443", "https://203.0.113.5:8443", "", "", "", "",
		"", "", "", "", "not-an-email", "ops@corp.example", "mail.corp.example:587", "", "qiao@corp.example", "qiao", pw, "", rec,
		"1", unlock, "yes"}
	w := newGatewayFlags()
	w.fs.Parse([]string{"--dir", dir})
	wz, out := scripted(dir, "gateway", answers...)
	if err := wz.gateway(w); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := flagValues(w.fs); !reflect.DeepEqual(got, want) {
		t.Fatalf("向导与命令行不同：\n%v\n%v\n%s", got, want, out)
	}
	for _, s := range []string{"与文件的指纹不符", "须写成 https://", "须是一个邮箱地址", "指纹核对通过", "即将执行，等价于：", "qiao-install gateway --admin-email ops@corp.example",
		"SMTP 口令"} {
		if s == "SMTP 口令" {
			if strings.Contains(out.String(), "执行时在终端上隐藏输入，不出现在命令里") {
				t.Fatal("给了口令文件时不该提示隐藏输入")
			}
			continue
		}
		if !strings.Contains(out.String(), s) {
			t.Errorf("向导输出缺少 %q\n%s", s, out)
		}
	}
	// 进度文件不含秘密，只有路径与选择。
	data, err := os.ReadFile(filepath.Join(dir, fileProgress))
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(dir, fileProgress)); st.Mode().Perm() != 0o600 {
		t.Fatalf("进度文件权限 %v", st.Mode().Perm())
	}
	for _, s := range []string{"unlock-secret-for-tests", "pw-value-for-tests"} {
		if strings.Contains(string(data), s) {
			t.Fatalf("进度文件里有秘密 %q", s)
		}
	}
	wz.finish()
	if _, err := os.Stat(filepath.Join(dir, fileProgress)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("做完后进度文件应删掉")
	}
}

func TestGatewayWizardResume(t *testing.T) {
	g1, _, _, t1, _, _ := trusts(t)
	base := t.TempDir()
	dir := filepath.Join(base, "g")
	unlock := secretFile(t, base, "unlock", "unlock-secret-for-tests")
	fp := t1.Fingerprint()
	first := []string{g1, fp, "https://gw.corp.example:8443"}
	rest := []string{"", "", "", "n", "n", "2", "yes"}

	w := newGatewayFlags()
	w.fs.Parse([]string{"--dir", dir})
	wz, _ := scripted(dir, "gateway", first...)
	if err := wz.gateway(w); !errors.Is(err, errWizardEOF) {
		t.Fatalf("输入断了应中断：%v", err)
	}

	// 再运行：续上，已答的三项不再问。
	w2 := newGatewayFlags()
	w2.fs.Parse([]string{"--dir", dir})
	wz2, out := scripted(dir, "gateway", append([]string{""}, rest...)...)
	if err := wz2.gateway(w2); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "上次的向导没有走完（已回答 3 项）") || strings.Count(out.String(), "（上次的回答）") != 3 {
		t.Fatalf("续上时应列出上次的三项回答：\n%s", out)
	}
	want := map[string]string{"dir": dir, "trust": g1, "trust-fingerprint": fp, "public-url": "https://gw.corp.example:8443", "listen": ":8443",
		"tunnel-listen": "0.0.0.0:4242", "tunnel-public": "gw.corp.example:4242", "no-relay": "true", "unlock-local": "true"}
	if got := flagValues(w2.fs); !reflect.DeepEqual(got, want) {
		t.Fatalf("续上后的选项：\n%v\n%v", got, want)
	}
	_ = unlock

	// 不确认：不执行，回答留着，下次从确认这一步继续。
	w3 := newGatewayFlags()
	w3.fs.Parse([]string{"--dir", dir})
	wz3, _ := scripted(dir, "gateway", "", "no")
	if err := wz3.gateway(w3); !errors.Is(err, errDeclined) {
		t.Fatalf("没有输入 yes 应不执行：%v", err)
	}
	// 从头开始：清掉进度。
	w4 := newGatewayFlags()
	w4.fs.Parse([]string{"--dir", dir})
	wz4, _ := scripted(dir, "gateway", "n")
	if err := wz4.gateway(w4); !errors.Is(err, errWizardEOF) {
		t.Fatalf("从头开始后应重新提问：%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, fileProgress)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("选从头开始应删掉进度文件")
	}
}

func TestGatewayWizardNoTrust(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "g")
	var checked []netip.Prefix
	w := newGatewayFlags()
	w.fs.Parse([]string{"--dir", dir})
	wz, out := scripted(dir, "gateway", "", "10.66.8.1/24", "8.8.8.0/24", "10.66.8.0/24")
	wz.preflight = func(p netip.Prefix, _ string) error { checked = append(checked, p); return nil }
	if err := wz.gateway(w); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := flagValues(w.fs); !reflect.DeepEqual(got, map[string]string{"dir": dir, "network-cidr": "10.66.8.0/24"}) {
		t.Fatalf("只应给出网段：%v", got)
	}
	if len(checked) != 1 || checked[0].String() != "10.66.8.0/24" {
		t.Fatalf("合法网段应过本机预检：%v", checked)
	}
	for _, s := range []string{"主机位", "RFC 1918"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("不合法的网段应说明问题（%s）：\n%s", s, out)
		}
	}
	// 进度里记住网段，不记住“还没有信任根”。
	wz2, _ := scripted(dir, "gateway")
	if err := wz2.start("t"); err != nil && !errors.Is(err, errWizardEOF) {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, fileProgress))
	if !strings.Contains(string(data), `"network-cidr": "10.66.8.0/24"`) || strings.Contains(string(data), `"trust"`) {
		t.Fatalf("进度：%s", data)
	}
	// 带回来的信任根是另一个网段：指纹核对之后立即指出，不往下问。
	g1, _, _, t1, _, _ := trusts(t)
	w3 := newGatewayFlags()
	w3.fs.Parse([]string{"--dir", dir})
	wz3, out3 := scripted(dir, "gateway", "", g1, t1.Fingerprint())
	var ee *exitError
	if err := wz3.gateway(w3); !errors.As(err, &ee) || ee.code != 2 || !strings.Contains(err.Error(), "信任根里的组网网段是 10.77.0.0/24，不是先前选的 10.66.8.0/24") {
		t.Fatalf("网段不符：%v\n%s", err, out3)
	}
}

func TestClientThreeWays(t *testing.T) {
	_, _, _, t1, _, _ := trusts(t)
	base := t.TempDir()
	dir := filepath.Join(base, "c")
	boot := bootstrapFile(t, base, t1)
	fp := t1.Fingerprint()
	invite := secretFile(t, base, "invite", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
	unlock := secretFile(t, base, "unlock", "unlock-secret-for-tests")

	args := []string{"--dir", dir, "--bootstrap", boot, "--trust-fingerprint", fp, "--invite-file", invite, "--name", "开发机",
		"--unlock-file", unlock, "--ui", "cli", "--operator", "root"}
	a := newClientFlags()
	a.fs.Parse(args)
	want := flagValues(a.fs)

	c := newClientFlags()
	cfgPath := writeConfig(t, `{"bootstrap": "`+boot+`", "trust-fingerprint": "`+fp+`", "invite-file": "`+invite+`", "name": "开发机", "unlock-file": "`+unlock+`", "ui": "cli", "operator": "root"}`)
	c.fs.Parse([]string{"--dir", dir, "--config", cfgPath})
	if err := applyConfig(c.fs, cfgPath); err != nil {
		t.Fatal(err)
	}
	got := flagValues(c.fs)
	delete(got, "config")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("参数文件（JSON）与命令行不同：\n%v\n%v", got, want)
	}

	w := newClientFlags()
	w.fs.Parse([]string{"--dir", dir})
	wz, out := scripted(dir, "client", boot, fp, invite, "开发机", "1", unlock, "2", "nobody-such-user", "root", "", "yes")
	if err := wz.client(w); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := flagValues(w.fs); !reflect.DeepEqual(got, want) {
		t.Fatalf("向导与命令行不同：\n%v\n%v\n%s", got, want, out)
	}
	if !strings.Contains(out.String(), "本机没有账户 nobody-such-user") {
		t.Fatalf("不存在的账户应重问：\n%s", out)
	}

	// 邀请码在终端上隐藏输入：只在内存里，不进进度、不进命令。
	dir2 := filepath.Join(base, "c2")
	w2 := newClientFlags()
	w2.fs.Parse([]string{"--dir", dir2})
	wz2, out2 := scripted(dir2, "client", boot, fp, "", "SECRETINVITE234567ABCDEFGHIJKLMN", "", "2", "", "", "y", "yes")
	if err := wz2.client(w2); err != nil {
		t.Fatalf("%v\n%s", err, out2)
	}
	if w2.invite != "SECRETINVITE234567ABCDEFGHIJKLMN" || w2.fs.Lookup("invite-file").Value.String() != "" {
		t.Fatalf("隐藏输入的邀请码：%q", w2.invite)
	}
	if got := flagValues(w2.fs); got["name"] != "test-host" || got["unlock-local"] != "true" || got["ui"] != "auto" || got["operator"] != "" || got["otp"] != "true" {
		t.Fatalf("默认值：%v", got)
	}
	data, _ := os.ReadFile(filepath.Join(dir2, fileProgress))
	if strings.Contains(string(data), "SECRETINVITE") || strings.Contains(out2.String(), "SECRETINVITE") {
		t.Fatal("邀请码不该进进度文件或输出")
	}
	if !strings.Contains(out2.String(), "邀请码是在终端上输入的") {
		t.Fatalf("确认时应说明邀请码不在命令里：\n%s", out2)
	}
}

func TestApplyConfig(t *testing.T) {
	cases := []struct{ name, body, cmd, err string }{
		{"YAML", "listen: \":9000\"\nno-relay: true\n", "", ""},
		{"注释与引号", "# x\nlisten: ':9000'  # 控制\n", "", ""},
		{"与命令行一致", "listen: \":9000\"\n", ":9000", ""},
		{"与命令行冲突", "listen: \":9001\"\n", ":9000", "命令行的 --listen"},
		{"未知的键", "nope: 1\n", "", "没有 --nope 这个选项"},
		{"重复的键", "listen: \":1\"\nlisten: \":2\"\n", "", "listen 重复出现"},
		{"嵌套", "listen:\n  a: 1\n", "", "值须是"},
		{"列表", "- listen\n", "", "须是“选项名: 值”"},
		{"空值", "trust:\n", "", "值须是"},
		{"锚点", "listen: &a \":1\"\n", "", "值须是"},
		{"别名", "listen: &a \":1\"\ntun: *a\n", "", "值须是"},
		{"多个文档", "listen: \":1\"\n---\ntun: x\n", "", "只能有一个文档"},
		{"空文件", "", "", "是空的"},
		{"一次性操作", "rotate: true\n", "", "--rotate 只能在命令行上给出"},
		{"参数文件套参数文件", "config: x.yml\n", "", "--config 只能在命令行上给出"},
		{"布尔值写错", "no-relay: yes\n", "", "no-relay"},
		{"自定义标签", "listen: !foo \":1\"\n", "", "值须是"},
		{"小数", "listen: 1.5\n", "", "值须是"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := newGatewayFlags()
			args := []string{}
			if tc.cmd != "" {
				args = append(args, "--listen", tc.cmd)
			}
			g.fs.Parse(args)
			err := applyConfig(g.fs, writeConfig(t, tc.body))
			if tc.err == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("应报 %q：%v", tc.err, err)
			}
		})
	}
	g := newGatewayFlags()
	g.fs.Parse(nil)
	if err := applyConfig(g.fs, writeConfig(t, "listen: \":9000\"\nno-relay: true\ntun: qiao1\n")); err != nil {
		t.Fatal(err)
	}
	if g.listen != ":9000" || !g.noRelay || g.tun != "qiao1" {
		t.Fatalf("值没设上：%+v", g)
	}
}

func TestOnlyLocation(t *testing.T) {
	for args, want := range map[string]bool{"": true, "--dir /x": true, "--dir /x --name a": false, "--config a.yml": false, "--ui cli": false} {
		c := newClientFlags()
		c.fs.Parse(strings.Fields(args))
		if got := onlyLocation(c.fs); got != want {
			t.Errorf("%q：%v", args, got)
		}
	}
}

func TestCommandLine(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.String("name", "", "")
	fs.String("bootstrap", "", "")
	fs.Bool("unlock-local", false, "")
	fs.Parse([]string{"--name", "张三的 笔记本", "--bootstrap", "/root/boot.json", "--unlock-local"})
	got := commandLine("client", fs)
	want := `qiao-install client --bootstrap /root/boot.json --name '张三的 笔记本' --unlock-local`
	if got != want {
		t.Fatalf("%s", got)
	}
	if shellQuote("it's") != `'it'\''s'` {
		t.Fatal(shellQuote("it's"))
	}
}

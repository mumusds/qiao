package diag

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func rnd(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// 本机解锁秘密与邀请码的真实生成方式（internal/cli.Unlock、gateway/enroll）。
// 缺大小写或数字的极少数（小于千分之一）按设计不算同形，由逐字查找本机真实值兜底；测试避开它们以免偶发失败。
func unlockLike() string {
	for {
		if s := base64.RawStdEncoding.EncodeToString(rnd(32)); mixed([]byte(s)) {
			return s
		}
	}
}
func inviteLike() string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rnd(20))
}

// TestScanFindsSecrets：各类秘密样本都被找出，整包不写、不建目录。
func TestScanFindsSecrets(t *testing.T) {
	unlock, invite := unlockLike(), inviteLike()
	samples := map[string]string{
		"PEM 私钥":     "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEI...\n-----END PRIVATE KEY-----",
		"OPENSSH 私钥": "-----BEGIN OPENSSH PRIVATE KEY-----",
		"Nebula 私钥":  "-----BEGIN NEBULA X25519 PRIVATE KEY-----",
		"otpauth":    `uri="otpauth://totp/qiao:a@b?secret=JBSWY3DPEHPK3PXP"`,
		"解锁秘密同形":     "time=x msg=启动 value=" + unlockLike() + " ok",
		"邀请码同形":      "邀请码：" + inviteLike() + "。",
		"动态码种子同形（JSON 字符串里）": `{"x":"` + inviteLike() + `"}`,
	}
	for name, text := range samples {
		f := Scan([]Item{{Name: "a.txt", Data: []byte(text)}}, nil)
		if len(f) == 0 {
			t.Errorf("%s：没有找出", name)
		}
		for _, x := range f {
			if strings.Contains(x.String(), "JBSWY3DP") {
				t.Errorf("%s：结果里不应出现秘密的值：%s", name, x)
			}
		}
	}
	// 本机真实的值：即使被拆进别的格式里也按原值逐字找到。
	known := []Known{{"本机解锁秘密", []byte(unlock + "\n")}, {"待用的邀请码", []byte(invite)}}
	f := Scan([]Item{{Name: "log.txt", Data: []byte("arg=--unlock=" + unlock + "x\n")}, {Name: "s.json", Data: []byte(`"note":"` + strings.ToLower(invite) + invite + `"`)}}, known)
	got := map[string]bool{}
	for _, x := range f {
		got[x.String()] = true
	}
	if !got["log.txt：本机解锁秘密"] || !got["s.json：待用的邀请码"] {
		t.Fatalf("真实值没有找出：%v", f)
	}
	for _, x := range f {
		if strings.Contains(x.String(), unlock) || strings.Contains(x.String(), invite) {
			t.Fatal("结果里出现了秘密的值")
		}
	}
	parent := t.TempDir()
	_, err := Write(parent, []Item{{Name: "ok.txt", Data: []byte("x")}, {Name: "bad.txt", Data: []byte(samples["PEM 私钥"])}}, nil, time.Now())
	if !errors.Is(err, ErrSecret) || !strings.Contains(err.Error(), "bad.txt：PEM 私钥") {
		t.Fatalf("应拒绝写出：%v", err)
	}
	if ents, _ := os.ReadDir(parent); len(ents) != 0 {
		t.Fatalf("命中时不应建任何文件：%v", ents)
	}
}

// TestScanNoFalsePositive：正常的诊断内容不误报——指纹、摘要、补齐的 base64 公钥、各种编号、路径、本机服务状态。
func TestScanNoFalsePositive(t *testing.T) {
	var b strings.Builder
	for range 200 {
		b.WriteString(`{"public_key":"` + base64.StdEncoding.EncodeToString(rnd(32)) + `",`) // 44 位，以“=”结尾
		b.WriteString(`"fingerprint":"SHA256:3f2a-9c1b-77de-0a41-5b2e-c3d4-e5f6-0718-293a-4b5c-6d7e-8f90-a1b2-c3d4-e5f6-0718",`)
		b.WriteString(`"digest":"` + strings.Repeat("ab", 32) + `","request_id":"req-0123456789abcdef01234567",`)
		b.WriteString(`"device_id":"dev-0123456789abcdef0123456789abcdef","boot":"0123456789abcdef",`)
		b.WriteString(`"path":"/var/lib/qiao/archive/gen-1-20261210/grants.db","socket":"/run/qiao/qiaod.sock"}` + "\n")
	}
	b.WriteString("default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.23 metric 100\n")
	b.WriteString("inet6 fe80::1c2b:3d4e:5f60:7182/64 scope link\n")
	b.WriteString("/usr/lib/systemd/system/qiaod.service/usr/local/bin/qiaod-helperx\n") // 43 位全小写路径
	if f := Scan([]Item{{Name: "status.json", Data: []byte(b.String())}}, nil); len(f) != 0 {
		t.Fatalf("误报：%v", f)
	}
}

func TestRedactJSON(t *testing.T) {
	in := `{"name":"a","invite_token":"XYZ","nested":{"unlock-secret":"s","list":[{"password":"p","fingerprint":"SHA256:aa"}]},
		"session":null,"totp_code":"","key":"identity/dev/x","recovery_codes":["a","b"],"count":3}`
	out, n, err := RedactJSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, gone := range []string{`"XYZ"`, `"s"`, `"p"`, `"a","b"`} {
		if strings.Contains(s, gone) {
			t.Errorf("没有抹去 %s：%s", gone, s)
		}
	}
	for _, kept := range []string{`"SHA256:aa"`, `"identity/dev/x"`, `"count": 3`, `"name": "a"`} {
		if !strings.Contains(s, kept) {
			t.Errorf("不该抹去 %s：%s", kept, s)
		}
	}
	if n != 4 {
		t.Fatalf("抹去 %d 处，应为 4：%s", n, s)
	}
}

func TestRedactText(t *testing.T) {
	in := `time=2026-12-10 level=INFO msg=入网 invite=ABCDEF token="a b c" device=dev-1 unlock_file=/etc/qiao/unlock
{"level":"WARN","session":"zzz","detail":"ok"}`
	out, n := RedactText([]byte(in))
	s := string(out)
	if strings.Contains(s, "ABCDEF") || strings.Contains(s, `"a b c"`) || strings.Contains(s, "zzz") {
		t.Fatalf("没有抹去：%s", s)
	}
	if !strings.Contains(s, "device=dev-1") || !strings.Contains(s, `"detail":"ok"`) {
		t.Fatalf("不该抹去的被抹去：%s", s)
	}
	// unlock_file 的值是路径，不是秘密本身；按名称一并抹去，宁多勿少。
	if n != 4 {
		t.Fatalf("抹去 %d 处：%s", n, s)
	}
}

// TestWrite：只写到已存在的目录下新建的子目录；目录 0700、文件 0600；不覆盖；跳过的项不产生文件。
func TestWrite(t *testing.T) {
	parent := t.TempDir()
	now := time.Date(2026, 12, 10, 15, 4, 5, 0, time.Local)
	items := []Item{{Name: "status.json", Data: []byte("{}")}, {Name: "nft-guard.txt", Skipped: "需要 root"}}
	dir, err := Write(parent, items, nil, now)
	if err != nil || dir != filepath.Join(parent, "qiao-diag-20261210-150405") {
		t.Fatalf("%s %v", dir, err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("目录权限 %v", st.Mode())
	}
	if st, _ := os.Stat(filepath.Join(dir, "status.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("文件权限 %v", st.Mode())
	}
	if _, err := os.Stat(filepath.Join(dir, "nft-guard.txt")); !os.IsNotExist(err) {
		t.Fatal("跳过的项不应产生文件")
	}
	if _, err := Write(parent, items, nil, now); !os.IsExist(err) {
		t.Fatalf("同名目录已存在时应失败而不是覆盖：%v", err)
	}
	if _, err := Write(filepath.Join(parent, "nope"), items, nil, now); err == nil {
		t.Fatal("目录不存在时应失败，不替用户建上级目录")
	}
	if _, err := Write(parent, []Item{{Name: "../x", Data: []byte("x")}}, nil, now.Add(time.Second)); err == nil {
		t.Fatal("文件名带路径应被拒")
	}
}

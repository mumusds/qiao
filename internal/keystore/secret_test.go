package keystore

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func TestSecretSealOpen(t *testing.T) {
	unlock := []byte("unlock-secret")
	data := []byte("smtp-password-✓")
	blob, err := SealSecret(PurposeSMTP, data, unlock, minKDF)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, data) {
		t.Fatal("文件里出现了明文")
	}
	got, err := OpenSecret(blob, unlock, PurposeSMTP)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := OpenSecret(blob, []byte("wrong"), PurposeSMTP); !errors.Is(err, ErrWrongSecret) {
		t.Errorf("错误的解锁秘密：%v", err)
	}
	if _, err := OpenSecret(blob, unlock, PurposeWebSecret); !errors.Is(err, ErrPurposeChange) {
		t.Errorf("用途不符：%v", err)
	}
	// 签名密钥文件不能当作服务秘密打开，反之亦然。
	if _, err := Open(blob, unlock, "device-auth"); err == nil {
		t.Error("服务秘密被当作签名密钥打开")
	}
	if _, err := SealSecret(PurposeSMTP, nil, unlock, minKDF); err == nil {
		t.Error("空秘密应拒绝")
	}
}

func TestMasterAndBox(t *testing.T) {
	s1, _ := NewSecret(32)
	s2, _ := NewSecret(32)
	m1, _ := NewMaster(s1)
	m2, _ := NewMaster(s2)
	if _, err := NewMaster(s1[:16]); err == nil {
		t.Error("过短的主秘密应拒绝")
	}
	a := m1.MAC("code", []byte("id"), []byte("12345678"))
	if !bytes.Equal(a, m1.MAC("code", []byte("id"), []byte("12345678"))) {
		t.Error("同样输入应得同样摘要")
	}
	for name, b := range map[string][]byte{
		"换标签": m1.MAC("other", []byte("id"), []byte("12345678")), "换主秘密": m2.MAC("code", []byte("id"), []byte("12345678")),
		"换内容": m1.MAC("code", []byte("id"), []byte("12345679")), "挪动分界": m1.MAC("code", []byte("id1"), []byte("2345678")),
	} {
		if bytes.Equal(a, b) {
			t.Errorf("%s 后摘要不应相同", name)
		}
	}
	box := m1.Box("totp")
	seed := []byte("totp-seed-0123456789")
	c1, _ := box.Seal(seed, []byte("acct:1"))
	c2, _ := box.Seal(seed, []byte("acct:1"))
	if bytes.Equal(c1, c2) || bytes.Contains(c1, seed) {
		t.Error("每次加密应不同且不含明文")
	}
	if got, err := box.Open(c1, []byte("acct:1")); err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("%q %v", got, err)
	}
	c1[len(c1)-1] ^= 1
	for name, try := range map[string]func() ([]byte, error){
		"换账号":  func() ([]byte, error) { return box.Open(c2, []byte("acct:2")) },
		"换标签":  func() ([]byte, error) { return m1.Box("mail").Open(c2, []byte("acct:1")) },
		"换主秘密": func() ([]byte, error) { return m2.Box("totp").Open(c2, []byte("acct:1")) },
		"被改动":  func() ([]byte, error) { return box.Open(c1, []byte("acct:1")) },
		"过短":   func() ([]byte, error) { return box.Open([]byte("x"), nil) },
	} {
		if _, err := try(); !errors.Is(err, ErrBoxOpen) {
			t.Errorf("%s：应解不开，得到 %v", name, err)
		}
	}
	if s := fmt.Sprintf("%v %+v %#v", m1, box, m1); bytes.Contains([]byte(s), s1[:4]) || len(s) > 80 {
		t.Errorf("打印时泄露了内容：%s", s)
	}
}

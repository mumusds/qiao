package keystore

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/core"
)

// 测试用最低参数，避免每个用例占 64 MiB。
var testKDF = minKDF

func TestSealOpenRoundTrip(t *testing.T) {
	k, err := Generate(core.PurposeDeviceAuth)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := Seal(k, []byte("correct horse"), testKDF)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := Open(blob, []byte("correct horse"), core.PurposeDeviceAuth)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := k2.Sign([]byte("m"))
	if !ed25519.Verify(k.Public(), []byte("m"), sig) {
		t.Error("解封后的密钥签名无法用原公钥验证")
	}
	if !bytes.Equal(k.KeyID(), k2.KeyID()) {
		t.Error("密钥 ID 改变")
	}
}

// T15：只复制密钥文件、没有解锁秘密，不能使用。
func TestCopiedFileUselessWithoutSecret(t *testing.T) {
	k, _ := Generate(core.PurposeDeviceAuth)
	blob, _ := Seal(k, []byte("s3cret-unlock"), testKDF)
	if bytes.Contains(blob, k.priv.Seed()) {
		t.Fatal("密钥文件里出现了明文私钥种子")
	}
	for _, guess := range [][]byte{[]byte("wrong"), []byte("s3cret-unloc"), []byte("S3cret-unlock")} {
		if _, err := Open(blob, guess, core.PurposeDeviceAuth); !errors.Is(err, ErrWrongSecret) {
			t.Errorf("错误秘密 %q: 得到 %v", guess, err)
		}
	}
	if _, err := Open(blob, nil, core.PurposeDeviceAuth); !errors.Is(err, ErrEmptySecret) {
		t.Errorf("空秘密: 得到 %v", err)
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	k, _ := Generate(core.PurposeDeviceAuth)
	secret := []byte("pw")
	blob, _ := Seal(k, secret, testKDF)
	for i := range blob {
		bad := bytes.Clone(blob)
		bad[i] ^= 0x01
		if _, err := Open(bad, secret, core.PurposeDeviceAuth); err == nil {
			t.Fatalf("第 %d 字节翻转后仍能解封", i)
		}
	}
}

// 用途写在文件里并进入 AEAD 附加数据：设备认证密钥文件不能当作审计密钥打开。
func TestOpenRejectsPurposeMismatch(t *testing.T) {
	k, _ := Generate(core.PurposeDeviceAuth)
	blob, _ := Seal(k, []byte("pw"), testKDF)
	if _, err := Open(blob, []byte("pw"), core.PurposeDeviceAudit); !errors.Is(err, ErrPurposeChange) {
		t.Errorf("得到 %v", err)
	}
}

func TestWeakParamsRejected(t *testing.T) {
	k, _ := Generate(core.PurposeDeviceAuth)
	if _, err := Seal(k, []byte("pw"), KDFParams{Time: 1, MemKiB: 8, Threads: 1}); !errors.Is(err, ErrWeakParams) {
		t.Errorf("得到 %v", err)
	}
	if !DefaultKDF.ok() {
		t.Error("默认参数未通过自身下限检查")
	}
}

func TestSaveLoadAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.key")
	k, _ := Generate(core.PurposeDeviceAuth)
	blob, _ := Seal(k, []byte("pw"), testKDF)
	if err := Save(path, blob); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("权限为 %04o，应为 0600", fi.Mode().Perm())
	}
	if err := Save(path, blob); err == nil {
		t.Error("覆盖已有密钥文件未被拒绝")
	}
	if _, err := Load(path, []byte("pw"), core.PurposeDeviceAuth); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, []byte("pw"), core.PurposeDeviceAuth); !errors.Is(err, ErrLoosePerms) {
		t.Errorf("组可读的密钥文件: 得到 %v", err)
	}
	// 符号链接不跟随。
	link := filepath.Join(dir, "link.key")
	os.Chmod(path, 0o600)
	os.Symlink(path, link)
	if _, err := Load(link, []byte("pw"), core.PurposeDeviceAuth); !errors.Is(err, ErrBadFile) {
		t.Errorf("符号链接: 得到 %v", err)
	}
}

func TestReadSecretFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "unlock")
	os.WriteFile(p, []byte("hunter2\n"), 0o600)
	s, err := ReadSecretFile(p)
	if err != nil || string(s) != "hunter2" {
		t.Fatalf("得到 %q, %v", s, err)
	}
	os.Chmod(p, 0o644)
	if _, err := ReadSecretFile(p); !errors.Is(err, ErrLoosePerms) {
		t.Errorf("得到 %v", err)
	}
	os.WriteFile(filepath.Join(dir, "empty"), []byte("\n"), 0o600)
	if _, err := ReadSecretFile(filepath.Join(dir, "empty")); !errors.Is(err, ErrEmptySecret) {
		t.Errorf("得到 %v", err)
	}
}

// 私钥不得经格式化输出泄露。
func TestKeyDoesNotFormatPrivateBytes(t *testing.T) {
	k, _ := Generate(core.PurposeDeviceAuth)
	seedHex := fmt.Sprintf("%x", k.priv.Seed())
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		out := fmt.Sprintf(f, k)
		if strings.Contains(out, seedHex) || strings.Contains(out, fmt.Sprint([]byte(k.priv.Seed()))) {
			t.Errorf("格式 %s 输出了私钥", f)
		}
	}
	k.Destroy()
	if _, err := k.Sign([]byte("m")); err == nil {
		t.Error("销毁后仍能签名")
	}
}

func TestTunnelKeyRoundTrip(t *testing.T) {
	k, err := GenerateTunnel()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := SealTunnel(k, []byte("pw"), testKDF)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := OpenTunnel(blob, []byte("pw"))
	if err != nil || !bytes.Equal(k.Public(), k2.Public()) {
		t.Fatalf("%v", err)
	}
	if _, err := OpenTunnel(blob, []byte("no")); !errors.Is(err, ErrWrongSecret) {
		t.Errorf("错误秘密: %v", err)
	}
	// 隧道密钥文件不能当签名密钥打开，签名密钥文件也不能当隧道密钥打开。
	if _, err := Open(blob, []byte("pw"), core.PurposeDeviceAuth); !errors.Is(err, ErrPurposeChange) {
		t.Errorf("隧道密钥当签名密钥: %v", err)
	}
	sk, _ := Generate(core.PurposeDeviceAuth)
	sblob, _ := Seal(sk, []byte("pw"), testKDF)
	if _, err := OpenTunnel(sblob, []byte("pw")); !errors.Is(err, ErrPurposeChange) {
		t.Errorf("签名密钥当隧道密钥: %v", err)
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", k, k, k), fmt.Sprintf("%x", k.priv.Bytes())) {
		t.Error("格式化输出了隧道私钥")
	}
}

// Erase 覆盖后删除普通文件；不跟随符号链接、不碰目录；不存在不算错（CL-06）。
func TestErase(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.key")
	os.WriteFile(p, bytes.Repeat([]byte("k"), 5000), 0o600)
	if err := Erase(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Error("擦除后文件还在")
	}
	if err := Erase(p); err != nil {
		t.Errorf("不存在的文件：%v", err)
	}
	target := filepath.Join(dir, "other")
	os.WriteFile(target, []byte("keep"), 0o600)
	link := filepath.Join(dir, "link.key")
	os.Symlink(target, link)
	if err := Erase(link); err == nil {
		t.Error("符号链接应当拒绝")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Error("链接指向的文件被改了")
	}
	if err := Erase(dir); err == nil {
		t.Error("目录应当拒绝")
	}
}

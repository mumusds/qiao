package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// 本文件保存“不是签名密钥”的服务端秘密（WEB-02、WEB-03、WEB-04）：网站的服务秘密、SMTP 凭据。
// 落盘格式与密钥文件相同（Argon2id + AES-256-GCM，用途写进认证数据），用解锁秘密加密。

// 秘密文件的用途。与签名密钥的用途不同名，互相替换不了。
const (
	PurposeWebSecret = "web-secret"      // 网站服务秘密：派生验证码摘要密钥与库内加密密钥
	PurposeSMTP      = "smtp-credential" // SMTP 口令
	// PurposeEndpointOTP：端点凭动态码批准访问申请用的 TOTP 种子（勘误 D4、ADR 0029）。每台设备各自一份。
	PurposeEndpointOTP = "endpoint-otp"
)

// OTPFileName 是端点状态目录里 TOTP 种子文件的名字。文件不存在即未启用。
const OTPFileName = "otp.key"

var zeroPub = make([]byte, 32)

// SealSecret 用解锁秘密加密一段服务端秘密，返回文件内容。
func SealSecret(purpose string, data, unlock []byte, p KDFParams) ([]byte, error) {
	if len(data) == 0 || len(data) > 1024 {
		return nil, errors.New("keystore: 秘密长度不合法")
	}
	return sealRaw(purpose, zeroPub, data, unlock, p)
}

// OpenSecret 解封 SealSecret 的结果。用途不符则拒绝。
func OpenSecret(blob, unlock []byte, purpose string) ([]byte, error) {
	_, data, err := openRaw(blob, unlock, purpose)
	return data, err
}

// LoadSecret 从仅属主可读的文件读取并解封。
func LoadSecret(path string, unlock []byte, purpose string) ([]byte, error) {
	blob, err := readPrivate(path, maxFileSize)
	if err != nil {
		return nil, err
	}
	return OpenSecret(blob, unlock, purpose)
}

// NewSecret 生成 n 字节的随机秘密。
func NewSecret(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// Master 是一把主秘密，按标签派生出互相独立的子密钥。子密钥只在内存里。
type Master struct{ key []byte }

// NewMaster 用至少 32 字节的秘密建立主密钥。
func NewMaster(secret []byte) (*Master, error) {
	if len(secret) < 32 {
		return nil, errors.New("keystore: 主秘密过短")
	}
	return &Master{key: append([]byte(nil), secret...)}, nil
}

func (m *Master) derive(label string) []byte {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte("qiao-derive-v1\x00" + label))
	return mac.Sum(nil)
}

// MAC 给出以 label 派生的密钥对各段数据的带密钥摘要（HMAC-SHA-256）。各段之间带长度前缀，不会互相混淆。
func (m *Master) MAC(label string, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, m.derive(label))
	for _, p := range parts {
		fmt.Fprintf(mac, "%d:", len(p))
		mac.Write(p)
	}
	return mac.Sum(nil)
}

// Box 给出以 label 派生的密钥做认证加密的盒子，用来加密库里的秘密字段（TOTP 种子、待投递的邮件）。
func (m *Master) Box(label string) *Box {
	block, _ := aes.NewCipher(m.derive(label))
	aead, _ := cipher.NewGCM(block)
	return &Box{aead: aead}
}

func (m *Master) String() string   { return "keystore.Master" }
func (m *Master) GoString() string { return m.String() }

// Box 是一个 AES-256-GCM 加密盒。
type Box struct{ aead cipher.AEAD }

// ErrBoxOpen 表示密文被改动、关联数据不符或密钥不对。
var ErrBoxOpen = errors.New("keystore: 解密失败")

// Seal 加密 plain。ad 是关联数据（例如所属账号），解密时必须给出相同的值：密文搬到别的行上解不开。
func (b *Box) Seal(plain, ad []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plain, ad), nil
}

// Open 解密 Seal 的结果。
func (b *Box) Open(sealed, ad []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < n+b.aead.Overhead() {
		return nil, ErrBoxOpen
	}
	out, err := b.aead.Open(nil, sealed[:n], sealed[n:], ad)
	if err != nil {
		return nil, ErrBoxOpen
	}
	return out, nil
}

func (b *Box) String() string   { return "keystore.Box" }
func (b *Box) GoString() string { return b.String() }

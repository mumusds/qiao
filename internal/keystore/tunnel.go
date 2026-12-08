package keystore

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
)

// tunnelPurpose 是隧道 DH 密钥在密钥文件里的用途标记。它不是签名用途，
// 不在 core.Purpose 里：这把钥匙只用于握手里的密钥交换，签不了任何对象（ID-02）。
const tunnelPurpose = "tunnel-dh"

// TunnelKey 是设备的隧道密钥对（X25519）。
type TunnelKey struct {
	priv *ecdh.PrivateKey
}

// GenerateTunnel 生成新的隧道密钥对。
func GenerateTunnel() (*TunnelKey, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &TunnelKey{priv: k}, nil
}

func (t *TunnelKey) Public() []byte { return t.priv.PublicKey().Bytes() }

// PrivateForTunnel 把私钥原始字节交给隧道层。握手库需要它来做密钥交换，没有别的办法。
// 只有 internal/tunnel 可以调用；调用方用完即弃，不得保存、记录或传出进程。
func (t *TunnelKey) PrivateForTunnel() []byte { return t.priv.Bytes() }

func (t *TunnelKey) String() string   { return "keystore.TunnelKey" }
func (t *TunnelKey) GoString() string { return t.String() }

// SealTunnel 用解锁秘密加密隧道密钥。
func SealTunnel(t *TunnelKey, secret []byte, p KDFParams) ([]byte, error) {
	return sealRaw(tunnelPurpose, t.Public(), t.priv.Bytes(), secret, p)
}

// OpenTunnel 解封隧道密钥文件内容。
func OpenTunnel(blob, secret []byte) (*TunnelKey, error) {
	pub, raw, err := openRaw(blob, secret, tunnelPurpose)
	if err != nil {
		return nil, err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, ErrBadFile
	}
	if string(k.PublicKey().Bytes()) != string(pub) {
		return nil, ErrBadFile
	}
	return &TunnelKey{priv: k}, nil
}

// LoadTunnel 读取并解封 path 处的隧道密钥文件。
func LoadTunnel(path string, secret []byte) (*TunnelKey, error) {
	blob, err := readPrivate(path, maxFileSize)
	if err != nil {
		return nil, err
	}
	return OpenTunnel(blob, secret)
}

// PublicOf 不解封，只读出密钥文件里记录的公钥与用途，供诊断显示。
func PublicOf(path string) (purpose string, pub []byte, err error) {
	blob, err := readPrivate(path, maxFileSize)
	if err != nil {
		return "", nil, err
	}
	var f sealedFile
	if err := cborUnmarshal(blob, &f); err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrBadFile, err)
	}
	return f.Purpose, f.Public, nil
}

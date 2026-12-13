package keystore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// 网关控制接口的 TLS 服务端密钥。它只保护传输通道：设备靠引导文件里的公钥指纹认它，
// 而不靠它来信任任何对象——对象的真实性全部来自签名。拿到这把钥匙的人能冒充网关的
// 传输端点，能力不超过“控制了网关”，签不出任何受信对象。
//
// 网关要无人值守自启，所以这把钥匙以 0600 明文文件保存，不设解锁秘密。

const (
	tlsKeyFile  = "control-tls.key"
	tlsCertFile = "control-tls.crt"
	tlsLifetime = 10 * 365 * 24 * time.Hour
)

// EnsureServerTLS 载入 dir 下的控制接口 TLS 密钥与自签证书；不存在则生成。可重入。
// hosts 是证书里登记的名称或地址，仅供诊断阅读，校验靠公钥指纹。
//
// 密钥在而证书不在（上次在两者之间断电或磁盘满）时用现有密钥重新自签：公钥不变，设备钉选的指纹也不变。
func EnsureServerTLS(dir string, hosts []string) (tls.Certificate, string, error) {
	keyPath, certPath := filepath.Join(dir, tlsKeyFile), filepath.Join(dir, tlsCertFile)
	if _, err := os.Lstat(keyPath); errors.Is(err, os.ErrNotExist) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		if err := Save(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
			return tls.Certificate{}, "", err
		}
		os.Remove(certPath) // 没有密钥时留下的证书是别的密钥的：重签
	}
	keyPEM, err := readPrivate(keyPath, 16<<10)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM, err := os.ReadFile(certPath)
	if errors.Is(err, os.ErrNotExist) {
		if certPEM, err = selfSign(keyPEM, hosts); err == nil {
			err = writeFileAtomic(certPath, certPEM, 0o644)
		}
	}
	if err != nil {
		return tls.Certificate{}, "", err
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("keystore: 控制接口 TLS 密钥与证书不匹配: %w", err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return c, TLSPin(leaf), nil
}

// selfSign 用 keyPEM 里的密钥签一张控制接口的自签证书。
func selfSign(keyPEM []byte, hosts []string) ([]byte, error) {
	blk, _ := pem.Decode(keyPEM)
	if blk == nil {
		return nil, errors.New("keystore: 控制接口 TLS 密钥文件不是 PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("keystore: 控制接口 TLS 密钥解析失败: %w", err)
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("keystore: 控制接口 TLS 密钥不是 ECDSA 密钥")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "qiao-gateway control"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(tlsLifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if h != "" {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// writeFileAtomic 写临时文件、落盘、改名，再把目录落盘：断电时要么是旧内容，要么是完整的新内容。
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// TLSPin 返回证书公钥信息（SubjectPublicKeyInfo）的 SHA-256，十六进制。
func TLSPin(c *x509.Certificate) string {
	s := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(s[:])
}

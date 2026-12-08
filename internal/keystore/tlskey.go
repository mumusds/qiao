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
func EnsureServerTLS(dir string, hosts []string) (tls.Certificate, string, error) {
	keyPath, certPath := filepath.Join(dir, tlsKeyFile), filepath.Join(dir, tlsCertFile)
	if _, err := os.Lstat(keyPath); errors.Is(err, os.ErrNotExist) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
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
			return tls.Certificate{}, "", err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		if err := Save(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
			return tls.Certificate{}, "", err
		}
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			return tls.Certificate{}, "", err
		}
	}
	keyPEM, err := readPrivate(keyPath, 16<<10)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM, err := os.ReadFile(certPath)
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

// TLSPin 返回证书公钥信息（SubjectPublicKeyInfo）的 SHA-256，十六进制。
func TLSPin(c *x509.Certificate) string {
	s := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(s[:])
}

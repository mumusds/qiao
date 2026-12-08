package keystore

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureServerTLSIsStable(t *testing.T) {
	dir := t.TempDir()
	c1, pin1, err := EnsureServerTLS(dir, []string{"192.0.2.1", "gw.example"})
	if err != nil {
		t.Fatal(err)
	}
	c2, pin2, err := EnsureServerTLS(dir, nil)
	if err != nil || pin1 != pin2 || len(pin1) != 64 {
		t.Fatalf("重复调用应得到同一把密钥: %q %q %v", pin1, pin2, err)
	}
	leaf, err := x509.ParseCertificate(c2.Certificate[0])
	if err != nil || TLSPin(leaf) != pin1 || len(c1.Certificate) != 1 {
		t.Fatalf("指纹与证书不符: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "control-tls.key")); fi.Mode().Perm() != 0o600 {
		t.Errorf("TLS 私钥权限 %v", fi.Mode().Perm())
	}
}

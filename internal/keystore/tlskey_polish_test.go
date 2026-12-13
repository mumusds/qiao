package keystore

import (
	"os"
	"path/filepath"
	"testing"
)

// GW-01：密钥已落盘、证书没写成（两者之间断电或磁盘满）之后再启动：用现有密钥重签，设备钉选的指纹不变。
func TestEnsureServerTLSRebuildsMissingCert(t *testing.T) {
	dir := t.TempDir()
	_, pin, err := EnsureServerTLS(dir, []string{"gw.example", "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, tlsCertFile)); err != nil {
		t.Fatal(err)
	}
	_, pin2, err := EnsureServerTLS(dir, []string{"gw.example"})
	if err != nil {
		t.Fatalf("证书缺失时应重签: %v", err)
	}
	if pin2 != pin {
		t.Fatalf("重签后指纹变了: %s → %s", pin, pin2)
	}
	if _, pin3, err := EnsureServerTLS(dir, nil); err != nil || pin3 != pin {
		t.Fatalf("再次载入: %v %s", err, pin3)
	}
}

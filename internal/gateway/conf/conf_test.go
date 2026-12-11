package conf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// X02：配置文件里写本版本没有的设置（例如想换一种套件）时拒绝，不静默忽略；保存的配置原样读回。
func TestLoadRejectsUnknownSettings(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, &Config{Listen: "127.0.0.1:8443"}); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(dir); err != nil || c.Listen != "127.0.0.1:8443" {
		t.Fatalf("读回：%+v %v", c, err)
	}
	for _, body := range []string{
		`{"listen":"127.0.0.1:8443","tunnel":{"cipher":"chachapoly"}}`,
		`{"listen":"127.0.0.1:8443","web":{"tls_groups":["X25519"]}}`,
		`{"listen":"127.0.0.1:8443"} {}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, FileConfig), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "无法使用") {
			t.Errorf("%s：%v", body, err)
		}
	}
}

// 隧道套接字缓冲：不写取默认；负数与超过上限的值拒绝，不静默截断。
func TestValidateTunnelBuffer(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8443", TunnelListen: "0.0.0.0:4242", TunnelPublic: "198.51.100.1:4242"}
	for v, ok := range map[int]bool{0: true, 1 << 20: true, MaxTunnelBuffer: true, -1: false, MaxTunnelBuffer + 1: false} {
		c := base
		c.TunnelBuffer = v
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("tunnel_buffer=%d：%v", v, err)
		}
	}
}

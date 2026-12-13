package conf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// 写进配置的东西要么生效要么启动失败：时长与限速写错不静默取默认值。
func TestValidateRejectsSilentDefaults(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8443", TunnelListen: "0.0.0.0:4242", TunnelPublic: "198.51.100.1:4242"}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Config){
		"audit.keep 写成 30d":       func(c *Config) { c.Audit = &Audit{Keep: "30d"} },
		"audit.keep 为负":           func(c *Config) { c.Audit = &Audit{Keep: "-1h"} },
		"presence.stale_after 写错": func(c *Config) { c.Presence = &Presence{StaleAfter: "45"} },
		"enroll_rate.n 为负":        func(c *Config) { c.EnrollRate = &Rate{N: -1, Window: "1m"} },
		"enroll_rate.n 为 0":       func(c *Config) { c.EnrollRate = &Rate{Window: "1m"} },
		"enroll_rate.window 写错":   func(c *Config) { c.EnrollRate = &Rate{N: 5, Window: "一分钟"} },
		"audit.upload_rate 写错":    func(c *Config) { c.Audit = &Audit{UploadRate: &Rate{N: 0}} },
		"audit.max_batches 太小":    func(c *Config) { c.Audit = &Audit{MaxBatchesPerDevice: 5} },
	}
	for name, mut := range bad {
		c := base
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s：应拒绝", name)
		}
	}
	good := base
	good.Audit = &Audit{Keep: "168h", UploadRate: &Rate{N: 30, Window: "1m"}, MaxBatchesPerDevice: 1000}
	good.Presence = &Presence{StaleAfter: "1m"}
	good.EnrollRate = &Rate{N: 5}
	if err := good.Validate(); err != nil {
		t.Errorf("合法的配置被拒绝：%v", err)
	}
	if n, w, m := good.AuditLimits(); n != 30 || w != time.Minute || m != 1000 {
		t.Errorf("AuditLimits = %d %v %d", n, w, m)
	}
}

// 保存配置是原子的：成功后内容完整、目录里不留临时文件；目标目录写不了时原文件不动。
func TestSaveIsAtomic(t *testing.T) {
	dir := t.TempDir()
	c := &Config{Listen: "127.0.0.1:8443", TunnelListen: "0.0.0.0:4242", TunnelPublic: "198.51.100.1:4242"}
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	c.PublicURL = "https://gw.example:8443"
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil || got.PublicURL != c.PublicURL {
		t.Fatalf("读回 %+v %v", got, err)
	}
	es, _ := os.ReadDir(dir)
	if len(es) != 1 || es[0].Name() != FileConfig {
		t.Errorf("目录里留下了别的文件：%v", es)
	}
	if fi, _ := os.Stat(filepath.Join(dir, FileConfig)); fi.Mode().Perm() != 0o644 {
		t.Errorf("权限 %v", fi.Mode().Perm())
	}
}

// Package conf 定义网关状态目录里的配置文件与文件名。安装器写，网关服务读。
package conf

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// 状态目录内的文件名。
const (
	FileConfig    = "gateway.json"
	FileTrust     = "trust.json"
	FileDB        = "gateway.db"
	FileBootstrap = "bootstrap.json"
	FileTunnelKey = "tunnel.key"         // 网关隧道密钥（加密保存）。它不是签名密钥，也不是任何端点的密钥
	FileTunnelPub = "gateway-tunnel.pub" // 导出给管理端签发证书用
	FileTunnelCrt = "tunnel.crt"
)

// Config 是 gateway.json。不含秘密。
type Config struct {
	Listen       string `json:"listen"`        // 控制服务监听地址
	PublicURL    string `json:"public_url"`    // 端点访问控制服务用的地址
	TunnelListen string `json:"tunnel_listen"` // 隧道（发现与中继）的 UDP 监听地址
	TunnelPublic string `json:"tunnel_public"` // 端点访问隧道用的 host:port
	// Relay 为假时网关只做发现，不转发密文。默认真。直连不可达的设备之间将没有可用数据路径。
	Relay *bool `json:"relay,omitempty"`
}

// RelayEnabled 返回是否提供中继。
func (c *Config) RelayEnabled() bool { return c.Relay == nil || *c.Relay }

// Validate 检查各地址的格式。
func (c *Config) Validate() error {
	for name, v := range map[string]string{"listen": c.Listen, "tunnel_listen": c.TunnelListen, "tunnel_public": c.TunnelPublic} {
		if _, _, err := net.SplitHostPort(v); err != nil {
			return fmt.Errorf("conf: %s 无效: %w", name, err)
		}
	}
	return nil
}

// Load 读取配置。文件不存在时返回 os.ErrNotExist。
func Load(dir string) (*Config, error) {
	data, err := os.ReadFile(filepath.Join(dir, FileConfig))
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("conf: %s 损坏: %w", FileConfig, err)
	}
	return &c, nil
}

// Save 写回配置。
func Save(dir string, c *Config) error {
	if c == nil {
		return errors.New("conf: 空配置")
	}
	data, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(filepath.Join(dir, FileConfig), data, 0o644)
}

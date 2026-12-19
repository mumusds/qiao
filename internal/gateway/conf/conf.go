// Package conf 定义网关状态目录里的配置文件与文件名。安装器写，网关服务读。
package conf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/mumusds/qiao/internal/gateway/mail"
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
	FileWebKey    = "web.key"   // 网站服务秘密（加密保存）：验证码摘要、种子与邮件队列的加密都由它派生
	FileSMTPCred  = "smtp.cred" // SMTP 口令（加密保存）
)

// Config 是 gateway.json。不含秘密。
type Config struct {
	Listen       string `json:"listen"`        // 控制服务监听地址
	PublicURL    string `json:"public_url"`    // 端点访问控制服务用的地址
	TunnelListen string `json:"tunnel_listen"` // 隧道（发现与中继）的 UDP 监听地址
	TunnelPublic string `json:"tunnel_public"` // 端点访问隧道用的 host:port
	// Relay 为假时网关只做发现，不转发密文。默认真。直连不可达的设备之间将没有可用数据路径。
	Relay *bool `json:"relay,omitempty"`
	// TunnelIdle：隧道会话多久没有任何经认证的包就回收，连同网关记下的该设备候选地址（GW-02“空闲超时”）。
	// 默认 10m，不能少于 1m（在线的端点每 30 秒问一次网关）。
	TunnelIdle string `json:"tunnel_idle,omitempty"`
	// RelayRateMbit：每台设备经网关中继转发的速率上限（Mbit/s），超出的包丢弃（GW-02）。默认 100，范围 1～100000。
	RelayRateMbit int `json:"relay_rate_mbit,omitempty"`
	// TunnelBuffer：隧道 UDP 套接字的收、发缓冲各多少字节（上游 listen.read_buffer、write_buffer），接住中继的突发。
	// 不写取默认 4 MiB，上限 64 MiB（dev/10）。网关不以特权运行，内核按主机的 net.core.rmem_max、wmem_max 截断（dev/17 第 3.2 节）。
	TunnelBuffer int `json:"tunnel_buffer,omitempty"`
	// Directory、Presence 见各自的说明；nil 取默认。
	Directory *Directory `json:"directory,omitempty"`
	Presence  *Presence  `json:"presence,omitempty"`
	Audit     *Audit     `json:"audit,omitempty"`
	Devices   *Devices   `json:"devices,omitempty"`
	// EnrollRate 是入网接口按来源地址的限速；nil 取默认（GW-01）。
	EnrollRate *Rate        `json:"enroll_rate,omitempty"`
	Web        *Web         `json:"web,omitempty"`  // 后台网站；nil 或未启用时不监听
	SMTP       *mail.Config `json:"smtp,omitempty"` // 发验证码用的内网 SMTP；口令不在这里，见 FileSMTPCred
}

// Directory 是成员目录的配置（ADR 0008）。
type Directory struct {
	// VisibleToMembers 为真（默认）时，网关向每台已入网设备下发全网成员目录：显示名、组网地址、
	// 身份指纹与在线提示。不含真实地址、策略与授权关系。关闭后设备只看到与自己有规则的设备。
	VisibleToMembers *bool `json:"visible_to_members,omitempty"`
}

// Audit 是设备上报的审计事件的配置（AUD-04）。
type Audit struct {
	// Keep：事件在网关保留多久。默认 720h（30 天）。
	Keep string `json:"keep,omitempty"`
	// UploadRate：每台设备上传审计批次的请求频率上限。默认每分钟 120 次（一次请求最多 8 批）。
	UploadRate *Rate `json:"upload_rate,omitempty"`
	// MaxBatchesPerDevice：保留期内每台设备在网关留存的批次上限，到顶后网关不再收它的新批次（设备留在本机队列里重传）。
	// 默认 50000，范围 100～10000000。它让一台失陷的设备写不满网关的磁盘（GW-06）。
	MaxBatchesPerDevice int `json:"max_batches_per_device,omitempty"`
}

// AuditLimits 返回每台设备的审计上传限额；没写的项为 0，由同步服务取默认值。
func (c *Config) AuditLimits() (n int, window time.Duration, maxBatches int) {
	if c.Audit == nil {
		return
	}
	if r := c.Audit.UploadRate; r != nil {
		n, window = r.N, Dur(r.Window, 0)
	}
	return n, window, c.Audit.MaxBatchesPerDevice
}

// Devices 是设备生命周期的配置（T19、GW-06）。
type Devices struct {
	// CertWarnBefore：设备证书（以及网关自己的隧道证书）剩余有效期不足这么久时，网站提示续证。默认 240h（10 天）。
	CertWarnBefore string `json:"cert_warn_before,omitempty"`
}

// CertWarnBefore 返回证书到期提醒的提前量；def 是没有配置时的值。
func (c *Config) CertWarnBefore(def time.Duration) time.Duration {
	if c.Devices == nil {
		return def
	}
	return Dur(c.Devices.CertWarnBefore, def)
}

// DefaultCertWarnBefore 是证书到期提醒的默认提前量（devices.cert_warn_before）。
const DefaultCertWarnBefore = 240 * time.Hour

// Presence 是在线状态的配置。
type Presence struct {
	// StaleAfter：设备最近一次同步早于这么久即显示“状态陈旧”。默认 45s（端点默认同步周期的 3 倍）。
	StaleAfter string `json:"stale_after,omitempty"`
}

// Rate 是“每个来源地址在窗口内最多 N 次”。
type Rate struct {
	N      int    `json:"n"`
	Window string `json:"window"`
}

// DirectoryVisible 返回成员目录是否对端点可见。
func (c *Config) DirectoryVisible() bool {
	return c.Directory == nil || c.Directory.VisibleToMembers == nil || *c.Directory.VisibleToMembers
}

// AuditKeep 返回设备上报的审计事件在网关的保留期；def 是没有配置时的值。
func (c *Config) AuditKeep(def time.Duration) time.Duration {
	if c.Audit == nil {
		return def
	}
	return Dur(c.Audit.Keep, def)
}

// StaleAfter 返回在线状态的陈旧阈值；def 是没有配置时的值。
func (c *Config) StaleAfter(def time.Duration) time.Duration {
	if c.Presence == nil {
		return def
	}
	return Dur(c.Presence.StaleAfter, def)
}

// EnrollLimit 返回入网接口的限速：默认每个来源每分钟 10 次。
func (c *Config) EnrollLimit() (n int, window time.Duration) {
	n, window = 10, time.Minute
	if c.EnrollRate != nil && c.EnrollRate.N > 0 {
		n, window = c.EnrollRate.N, Dur(c.EnrollRate.Window, time.Minute)
	}
	return
}

// Web 是后台网站的配置（规格 5.3；各项默认值与编号见 docs/dev/10 第 2 节）。
type Web struct {
	// Enabled 只有在 SMTP 试发并由操作者回填收到的验证码之后才置真（qiao-gateway smtp-test）。
	Enabled bool `json:"enabled"`
	// Listen 是网站的监听地址。它是独立的管理入口，不与设备控制端口合用。
	Listen string `json:"listen"`
	// PublicURL 是浏览器访问网站用的地址（https://主机[:端口]）。非 GET 请求的 Origin 必须与它一致。
	PublicURL string `json:"public_url"`
	SiteName  string `json:"site_name,omitempty"`
	// TLSCert、TLSKey 是网站证书与私钥文件（PEM）。都为空时沿用控制服务的自签证书，浏览器会提示不受信任。
	TLSCert string `json:"tls_cert,omitempty"`
	TLSKey  string `json:"tls_key,omitempty"`
	// 以下为可选覆盖，只能比规格建议值更严；零值取默认。时长写成 "5m"、"30m" 这样的形式。
	CodeTTL      string `json:"code_ttl,omitempty"`      // 验证码有效期，默认 5m（WEB-02）
	CodeAttempts int    `json:"code_attempts,omitempty"` // 同一挑战试错次数，默认 5
	ResendAfter  string `json:"resend_after,omitempty"`  // 重发间隔，默认 60s
	SessionIdle  string `json:"session_idle,omitempty"`  // 会话空闲寿命，默认 30m（WEB-01）
	SessionMax   string `json:"session_max,omitempty"`   // 会话最长寿命，默认 8h
	MinResponse  string `json:"min_response,omitempty"`  // 登录接口的响应时间下限，默认 400ms
	// PreLoginRate：同一来源（IPv4 地址或 IPv6 /64）没有登录身份时提交表单的频率上限，超出回 429、不写任何记录（WEB-02）。
	// 默认 15 分钟 60 次：高于同一来源的发信配额（20 次）与验证配额（30 次）之和，正常登录碰不到。
	PreLoginRate *Rate `json:"pre_login_rate,omitempty"`
}

// PreLogin 返回未登录来源的表单提交限速；def 是没有配置时的值。
func (w *Web) PreLogin(defN int, defWindow time.Duration) (int, time.Duration) {
	if w == nil || w.PreLoginRate == nil {
		return defN, defWindow
	}
	return w.PreLoginRate.N, Dur(w.PreLoginRate.Window, defWindow)
}

// Origin 返回 PublicURL 的源（scheme://host[:port]）。
func (w *Web) Origin() (string, error) {
	u, err := url.Parse(w.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return "", errors.New("conf: web.public_url 须形如 https://主机[:端口]")
	}
	return "https://" + u.Host, nil
}

// Validate 检查网站配置。
func (w *Web) Validate() error {
	if _, _, err := net.SplitHostPort(w.Listen); err != nil {
		return fmt.Errorf("conf: web.listen 无效: %w", err)
	}
	if _, err := w.Origin(); err != nil {
		return err
	}
	if (w.TLSCert == "") != (w.TLSKey == "") {
		return errors.New("conf: web.tls_cert 与 web.tls_key 须同时给出")
	}
	if w.CodeAttempts < 0 {
		return errors.New("conf: web.code_attempts 不能为负")
	}
	for name, v := range map[string]string{"code_ttl": w.CodeTTL, "resend_after": w.ResendAfter, "session_idle": w.SessionIdle, "session_max": w.SessionMax, "min_response": w.MinResponse} {
		if v == "" {
			continue
		}
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			return fmt.Errorf("conf: web.%s 不是有效的时长", name)
		}
	}
	return w.PreLoginRate.validate("web.pre_login_rate")
}

// validate 检查一项“窗口内最多 N 次”：写了就须不少于 1 次，窗口写了就须是大于 0 的时长。nil（没写）取默认。
func (r *Rate) validate(name string) error {
	if r == nil {
		return nil
	}
	if r.N < 1 {
		return fmt.Errorf("conf: %s.n 须不少于 1（不写这一项取默认），实际 %d", name, r.N)
	}
	if r.Window == "" {
		return nil // 没写窗口：取这一项的默认窗口
	}
	if d, err := time.ParseDuration(r.Window); err != nil || d <= 0 {
		return fmt.Errorf("conf: %s.window 须是大于 0 的时长（如 1m），实际 %q", name, r.Window)
	}
	return nil
}

// Dur 解析一个可选的时长覆盖；空或无效时返回 def。
func Dur(v string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d
	}
	return def
}

// MaxTunnelBuffer 与 tunnel.MaxSocketBuffer 相同（64 MiB）；这里另写一份，配置包不依赖隧道包。
const MaxTunnelBuffer = 64 << 20

// RelayEnabled 返回是否提供中继。
func (c *Config) RelayEnabled() bool { return c.Relay == nil || *c.Relay }

// RelayRate 返回每台设备经中继转发的速率上限（字节/秒）；没写时为 def。
func (c *Config) RelayRate(def int64) int64 {
	if c.RelayRateMbit == 0 {
		return def
	}
	return int64(c.RelayRateMbit) * 1_000_000 / 8
}

// Validate 检查各地址的格式。
func (c *Config) Validate() error {
	for name, v := range map[string]string{"listen": c.Listen, "tunnel_listen": c.TunnelListen, "tunnel_public": c.TunnelPublic} {
		if _, _, err := net.SplitHostPort(v); err != nil {
			return fmt.Errorf("conf: %s 无效: %w", name, err)
		}
	}
	if c.Web != nil {
		if err := c.Web.Validate(); err != nil {
			return err
		}
	}
	if c.SMTP != nil {
		if err := c.SMTP.Validate(); err != nil {
			return err
		}
	}
	if c.TunnelIdle != "" {
		if d, err := time.ParseDuration(c.TunnelIdle); err != nil || d < time.Minute {
			return fmt.Errorf("conf: tunnel_idle 须是不少于 1m 的时长，实际 %q", c.TunnelIdle)
		}
	}
	if c.RelayRateMbit < 0 || c.RelayRateMbit > 100000 {
		return fmt.Errorf("conf: relay_rate_mbit 须在 1 与 100000 之间（不写取默认 100），实际 %d", c.RelayRateMbit)
	}
	if c.TunnelBuffer < 0 || c.TunnelBuffer > MaxTunnelBuffer {
		return fmt.Errorf("conf: tunnel_buffer 须在 1 与 %d 字节之间（不写取默认 4 MiB），实际 %d", MaxTunnelBuffer, c.TunnelBuffer)
	}
	// 写了就要生效：时长写错不静默取默认值。
	positive := func(name, v string) error {
		if v == "" {
			return nil
		}
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			return fmt.Errorf("conf: %s 须是大于 0 的时长（如 720h），实际 %q", name, v)
		}
		return nil
	}
	if c.Audit != nil {
		if err := positive("audit.keep", c.Audit.Keep); err != nil {
			return err
		}
		if err := c.Audit.UploadRate.validate("audit.upload_rate"); err != nil {
			return err
		}
		if n := c.Audit.MaxBatchesPerDevice; n != 0 && (n < 100 || n > 10_000_000) {
			return fmt.Errorf("conf: audit.max_batches_per_device 须在 100 与 10000000 之间（不写取默认 50000），实际 %d", n)
		}
	}
	if c.Presence != nil {
		if err := positive("presence.stale_after", c.Presence.StaleAfter); err != nil {
			return err
		}
	}
	if err := c.EnrollRate.validate("enroll_rate"); err != nil {
		return err
	}
	if c.Devices != nil && c.Devices.CertWarnBefore != "" {
		if d, err := time.ParseDuration(c.Devices.CertWarnBefore); err != nil || d <= 0 {
			return fmt.Errorf("conf: devices.cert_warn_before 须是大于 0 的时长（如 240h），实际 %q", c.Devices.CertWarnBefore)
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
	// 不认识的设置一律拒绝，不静默忽略（X02）：写进去的东西要么生效，要么启动失败。
	// 套件、曲线、密钥保护方式在本版本都没有可选项，写了也只会在这里被拒。
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("conf: %s 无法使用（本版本没有的设置一律拒绝）: %w", FileConfig, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("conf: %s 无法使用：末尾有多余的内容", FileConfig)
	}
	return &c, nil
}

// Save 写回配置。
func Save(dir string, c *Config) error {
	if c == nil {
		return errors.New("conf: 空配置")
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(dir, FileConfig), data, 0o644)
}

// WriteFileAtomic 把 data 写成 path：先写同目录的临时文件并落盘，再改名顶替，最后把目录落盘。
// 写到一半断电或磁盘满时，原来的文件原样还在，不会留下半截的配置让网关起不来。
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // 改名成功后它已不存在
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(perm)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return SyncDir(filepath.Dir(path))
}

// SyncDir 把目录落盘：改名之后不做这一步，断电可能丢掉这次改名。
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

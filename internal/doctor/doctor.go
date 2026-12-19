// Package doctor 实现 qiaoctl doctor 的自检（OPS-02、CL-01、CL-02、T20、T29）。
//
// 每项检查只读系统状态，不做任何修改；结果既可给人看，也可用 JSON 给脚本用。
package doctor

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/endpoint"
	"github.com/mumusds/qiao/internal/hostnet"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/peerctl"
	"github.com/mumusds/qiao/internal/preflight"
)

// Status 是一项检查的结论。
type Status string

const (
	Pass Status = "pass"
	Fail Status = "fail"
	Skip Status = "skip" // 前置条件不具备，未检查；不算通过
)

// Check 是一项检查的结果。ID 是稳定标识，脚本可以依赖。
type Check struct {
	ID     string `json:"id"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Report 是一次自检的全部结果。
type Report struct {
	OK        bool    `json:"ok"`
	Phase     string  `json:"phase"`
	NetworkID string  `json:"network_id,omitempty"`
	Name      string  `json:"name,omitempty"`
	VirtualIP string  `json:"virtual_ip,omitempty"`
	Overlay   string  `json:"overlay,omitempty"`
	DefaultV4 string  `json:"default_route_v4"`
	DefaultV6 string  `json:"default_route_v6"`
	Checks    []Check `json:"checks"`
	// Forbidden：当前账户读不了状态目录，自检没有进行。调用方据此用“无权限”的退出码，而不是“检查未通过”。
	Forbidden bool `json:"-"`
}

// Options 是自检的输入。
type Options struct {
	Dir    string
	Socket string // qiaod 本机接口的套接字；空则按 Dir 推出
	// MeshOnly 是操作者声明“仅组网可达”的本机 TCP 端口：它们若在其他接口上也可达，自检不通过（T14）。
	MeshOnly []uint16
	Tun      string
	Now      time.Time
	Nft      hostnet.Runner // 默认 hostnet.ExecNft
	Timeout  time.Duration  // 访问网关的超时，默认 5 秒
	// CertWarnBefore：隧道证书剩余有效期不足这么久时提示续证；0 取 DefaultCertWarnBefore。
	CertWarnBefore time.Duration
}

// DefaultCertWarnBefore 是证书到期提醒的默认提前量（与网关的 devices.cert_warn_before 一致）。
const DefaultCertWarnBefore = 240 * time.Hour

func (r *Report) add(id string, st Status, detail, fix string) {
	r.Checks = append(r.Checks, Check{ID: id, Status: st, Detail: detail, Fix: fix})
}

// Run 执行全部检查。
func Run(ctx context.Context, o Options) *Report {
	if o.Nft == nil {
		o.Nft = hostnet.ExecNft
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	if o.CertWarnBefore <= 0 {
		o.CertWarnBefore = DefaultCertWarnBefore
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	r := &Report{}
	r.DefaultV4, r.DefaultV6 = defaultRoutes()

	boot, err := endpoint.LoadBootstrap(o.Dir)
	if errors.Is(err, fs.ErrPermission) {
		// 状态目录仅 root 可读：读不了不等于没入网，也不该叫人去重新安装。
		r.Forbidden = true
		r.add("enrollment", Fail, "当前账户读不了状态目录 "+o.Dir+"（仅 root 可读），自检没有进行", "用 root 运行 qiaoctl doctor；不用 root 也可以用 qiaoctl peers 经本机服务查看")
		return r.finish()
	}
	if err != nil {
		r.add("enrollment", Fail, "本机尚未入网："+short(err), "运行 qiao-install client")
		return r.finish()
	}
	overlay := boot.Trust.Prefix()
	r.NetworkID, r.Overlay = boot.Trust.NetworkID, overlay.String()
	st, _ := endpoint.LoadState(o.Dir)
	if st != nil {
		r.Phase, r.Name, r.VirtualIP = string(st.Phase), st.Name, st.VirtualIP
	}
	var en *endpoint.Enrolled
	switch {
	case st == nil:
		r.add("enrollment", Fail, "已保存引导信息，但尚未提交入网申请", "重新运行 qiao-install client")
	case st.Phase == endpoint.PhasePending:
		r.add("enrollment", Fail, "入网申请已提交，等待签发端批准；本机指纹 "+st.Fingerprint, "请签发端核对指纹后批准，再运行 qiao-install client")
	case st.Phase == endpoint.PhaseRejected:
		r.add("enrollment", Fail, "入网申请被拒绝："+st.Reason, "向管理员确认后用新邀请码重新入网")
	default:
		if en, err = endpoint.LoadEnrolled(o.Dir, o.Now); err != nil {
			r.add("enrollment", Fail, "已注册身份未通过验证："+short(err), "不要手工修改状态目录；必要时重新入网")
		} else {
			r.add("enrollment", Pass, fmt.Sprintf("已注册为 %s（%s），设备绑定与证书验证通过", st.Name, st.VirtualIP), "")
			r.checkCert(en, o.Now, o.CertWarnBefore)
		}
	}

	r.checkPerms(o.Dir)
	r.checkConflicts(overlay, o.Tun)
	r.checkGateway(ctx, boot.GatewayURL, boot.GatewayPin, boot.Trust.NetworkID, o.Timeout)
	if en == nil {
		for _, id := range []string{"tun", "guard", "routes", "data-path", "state-proof", "audit"} {
			r.add(id, Skip, "入网完成后才检查", "")
		}
		return r.finish()
	}
	ip, _ := netip.ParseAddr(st.VirtualIP)
	tunOK := r.checkTun(o.Tun, ip, overlay)
	r.checkGuard(ctx, o.Nft, o.Tun, overlay)
	r.checkRoutes(o.Tun, overlay, tunOK)
	sock := ipc.SocketFor(o.Dir, cli.DefaultClientDir, o.Socket)
	live, _ := ipc.NewClient(sock).Status(ctx) // 连不上时为 nil：两项检查各自说明
	r.checkDataPath(live)
	r.checkProof(live, o.Now)
	r.checkAudit(live)
	r.checkExposure(ctx, live, ip, o.MeshOnly, peerctl.DefaultPort, probeAddrs(o.Tun, overlay))
	return r.finish()
}

// checkCert 报告本机隧道证书的剩余有效期；不足 warn 时提示续证（T19）。证书已过期时 LoadEnrolled 就已失败。
func (r *Report) checkCert(en *endpoint.Enrolled, now time.Time, warn time.Duration) {
	end := time.Unix(en.Binding.NotAfter, 0)
	left := end.Sub(now)
	detail := fmt.Sprintf("隧道证书有效至 %s（还剩 %s），绑定第 %d 版", end.Format("2006-01-02 15:04"), control.DurationText(left.Round(time.Minute)), en.Binding.BindingVersion)
	if left <= warn {
		// 不算失败：证书还有效，业务照常；提醒放进说明里。
		detail += "。即将到期：请管理员在签发端运行 qiao-admin renew --device " + en.Binding.DeviceID + "，续证后本机自动换上，连接不中断"
	}
	r.add("certificate", Pass, detail, "")
}

func (r *Report) finish() *Report {
	r.OK = true
	for _, c := range r.Checks {
		if c.Status != Pass {
			r.OK = false
		}
	}
	return r
}

func short(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

// 状态目录与其中的密钥文件只能属主访问。
func (r *Report) checkPerms(dir string) {
	var bad []string
	if fi, err := os.Stat(dir); err != nil {
		bad = append(bad, short(err))
	} else if fi.Mode().Perm()&0o077 != 0 {
		bad = append(bad, fmt.Sprintf("目录 %s 权限 %04o", dir, fi.Mode().Perm()))
	}
	// 目录列不出来（当前账户没有权限）时数到的是 0 个文件：那是没查，不是通过。
	if _, err := os.ReadDir(dir); err != nil {
		r.add("key-permissions", Skip, "列不出状态目录，没有检查其中的密钥文件："+short(err), "用 root 运行 qiaoctl doctor")
		return
	}
	n := 0
	for _, pat := range []string{"*.key", "invite.pending", "unlock.local"} {
		files, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, f := range files {
			fi, err := os.Lstat(f)
			if err != nil {
				continue
			}
			n++
			if fi.Mode()&fs.ModeSymlink != 0 || fi.Mode().Perm()&0o077 != 0 {
				bad = append(bad, fmt.Sprintf("%s 权限 %04o", filepath.Base(f), fi.Mode().Perm()))
			}
		}
	}
	if len(bad) > 0 {
		r.add("key-permissions", Fail, strings.Join(bad, "；"), "chmod 700 状态目录，chmod 600 其中的密钥文件")
		return
	}
	r.add("key-permissions", Pass, fmt.Sprintf("状态目录与 %d 个秘密文件仅属主可访问", n), "")
}

func (r *Report) checkConflicts(overlay netip.Prefix, tun string) {
	nets, err := preflight.LocalNets()
	if err != nil {
		r.add("overlay-conflict", Fail, "读取本机网络失败："+short(err), "")
		return
	}
	cs := preflight.FindConflicts(overlay, nets, tun)
	if len(cs) == 0 {
		r.add("overlay-conflict", Pass, fmt.Sprintf("组网网段 %s 与本机已有网络没有重叠", overlay), "")
		return
	}
	var parts []string
	for _, c := range cs {
		parts = append(parts, c.String())
	}
	r.add("overlay-conflict", Fail, strings.Join(parts, "；"), "调整冲突的本机网络，或让管理员为组网换一个网段")
}

func (r *Report) checkGateway(ctx context.Context, url, pin, network string, timeout time.Duration) {
	c, err := control.NewClient(url, pin)
	if err != nil {
		r.add("gateway", Fail, short(err), "")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	h, err := c.Health(ctx)
	switch {
	case errors.Is(err, control.ErrPin):
		r.add("gateway", Fail, "网关出示的 TLS 公钥与引导信息登记的不符（可能有人冒充网关）", "不要继续；向管理员带外核对")
	case errors.Is(err, control.ErrNegotiate):
		// X02“让一端降级”：对端或中间设备只给经典组、只到 TLS 1.2。不是网络问题，也不会退回经典组再连。
		r.add("gateway", Fail, strings.TrimPrefix(short(err), "control: "),
			"核对网关是否与本机同一版本；检查到网关之间有没有改写 TLS 的设备（代理、防火墙的 TLS 检查），让它直接放行；不要为了连上而改用经典组")
	case err != nil:
		r.add("gateway", Fail, "网关控制通路不可达："+short(err), "检查到 "+url+" 的网络与防火墙")
	case h.NetworkID != network:
		r.add("gateway", Fail, "网关报告的网络标识与本机不同", "")
	default:
		r.add("gateway", Pass, fmt.Sprintf("网关控制通路可达，TLS 公钥与登记值一致；%s · %s（混合后量子，ADR 0023）", tls.VersionName(h.TLSVersion), h.TLSGroup), "")
	}
}

func (r *Report) checkTun(tun string, ip netip.Addr, overlay netip.Prefix) bool {
	ifc, err := net.InterfaceByName(tun)
	if err != nil {
		r.add("tun", Fail, "隧道接口 "+tun+" 不存在（qiaod 未运行？）", "启动 qiaod")
		return false
	}
	want := netip.PrefixFrom(ip, overlay.Bits()).String()
	addrs, _ := ifc.Addrs()
	var v4 []string
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			v4 = append(v4, p.String())
		}
	}
	if ifc.Flags&net.FlagUp == 0 || len(v4) != 1 || v4[0] != want {
		r.add("tun", Fail, fmt.Sprintf("隧道接口 %s 状态不对：地址 %v，应为 %s 且已启用", tun, v4, want), "重启 qiaod")
		return false
	}
	r.add("tun", Pass, fmt.Sprintf("隧道接口 %s 已启用，地址 %s，MTU %d", tun, want, ifc.MTU), "")
	return true
}

func (r *Report) checkGuard(ctx context.Context, nft hostnet.Runner, tun string, overlay netip.Prefix) {
	if err := hostnet.VerifyGuard(ctx, nft, hostnet.GuardConfig{TunName: tun, Overlay: overlay}); err != nil {
		r.add("guard", Fail, "出站保护规则读回不符："+short(err), "以 root 运行本检查；规则确实缺失时重启 qiaod")
		return
	}
	r.add("guard", Pass, "出站保护已装入内核：组网地址的流量不走隧道就丢弃", "")
}

type route4 struct {
	iface string
	dst   netip.Prefix
}

func routes4() ([]route4, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []route4
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) < 8 {
			continue
		}
		d, err1 := strconv.ParseUint(p[1], 16, 32)
		m, err2 := strconv.ParseUint(p[7], 16, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		// 内核按主机字节序打印网络序的值：小端机器上低字节在前。
		addr := netip.AddrFrom4([4]byte{byte(d), byte(d >> 8), byte(d >> 16), byte(d >> 24)})
		bits := 0
		for x := uint32(m); x != 0; x &= x - 1 {
			bits++
		}
		out = append(out, route4{iface: p[0], dst: netip.PrefixFrom(addr, bits)})
	}
	return out, sc.Err()
}

// defaultRoutes 给出当前 IPv4、IPv6 默认路由所在的接口，供安装前后比对。
func defaultRoutes() (v4, v6 string) {
	v4, v6 = "无", "无"
	if rs, err := routes4(); err == nil {
		var ifs []string
		for _, x := range rs {
			if x.dst.Bits() == 0 {
				ifs = append(ifs, x.iface)
			}
		}
		if len(ifs) > 0 {
			v4 = strings.Join(ifs, ",")
		}
	}
	if ifs := v6Defaults(); len(ifs) > 0 {
		v6 = strings.Join(ifs, ",")
	}
	return
}

func v6Defaults() []string {
	data, err := os.ReadFile("/proc/net/ipv6_route")
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		p := strings.Fields(l)
		// 目的 前缀长 源 源前缀长 下一跳 度量 引用 使用 标志 接口
		if len(p) == 10 && p[1] == "00" && p[9] != "lo" {
			flags, _ := strconv.ParseUint(p[8], 16, 32)
			if flags&0x200 == 0 { // RTF_REJECT：不可达占位，不算默认路由
				out = append(out, p[9])
			}
		}
	}
	return out
}

// 隧道接口上只能有组网网段这一条路由；默认路由（IPv4 与 IPv6）不能指向隧道。
func (r *Report) checkRoutes(tun string, overlay netip.Prefix, tunOK bool) {
	if !tunOK {
		r.add("routes", Skip, "隧道接口不正常，未检查路由", "")
		return
	}
	rs, err := routes4()
	if err != nil {
		r.add("routes", Fail, "读取路由表失败："+short(err), "")
		return
	}
	var bad []string
	found := false
	for _, x := range rs {
		if x.iface != tun {
			continue
		}
		if x.dst == overlay {
			found = true
		} else {
			bad = append(bad, "隧道接口上有多余路由 "+x.dst.String())
		}
	}
	if !found {
		bad = append(bad, "缺少组网网段路由 "+overlay.String())
	}
	for _, ifc := range v6Defaults() {
		if ifc == tun {
			bad = append(bad, "IPv6 默认路由指向了隧道接口")
		}
	}
	if len(bad) > 0 {
		r.add("routes", Fail, strings.Join(bad, "；"), "重启 qiaod；若仍如此请保留 doctor 输出并报告")
		return
	}
	r.add("routes", Pass, fmt.Sprintf("只有 %s 经隧道；默认路由 IPv4 走 %s、IPv6 走 %s，未被改动", overlay, r.DefaultV4, r.DefaultV6), "")
}

// 数据路径（NET-01）：到网关隧道的会话，以及到每个有规则的对端的路径。
// 任何一个对端既不能直连也不能经网关中继时，明确报告“没有可用数据路径”。
func (r *Report) checkDataPath(st *ipc.Status) {
	if st == nil {
		r.add("data-path", Fail, "连不上本机服务 qiaod（服务未运行，或当前账户无权查看）", "启动 qiaod；非 root 账户须属于可查看的组")
		return
	}
	var parts, down []string
	direct, relay := 0, 0
	related, idle := 0, 0
	for _, p := range st.Peers {
		// 成员目录里的条目（与本机没有规则）本来就不建立数据路径，不计入。
		if !p.Related {
			continue
		}
		// 尚未连接：与它还没有申请或授权往来，本机不主动探测（ADR 0016）。这不是故障，不计入。
		if p.Path == ipc.PathIdle {
			idle++
			continue
		}
		related++
		switch p.Path {
		case "direct":
			direct++
		case "relay":
			relay++
		default:
			if p.Reason != "" {
				down = append(down, p.IP+"（"+p.Reason+"）")
			} else {
				down = append(down, p.IP)
			}
		}
	}
	parts = append(parts, fmt.Sprintf("有规则的对端 %d 个：直连 %d，经自有网关中继 %d，无可用路径 %d", related, direct, relay, len(down)))
	if idle > 0 {
		parts = append(parts, fmt.Sprintf("另有 %d 台设备尚未连接（还没有申请或授权往来，发出申请时建立）", idle))
	}
	if st.LastSyncError != "" {
		parts = append(parts, "最近一次策略同步失败（沿用本机已验证的规则）")
	}
	switch {
	case st.NoDataPath:
		r.add("data-path", Fail, ipc.NoDataPathText+"。"+strings.Join(parts, "；"), ipc.NoDataPathFix)
	case len(down) > 0 && st.Relay == ipc.RelayOff:
		r.add("data-path", Fail, "没有可用数据路径："+strings.Join(down, "、")+" 直连不通，网关没有开启中继。"+strings.Join(parts, "；"),
			"确认对端在线；直连不通的设备之间需要中继：在网关配置里开启 relay")
	case len(down) > 0 && st.Relay == ipc.RelayUnreachable:
		r.add("data-path", Fail, "没有可用数据路径："+strings.Join(down, "、")+" 直连不通，到网关隧道的会话也不通，无法中继。"+strings.Join(parts, "；"),
			"检查本机到网关隧道端口（UDP）的网络；网关的控制服务可达不代表数据路径可用")
	case len(down) > 0:
		r.add("data-path", Fail, "没有可用数据路径："+strings.Join(down, "、")+" 直连与经网关中继都不通（对端可能离线，或网关未提供中继）。"+strings.Join(parts, "；"),
			"确认对端在线；确认网关开启了中继")
	case st.Gateway != "connected":
		r.add("data-path", Fail, "到网关隧道的会话不通：现有直连不受影响，但直连一旦失效将没有中继可用。"+strings.Join(parts, "；"),
			"检查本机到网关隧道端口（UDP）的网络")
	case st.Relay == ipc.RelayOff:
		r.add("data-path", Pass, "到网关隧道的会话正常，网关没有开启中继（直连一旦失效将没有可用数据路径）。"+strings.Join(parts, "；"), "")
	default:
		r.add("data-path", Pass, "到网关隧道的会话正常，可经网关中继。"+strings.Join(parts, "；"), "")
	}
}

// checkProof 报告中央状态证明（POL-05）。没有有效证明时业务访问全部暂停，这是设计行为，
// 但使用者需要知道原因在签名器或网关一侧，而不是本机规则。
func (r *Report) checkProof(st *ipc.Status, now time.Time) {
	if st == nil {
		r.add("state-proof", Skip, "连不上本机服务 qiaod", "启动 qiaod")
		return
	}
	fix := "确认状态签名器（管理端的 qiao-admin signer）在运行且能连到网关，本机能连到网关；恢复后自动续上"
	left := time.Unix(st.ProofValidUntil, 0).Sub(now)
	switch {
	case st.ProofValidUntil == 0 || left <= 0:
		why := st.ProofProblem
		if why == "" {
			why = "证明已过截止时间"
		}
		r.add("state-proof", Fail, "没有有效的中央状态证明，业务访问全部暂停："+why, fix)
	case st.Halt != "":
		r.add("state-proof", Fail, "业务访问全部暂停："+st.Halt, "按原因校正本机时钟（NTP），或腾出本机库所在磁盘；恢复后自动放开")
	case st.Unfinished != "":
		r.add("state-proof", Fail, "最近一次规则下发未完成，相关范围保持阻断："+st.Unfinished, "查看 qiaod 日志；问题消除后自动重试")
	case st.Storage == ipc.StorageGateway:
		detail := ipc.StorageGatewayText
		if t := ipc.SafeDeadline(st, now); t != "" {
			detail += "；" + t
		}
		r.add("state-proof", Fail, detail, ipc.StorageGatewayFix)
	case st.Signer == ipc.SignerLate:
		r.add("state-proof", Fail, ipc.SignerLateText(st, now)+fmt.Sprintf("（提交序号 %d）", st.ProofSequence), fix)
	case st.Control == ipc.ControlOffline:
		r.add("state-proof", Pass, fmt.Sprintf("中央状态证明有效（提交序号 %d）；控制面离线，无法续取：%s", st.ProofSequence, ipc.SafeDeadline(st, now)), "")
	default:
		r.add("state-proof", Pass, fmt.Sprintf("中央状态证明有效，还剩 %s（提交序号 %d）；到期前由同步自动续取", control.DurationText(left), st.ProofSequence), "")
	}
}

// checkAudit 报告本机库能否写入与审计队列（T12、AUD-04、规格 L322 的三种：本地已无法记账、中央积压、队列即将满）。
// 即将满只提醒，不算未通过。
func (r *Report) checkAudit(st *ipc.Status) {
	if st == nil {
		r.add("audit", Skip, "连不上本机服务 qiaod", "启动 qiaod")
		return
	}
	if st.Storage == ipc.StorageLocal {
		r.add("audit", Fail, ipc.StorageLocalText, ipc.StorageLocalFix)
		return
	}
	text, fix := ipc.AuditText(st)
	switch {
	case st.Audit.Full || st.Audit.Backlog:
		r.add("audit", Fail, text, fix)
	case text != "":
		r.add("audit", Pass, text, fix)
	case st.Audit.Unsent > 0:
		r.add("audit", Pass, fmt.Sprintf("本机库可写；%d 批审计日志等下次同步后上传", st.Audit.Unsent), "")
	default:
		r.add("audit", Pass, "本机库可写；审计日志都已传到网关", "")
	}
}

// rogue 模拟“端点 A 已失陷、攻击者有 A 的 root”（规格 T08）：用 A 自己的状态目录与解锁材料取出
// A 的隧道密钥和证书，不经 qiao 的任何策略层，直接用裁剪后的隧道代码起一个节点，两个方向的防火墙全部放开。
// 实验网据此检查：对端（B、C）只按自己的规则与已验证的绑定放行，A 一方怎样改都开不了对端没批的口子。
//
// 仅供 test/integration 使用，不进发行包。私钥只在本进程内存里，不写盘、不打印。
//
// 用法: rogue --dir A的状态目录 --unlock-file 解锁文件 --listen 地址:端口 --tun 接口名 --peer 组网地址=底层地址:端口 …
//
//	[--route 前缀=经由的组网地址 …]   把内层目的在前缀里的包经这个对端的隧道送出（上游的 tun.unsafe_routes），
//	                                    用来检查对端不会把解密后目的不是它自己的包转发出去（CL-04）。
//	                                    上游在发送一侧就会丢掉内层目的不在对端证书网络里的包；要让包真的送到对端，
//	                                    构建时用 go build -overlay 换一份去掉出站检查的 firewall.go（见 m2b/interrupt_lab.sh），
//	                                    即攻击者改了自己的程序
//	[--foreign-ca]                     不用网络的根证书：自己生成一张同名、同网段的根，给 A 的编号、地址与隧道公钥另签一张证书，
//	                                    用来检查对端不接受不受信根签的证书（X01）
//	[--lighthouse 组网地址=底层地址:端口 …]  向这个灯塔（网关）报告本机的候选地址与中继，和真的端点一样
//	[--relay 组网地址 …]               向灯塔报告“本机的中继是这些”：被攻破的成员报一个名单外的中继，
//	                                    用来检查别的端点只用名单里的中继（qiao.relay_allow，只有自有网关）
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
	nebula "github.com/mumusds/qiao/third_party/nebula"
	"github.com/mumusds/qiao/third_party/nebula/cert"
	"github.com/mumusds/qiao/third_party/nebula/config"
	"github.com/mumusds/qiao/third_party/nebula/logging"
	"github.com/mumusds/qiao/third_party/nebula/util"
)

type peers []string

func (p *peers) String() string     { return strings.Join(*p, ",") }
func (p *peers) Set(v string) error { *p = append(*p, v); return nil }

func main() {
	dir := flag.String("dir", "", "失陷端点的状态目录")
	unlock := flag.String("unlock-file", "", "该端点的解锁文件")
	listen := flag.String("listen", "", "底层监听 地址:端口")
	tun := flag.String("tun", "rogue0", "新建的隧道接口名")
	var ps peers
	flag.Var(&ps, "peer", "静态对端：组网地址=底层地址:端口，可重复")
	var rs peers
	flag.Var(&rs, "route", "经对端转送：前缀=经由的组网地址，可重复")
	foreign := flag.Bool("foreign-ca", false, "用自己生成的根另签一张证书（不受信的根）")
	var lhs peers
	flag.Var(&lhs, "lighthouse", "灯塔：组网地址=底层地址:端口，可重复")
	var relays peers
	flag.Var(&relays, "relay", "向灯塔报告的本机中继（组网地址），可重复")
	flag.Parse()
	if err := run(*dir, *unlock, *listen, *tun, ps, rs, lhs, relays, *foreign); err != nil {
		fmt.Fprintln(os.Stderr, "rogue:", err)
		os.Exit(1)
	}
}

func run(dir, unlockFile, listen, tun string, ps, rs, lhs, relays peers, foreign bool) error {
	secret, _, err := cli.Unlock(dir, unlockFile, false)
	if err != nil {
		return err
	}
	key, err := keystore.LoadTunnel(filepath.Join(dir, "tunnel.key"), secret)
	if err != nil {
		return fmt.Errorf("解不开隧道密钥：%w", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "bootstrap.json"))
	if err != nil {
		return err
	}
	var boot core.Bootstrap
	if err := json.Unmarshal(raw, &boot); err != nil {
		return err
	}
	caPEM := boot.Trust.CACertPEM
	if foreign {
		if certPEM, caPEM, err = foreignCert(certPEM, caPEM); err != nil {
			return err
		}
	}
	ln, err := netip.ParseAddrPort(listen)
	if err != nil {
		return fmt.Errorf("--listen：%w", err)
	}
	hosts := map[string]any{}
	for _, p := range ps {
		vip, under, ok := strings.Cut(p, "=")
		if !ok {
			return fmt.Errorf("--peer 须为 组网地址=底层地址:端口：%s", p)
		}
		hosts[vip] = []string{under}
	}
	lighthouses := []string{} // 不写时为空列表：上游不接受 null
	for _, p := range lhs {
		vip, under, ok := strings.Cut(p, "=")
		if !ok {
			return fmt.Errorf("--lighthouse 须为 组网地址=底层地址:端口：%s", p)
		}
		hosts[vip] = []string{under}
		lighthouses = append(lighthouses, vip)
	}
	var routes []any
	for _, r := range rs {
		pfx, via, ok := strings.Cut(r, "=")
		if !ok {
			return fmt.Errorf("--route 须为 前缀=经由的组网地址：%s", r)
		}
		routes = append(routes, map[string]any{"route": pfx, "via": via})
	}
	open := []any{map[string]any{"port": "any", "proto": "any", "host": "any"}}
	cfg := map[string]any{
		"pki":             map[string]any{"ca": caPEM, "cert": string(certPEM), "key": string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, key.PrivateForTunnel()))},
		"cipher":          "aes",
		"listen":          map[string]any{"host": ln.Addr().String(), "port": int(ln.Port())},
		"tun":             map[string]any{"dev": tun, "mtu": 1300, "unsafe_routes": routes},
		"static_host_map": hosts,
		"lighthouse":      map[string]any{"am_lighthouse": false, "hosts": lighthouses, "interval": 10},
		"relay":           map[string]any{"relays": append([]string{}, relays...), "use_relays": true, "am_relay": false},
		"punchy":          map[string]any{"punch": true, "respond": true},
		"logging":         map[string]any{"level": "info", "format": "text"},
		"firewall":        map[string]any{"inbound_action": "drop", "outbound_action": "drop", "inbound": open, "outbound": open},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	l := logging.NewLogger(os.Stdout)
	c := config.NewC(l)
	if err := c.LoadString(string(b)); err != nil {
		return err
	}
	if err := logging.ApplyConfig(l, c); err != nil {
		return err
	}
	ctrl, err := nebula.Main(c, false, "rogue", l, nil)
	if err != nil {
		util.LogWithContextIfNeeded("启动失败", err, l)
		return err
	}
	if err := ctrl.Start(); err != nil {
		return err
	}
	fmt.Println("READY")
	go ctrl.ShutdownBlock()
	return ctrl.Wait()
}

// foreignCert 生成一张与网络根同名、同网段的自签根，用它给原证书的编号、地址与公钥另签一张证书。
// 返回新证书与“新根 + 网络根”：本节点两张根都信，对端只信网络根。
func foreignCert(certPEM []byte, caPEM string) ([]byte, string, error) {
	real, _, err := cert.UnmarshalCertificateFromPEM(certPEM)
	if err != nil {
		return nil, "", err
	}
	netCA, _, err := cert.UnmarshalCertificateFromPEM([]byte(caPEM))
	if err != nil {
		return nil, "", err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	sign := func(tbs []byte) ([]byte, error) { return ed25519.Sign(priv, tbs), nil }
	now := time.Now()
	ca, err := nebcert.NewCA(netCA.Name(), netCA.Networks()[0], pub, now.Add(-time.Hour), now.Add(24*time.Hour), sign)
	if err != nil {
		return nil, "", err
	}
	c, err := nebcert.Issue(ca, sign, nebcert.Request{DeviceID: real.Name(), VirtualIP: real.Networks()[0].Addr(),
		TunnelPublicKey: real.PublicKey(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(12 * time.Hour)})
	if err != nil {
		return nil, "", err
	}
	cp, err := c.MarshalPEM()
	if err != nil {
		return nil, "", err
	}
	fp, err := ca.MarshalPEM()
	if err != nil {
		return nil, "", err
	}
	return cp, string(fp) + caPEM, nil
}

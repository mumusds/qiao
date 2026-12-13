package doctor

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/ipc"
)

// 对外暴露检查（CL-04、T14）：组网只管得住经隧道接口进来的流量。一个服务如果监听在通配地址上，
// 局域网里的其他主机不经组网、不经任何授权也连得到它——这类旁路须有明确诊断。

type listener struct {
	Addr netip.Addr
	Port uint16
	V6   bool
}

// parseProcNet 解析 /proc/net/tcp 或 tcp6 的内容，取出处于监听状态的套接字。
func parseProcNet(r io.Reader, v6 bool) ([]listener, error) {
	var out []listener
	sc := bufio.NewScanner(r)
	sc.Scan() // 表头
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "0A" { // 0A = TCP_LISTEN
			continue
		}
		host, port, ok := strings.Cut(f[1], ":")
		raw, err := hex.DecodeString(host)
		p, perr := strconv.ParseUint(port, 16, 16)
		if !ok || err != nil || perr != nil || (len(raw) != 4 && len(raw) != 16) {
			return nil, fmt.Errorf("doctor: 解析不了监听地址 %q", f[1])
		}
		// 内核按主机字节序逐个 32 位字打印：每 4 个字节反转一次。
		for i := 0; i+4 <= len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		a, _ := netip.AddrFromSlice(raw)
		out = append(out, listener{Addr: a.Unmap(), Port: uint16(p), V6: v6})
	}
	return out, sc.Err()
}

func readListeners() ([]listener, error) {
	var all []listener
	for _, f := range []struct {
		path string
		v6   bool
	}{{"/proc/net/tcp", false}, {"/proc/net/tcp6", true}} {
		fh, err := os.Open(f.path)
		if err != nil {
			if f.v6 {
				continue // 没有 IPv6
			}
			return nil, err
		}
		ls, err := parseProcNet(fh, f.v6)
		fh.Close()
		if err != nil {
			return nil, err
		}
		all = append(all, ls...)
	}
	return all, nil
}

// dockerPublished 找出正在运行的容器发布代理（docker-proxy）占用的宿主端口。读不到进程表时 ok 为假。
func dockerPublished() (ports []uint16, ok bool) {
	dirs, err := filepath.Glob("/proc/[0-9]*/cmdline")
	if err != nil || len(dirs) == 0 {
		return nil, false
	}
	for _, d := range dirs {
		data, err := os.ReadFile(d)
		if err != nil {
			continue
		}
		args := strings.Split(string(data), "\x00")
		if len(args) == 0 || !strings.HasSuffix(args[0], "docker-proxy") {
			continue
		}
		for i, a := range args {
			if a == "-host-port" && i+1 < len(args) {
				if p, err := strconv.ParseUint(args[i+1], 10, 16); err == nil {
					ports = append(ports, uint16(p))
				}
			}
		}
	}
	return ports, true
}

// probeTimeout 是本机自测连一个地址的时限。连本机自己的地址，有监听或转发时立即连上，没有时立即被拒；
// 只有被防火墙丢弃的才等满。
const probeTimeout = 300 * time.Millisecond

// probeAddrs 列出本机“其他接口”上的单播地址：去掉回环、链路本地与组网段地址，以及隧道接口上的全部地址。
func probeAddrs(tun string, overlay netip.Prefix) []netip.Addr {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, ifc := range ifs {
		if ifc.Name == tun || ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			pfx, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := pfx.Addr().Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || overlay.Contains(ip) {
				continue
			}
			out = append(out, ip)
		}
	}
	return out
}

// probeMeshOnly 从本机去连每个“仅组网可达”端口在其他接口地址上的入口，连得上的就是旁路（T14）。
// 监听清单看不出只经地址转换（DNAT）发布的端口：手写的端口转发、不占住宿主端口的容器运行时只有转换规则，
// 没有监听进程，读这些规则又要特权（实验网里的 Docker 29 关掉用户态代理时仍由 dockerd 占住宿主端口，监听清单看得到）。
// 这里不读规则，直接试连：按 Docker 的写法，发往本机地址的连接在 OUTPUT 上也做同样的转换，所以本机试连与别的主机
// 来连走到同一个容器；只对外来连接做的转换，本机试连看不到。只连本机自己的地址，包经回环，不出物理口，不是外连（dev/15）。
// 本机防火墙只挡外来连接时，这里仍会连上：结论偏严，诊断里写明是本机自测，请从别的主机核对。
func probeMeshOnly(ctx context.Context, addrs []netip.Addr, ports []uint16, dial func(ctx context.Context, ap netip.AddrPort) bool) []string {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []string
	)
	for _, p := range ports {
		for _, a := range addrs {
			wg.Add(1)
			go func(ap netip.AddrPort) {
				defer wg.Done()
				if dial(ctx, ap) {
					mu.Lock()
					out = append(out, fmt.Sprintf("TCP %d 经 %s 连得上（本机自测）", ap.Port(), ap.Addr()))
					mu.Unlock()
				}
			}(netip.AddrPortFrom(a, p))
		}
	}
	wg.Wait()
	sort.Strings(out)
	return out
}

func dialProbe(ctx context.Context, ap netip.AddrPort) bool {
	d := net.Dialer{Timeout: probeTimeout}
	c, err := d.DialContext(ctx, "tcp", ap.String())
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// exposure 的判定：
//   - 声明为“仅组网可达”的端口（Options.MeshOnly）若监听在通配地址或组网地址以外的非回环地址上：未通过。
//   - 已在入口里批准的端口若监听在通配地址上：通过，但写明它在其他接口同样可达。
//   - 其余通配监听只列出，供操作者自己判断。
func exposureFindings(ls []listener, self netip.Addr, meshOnly, granted map[uint16]bool, control uint16) (fail, warn, info []string) {
	seen := map[string]bool{}
	for _, l := range ls {
		if l.Addr.IsLoopback() || l.Addr == self || l.Port == control {
			continue
		}
		where := l.Addr.String()
		if l.Addr.IsUnspecified() {
			where = "所有接口"
			if l.V6 {
				where = "所有接口（含 IPv6）"
			}
		}
		item := fmt.Sprintf("TCP %d 监听在%s", l.Port, where)
		if seen[item] {
			continue
		}
		seen[item] = true
		switch {
		case meshOnly[l.Port]:
			fail = append(fail, item)
		case granted[l.Port]:
			warn = append(warn, item)
		case l.Addr.IsUnspecified():
			info = append(info, strconv.Itoa(int(l.Port)))
		}
	}
	sort.Strings(fail)
	sort.Strings(warn)
	return
}

// grantedPorts 给出入口里已批准的 TCP 端口。监听清单只有 TCP：UDP 的授权不说明同号的 TCP 端口；
// “全部端口”的授权覆盖每一个 TCP 监听。
func grantedPorts(st *ipc.Status, ls []listener) map[uint16]bool {
	granted := map[uint16]bool{}
	if st == nil {
		return granted
	}
	for _, row := range st.Inbound {
		if row.Stage != ipc.StageAllowed && row.Stage != ipc.StageWaitNotify && row.Stage != ipc.StageSuspended {
			continue
		}
		switch row.Proto {
		case "tcp":
			granted[row.Port] = true
		case core.ProtoAny:
			for _, l := range ls {
				granted[l.Port] = true
			}
		}
	}
	return granted
}

func (r *Report) checkExposure(ctx context.Context, st *ipc.Status, self netip.Addr, meshOnly []uint16, control uint16, probes []netip.Addr) {
	ls, err := readListeners()
	if err != nil {
		r.add("exposure", Skip, "读不到本机监听清单："+short(err), "")
		return
	}
	mo := map[uint16]bool{}
	for _, p := range meshOnly {
		mo[p] = true
	}
	granted := grantedPorts(st, ls)
	fail, warn, info := exposureFindings(ls, self, mo, granted, control)
	// 监听清单里没有暴露的声明端口，再从本机试连一次（经地址转换发布的端口只有这样才看得出来）。
	listed := map[uint16]bool{}
	for _, l := range ls {
		if mo[l.Port] && !l.Addr.IsLoopback() && l.Addr != self && l.Port != control {
			listed[l.Port] = true
		}
	}
	var rest []uint16
	for _, p := range meshOnly {
		if !listed[p] && p != control {
			rest = append(rest, p)
		}
	}
	probed := probeMeshOnly(ctx, probes, rest, dialProbe)
	fail = append(fail, probed...)
	var parts []string
	if len(warn) > 0 {
		parts = append(parts, "已批准的入口端口在组网之外同样可达："+strings.Join(warn, "；")+"。组网的授权与撤回管不到这些路径")
	}
	if len(info) > 0 {
		parts = append(parts, "其他监听在所有接口上的端口："+strings.Join(info, "、"))
	}
	if ports, ok := dockerPublished(); !ok {
		parts = append(parts, "容器发布端口：未检查（读不到进程表）")
	} else if len(ports) > 0 {
		var ps []string
		for _, p := range ports {
			ps = append(ps, strconv.Itoa(int(p)))
		}
		parts = append(parts, "容器发布到宿主的端口（绕过本机防火墙的常见入口）："+strings.Join(ps, "、"))
	}
	fix := "让服务只监听组网地址 " + self.String() + "（或回环地址），或用本机防火墙挡住其他接口；IPv6 不经组网，须单独处理"
	if len(probed) > 0 {
		fix += "。没有监听却连得上的，多半是容器或端口转发经地址转换发布的：容器端口只发布到组网地址或回环（如 -p " + self.String() + ":端口:容器端口）；本机自测连得上而你认为外面连不上的，请从别的主机核对"
	}
	switch {
	case len(fail) > 0:
		r.add("exposure", Fail, "声明为仅组网可达的服务在其他接口也可达："+strings.Join(fail, "；")+"。"+strings.Join(parts, "；"), fix)
	case len(parts) > 0:
		r.add("exposure", Pass, "没有违反“仅组网可达”声明。提示："+strings.Join(parts, "；"), fix)
	default:
		r.add("exposure", Pass, "没有监听在所有接口上的服务", "")
	}
}

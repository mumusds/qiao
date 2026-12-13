package hostnet

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Route 是内核路由表里的一条 IPv4 单播路由。
type Route struct {
	Prefix netip.Prefix
	Iface  string // 出口接口名；查不到时为空
	Table  uint32
}

// PolicyRoutesV4 只读地转储主表与 local 表之外的全部 IPv4 单播路由（策略路由用的那些表）。不需要特权，不改任何东西。
// 主表在 /proc/net/route 里就有，local 表只是本机地址与广播地址，都不在这里重复。
// 预检查用它补上“VPN 只把路由放进别的路由表”这一类网段冲突（CL-02、OPS-05）。
func PolicyRoutesV4() ([]Route, error) {
	rib, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, unix.AF_INET)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	names := map[uint32]string{}
	var out []Route
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
			continue
		}
		rt := (*unix.RtMsg)(unsafe.Pointer(&m.Data[0]))
		if rt.Family != unix.AF_INET || rt.Type != unix.RTN_UNICAST || rt.Dst_len > 32 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			return nil, err
		}
		table := uint32(rt.Table)
		var dst [4]byte
		var oif uint32
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_DST:
				if len(a.Value) == 4 {
					copy(dst[:], a.Value)
				}
			case unix.RTA_OIF:
				if len(a.Value) == 4 {
					oif = binary.NativeEndian.Uint32(a.Value)
				}
			case unix.RTA_TABLE:
				if len(a.Value) == 4 {
					table = binary.NativeEndian.Uint32(a.Value)
				}
			}
		}
		if table == unix.RT_TABLE_MAIN || table == unix.RT_TABLE_LOCAL {
			continue
		}
		name, ok := names[oif]
		if !ok && oif != 0 {
			if ifc, err := net.InterfaceByIndex(int(oif)); err == nil {
				name = ifc.Name
			}
			names[oif] = name
		}
		out = append(out, Route{Prefix: netip.PrefixFrom(netip.AddrFrom4(dst), int(rt.Dst_len)).Masked(), Iface: name, Table: table})
	}
	return out, nil
}

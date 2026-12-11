# 出站记录（SC-04、PRIV-01、L328）。须在 lib/lab.sh 之后 source。
#
# 实验网外加一台“外网桩” X（同一网桥上的 192.0.2.254）。被记录的命名空间都把默认路由与 DNS
# （/etc/netns/<命名空间>/resolv.conf，ip netns exec 会把它挂到 /etc/resolv.conf）指向 X。
# 程序若试图访问公网或做 DNS 解析，包会真的从 eth0 发出并被记下；没有默认路由时，这类尝试在本机就失败，看不见。
#
# 记录：各命名空间装一张 inet lab_egress 表，挂在 postrouting 钩子的末尾（出站保护与实验的阻断规则之后），
# 只记真正离开本机的包。只记本机发起的方向（ct direction original）：别人连进来的应答不算本机外连。
# 键是“目的地址 . 端口”：TCP（t4）、UDP（u4）各一个动态集合；ICMP 差错（内核对来包的应答，连接跟踪记为 related）
# 按“目的地址 . 类型 . 代码”（e4）；其他协议按“目的地址 . 协议号”（o4）。
# 组网业务走隧道接口，不经 eth0，不在记录里；组网段的包若从 eth0 发出，就是明文泄漏，照样被记下。
# 外网桩另记一份到达它的包（来源 . 目的 . 协议 . 端口），作为旁证。
# IPv6：本容器的内核没有 IPv6（/proc/sys/net/ipv6 不存在），只记 IPv4；IPv6 出站归真机。
#
# egress_up 主机…：建外网桩、改路由与 DNS、装记录表。egress_mark 阶段：把各集合存到 $W/egress/<阶段>/ 再清空。
# egress_list：列出某阶段某主机记下的一个集合。egress_down：撤掉以上全部（lab_cleanup 之前调用）。
EGX_NS=qiao-x
EGX_IF=qlab-x
EGX_IP="${LAB_UNDERLAY}.254"
EGX_MAC=02:00:00:00:00:fe   # 固定：实验网的命名空间跨运行保留，换了 MAC 的桩会被旧的邻居表项挡在外面
declare -A EGX_HOSTS=()   # 主机 → 命名空间
EGX_PHASES=()

egress_up() {
  ip netns list 2>/dev/null | grep -qw "$EGX_NS" || ip netns add "$EGX_NS"
  if ! ip link show "$EGX_IF" >/dev/null 2>&1; then
    ip link add "$EGX_IF" type veth peer name eth0 netns "$EGX_NS"
    ip link set "$EGX_IF" master "$LAB_BRIDGE"
  fi
  ip link set "$EGX_IF" up
  ip -n "$EGX_NS" link set lo up
  ip -n "$EGX_NS" link set eth0 address "$EGX_MAC"
  ip -n "$EGX_NS" link set eth0 up
  ip -n "$EGX_NS" addr replace "$EGX_IP/24" dev eth0
  in_ns "$EGX_NS" nft -f - <<'NFT'
table inet lab_egress {
  set tu { type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags dynamic; }
  set ot { type ipv4_addr . ipv4_addr . inet_proto; flags dynamic; }
  chain pre {
    type filter hook prerouting priority -300; policy accept;
    iifname "eth0" meta l4proto tcp add @tu { ip saddr . ip daddr . meta l4proto . tcp dport }
    iifname "eth0" meta l4proto udp add @tu { ip saddr . ip daddr . meta l4proto . udp dport }
    iifname "eth0" meta nfproto ipv4 meta l4proto != { tcp, udp } add @ot { ip saddr . ip daddr . meta l4proto }
  }
}
NFT
  local h ns
  for h in "$@"; do
    ns="$(lab_ns "$h")"; EGX_HOSTS[$h]="$ns"
    ip -n "$ns" neigh flush to "$EGX_IP" 2>/dev/null || true
    ip -n "$ns" route replace default via "$EGX_IP" dev eth0
    mkdir -p "/etc/netns/$ns"; echo "nameserver $EGX_IP" >"/etc/netns/$ns/resolv.conf"
    in_ns "$ns" nft -f - <<'NFT'
table inet lab_egress {
  set t4 { type ipv4_addr . inet_service; flags dynamic; }
  set u4 { type ipv4_addr . inet_service; flags dynamic; }
  set e4 { type ipv4_addr . icmp_type . icmp_code; flags dynamic; }
  set o4 { type ipv4_addr . inet_proto; flags dynamic; }
  chain post {
    type filter hook postrouting priority 500; policy accept;
    oifname "eth0" ct direction original meta l4proto tcp add @t4 { ip daddr . tcp dport }
    oifname "eth0" ct direction original meta l4proto udp add @u4 { ip daddr . udp dport }
    oifname "eth0" meta l4proto icmp ct state related add @e4 { ip daddr . icmp type . icmp code }
    oifname "eth0" ct direction original meta nfproto ipv4 meta l4proto != { tcp, udp } ct state != related add @o4 { ip daddr . meta l4proto }
  }
}
NFT
  done
}

egress_mark() { # 阶段名
  local d="$W/egress/${#EGX_PHASES[@]}" h
  mkdir -p "$d"; echo "$1" >"$d/name"
  for h in "${!EGX_HOSTS[@]}"; do
    in_ns "${EGX_HOSTS[$h]}" nft -j list table inet lab_egress >"$d/$h.json"
    in_ns "${EGX_HOSTS[$h]}" nft flush set inet lab_egress t4
    in_ns "${EGX_HOSTS[$h]}" nft flush set inet lab_egress u4
    in_ns "${EGX_HOSTS[$h]}" nft flush set inet lab_egress e4
    in_ns "${EGX_HOSTS[$h]}" nft flush set inet lab_egress o4
  done
  in_ns "$EGX_NS" nft -j list table inet lab_egress >"$d/x.json"
  in_ns "$EGX_NS" nft flush set inet lab_egress tu
  in_ns "$EGX_NS" nft flush set inet lab_egress ot
  EGX_PHASES+=("$1")
}

egress_list() { # 阶段序号 主机|x 集合 → 每行一个元素，各字段以空格分隔（如 “192.0.2.1 8443”）
  python3 -I -c 'import json, sys
for o in json.load(open(sys.argv[1]))["nftables"]:
    s = o.get("set")
    if s and s["name"] == sys.argv[2]:
        for e in s.get("elem", []):
            if isinstance(e, dict) and "elem" in e:
                e = e["elem"]["val"]
            print(*e["concat"])' "$W/egress/$1/$2.json" "$3"
}

egress_down() {
  local h ns
  for h in "${!EGX_HOSTS[@]}"; do
    ns="${EGX_HOSTS[$h]}"
    in_ns "$ns" nft delete table inet lab_egress 2>/dev/null || true
    ip -n "$ns" route del default via "$EGX_IP" 2>/dev/null || true
    ip -n "$ns" neigh flush to "$EGX_IP" 2>/dev/null || true
    rm -f "/etc/netns/$ns/resolv.conf"; rmdir "/etc/netns/$ns" 2>/dev/null || true
  done
  ip link del "$EGX_IF" 2>/dev/null || true
  ip netns del "$EGX_NS" 2>/dev/null || true
}

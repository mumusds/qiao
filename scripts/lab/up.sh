#!/usr/bin/env bash
# 建立五个网络命名空间并接到同一网桥，模拟 G/S/A/B/C 的底层可达网络。可重复执行。
source "$(dirname "$0")/env.sh"
lab_require_root

if ! ip link show "$LAB_BRIDGE" >/dev/null 2>&1; then
  ip link add "$LAB_BRIDGE" type bridge
fi
ip link set "$LAB_BRIDGE" up

for n in "${LAB_NODES[@]}"; do
  ns=$(lab_ns "$n"); host_if="qlab-$n"; addr=$(lab_ip "$n")
  # 容器重启后 /run/netns 下可能留着空文件（不再是有效的命名空间）：先清掉再建
  if ip netns list 2>/dev/null | grep -qw "$ns" && ! ip netns exec "$ns" true 2>/dev/null; then
    ip netns del "$ns" 2>/dev/null || rm -f "/run/netns/$ns"
  fi
  ip netns list 2>/dev/null | grep -qw "$ns" || ip netns add "$ns"
  if ! ip link show "$host_if" >/dev/null 2>&1; then
    ip link add "$host_if" type veth peer name eth0 netns "$ns"
    ip link set "$host_if" master "$LAB_BRIDGE"
  fi
  ip link set "$host_if" up
  ip -n "$ns" link set lo up
  ip -n "$ns" link set eth0 up
  ip -n "$ns" addr replace "${addr}/24" dev eth0
done

"$(dirname "$0")/status.sh"
echo "进入节点示例： ip netns exec $(lab_ns a) bash"

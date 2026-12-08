#!/usr/bin/env bash
# 拆除实验网。只删除本脚本创建的对象。
source "$(dirname "$0")/env.sh"
lab_require_root

for n in "${LAB_NODES[@]}"; do
  ns=$(lab_ns "$n")
  ip link del "qlab-$n" 2>/dev/null || true
  if ip netns list | grep -qw "$ns"; then ip netns del "$ns"; fi
done
ip link del "$LAB_BRIDGE" 2>/dev/null || true
echo "实验网已清理"

#!/usr/bin/env bash
# 显示实验网节点并做两两连通检查。
source "$(dirname "$0")/env.sh"
lab_require_root

fail=0
for src in "${LAB_NODES[@]}"; do
  ns=$(lab_ns "$src")
  if ! ip netns list | grep -qw "$ns"; then echo "$ns 不存在"; fail=1; continue; fi
  for dst in "${LAB_NODES[@]}"; do
    [ "$src" = "$dst" ] && continue
    # 刚建好的网桥端口偶尔丢掉头一两个包：试三次，有一次通即可
    if ip netns exec "$ns" ping -c3 -i 0.2 -W1 -q "$(lab_ip "$dst")" >/dev/null 2>&1; then
      echo "ok   $src($(lab_ip "$src")) -> $dst($(lab_ip "$dst"))"
    else
      echo "FAIL $src -> $dst"; fail=1
    fi
  done
done
exit $fail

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
    if ip netns exec "$ns" ping -c1 -W1 -q "$(lab_ip "$dst")" >/dev/null 2>&1; then
      echo "ok   $src($(lab_ip "$src")) -> $dst($(lab_ip "$dst"))"
    else
      echo "FAIL $src -> $dst"; fail=1
    fi
  done
done
exit $fail

#!/usr/bin/env bash
# M0-C：隧道接口随进程消失后，发往组网地址的包会不会从物理网卡出去。
# 需要 root 与已启动的实验网（make lab-up）。在节点 A 上操作，在节点 G 上计数。
#
# 步骤：A 加默认路由经 G；G 上对目的为组网网段的入站包计数。
#   对照组（不装保护）：杀掉隧道持有者后发包，G 应当收到（证明泄漏确实会发生，实验有效）。
#   保护组（装入保护）：同样操作，G 收到的应为 0，A 上保护规则的计数应增加。
# 另核对：守护进程停止（接口消失）与物理网卡断开重连两种情形下保护规则都仍在。
set -euo pipefail
cd "$(dirname "$0")/../../.."
source scripts/lab/env.sh
lab_require_root

OUT="${1:-docs/evidence/M0-C/tun-leak}"
mkdir -p "$OUT"
BIN="$(mktemp -d)"
export GOTOOLCHAIN=auto
go build -o "$BIN/tunhold" ./test/tools/tunhold
go build -o "$BIN/guardctl" ./test/tools/guardctl

A="$(lab_ns a)"; G="$(lab_ns g)"
TUN=qiao0; OVERLAY=10.77.0.0/24; SELF=10.77.0.10/24; PEER=10.77.0.20
ina() { ip netns exec "$A" "$@"; }
ing() { ip netns exec "$G" "$@"; }
HOLDER=""

cleanup() {
  [ -n "$HOLDER" ] && kill -9 "$HOLDER" 2>/dev/null || true
  # 第 4 节的持有者是在下面 { … } | tee 的子 shell 里起的，这里看不到 $HOLDER：按文件里的进程号收掉，
  # 否则它一直占着 A 上的 qiao0，后面的实验在 A 上起不了隧道。
  local p; p="$(cat "$BIN/holder.pid" 2>/dev/null || true)"
  [ -n "$p" ] && grep -q tunhold "/proc/$p/cmdline" 2>/dev/null && kill -9 "$p" 2>/dev/null || true
  ina "$BIN/guardctl" remove 2>/dev/null || true
  ina ip route del default 2>/dev/null || true
  ing nft delete table ip m0c_count 2>/dev/null || true
}
trap cleanup EXIT
cleanup

ina ip route add default via "$(lab_ip g)"
ing nft -f - <<NFT
table ip m0c_count {
  chain pre {
    type filter hook prerouting priority raw;
    ip daddr $OVERLAY counter comment "leaked"
  }
}
NFT

seen_at_g() { ing nft -j list table ip m0c_count | python3 -c 'import json,sys
for e in json.load(sys.stdin)["nftables"]:
    for x in e.get("rule",{}).get("expr",[]):
        if "counter" in x: print(x["counter"]["packets"])'; }
dropped_at_a() { ina nft -j list table inet qiao_guard 2>/dev/null | python3 -c 'import json,sys
n=0
for e in json.load(sys.stdin)["nftables"]:
    for x in e.get("rule",{}).get("expr",[]):
        if "counter" in x: n+=x["counter"]["packets"]
print(n)' 2>/dev/null || echo 0; }

start_holder() {
  # 直接调用 ip（它会 exec 成 tunhold），这样 $! 就是持有者本身的进程号
  ip netns exec "$A" "$BIN/tunhold" "$TUN" "$SELF" > "$BIN/holder.out" 2>&1 &
  HOLDER=$!; echo "$HOLDER" >"$BIN/holder.pid"
  for _ in $(seq 50); do grep -q READY "$BIN/holder.out" 2>/dev/null && return 0; sleep 0.1; done
  echo "隧道持有者未就绪" >&2; cat "$BIN/holder.out" >&2; exit 1
}
send() {  # 一个 UDP 包和一次 TCP 连接尝试
  ina bash -c "echo payload-m0c | nc -u -w1 $PEER 9999" >/dev/null 2>&1 || true
  ina nc -z -w1 "$PEER" 22 >/dev/null 2>&1 || true
}
route_dev() { ina ip -o route get "$PEER" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p'; }

{
echo "# M0-C 隧道消失泄漏实验"
echo "时间: $(date -u +%FT%TZ)  内核: $(uname -r)  nft: $(nft --version)"
echo

echo "## 1. 对照组：不装保护"
start_holder
echo "隧道在时，到 $PEER 的出口: $(route_dev)"
b=$(seen_at_g); send; echo "隧道在时发包，G 新增: $(( $(seen_at_g) - b ))"
kill -9 "$HOLDER"; wait "$HOLDER" 2>/dev/null || true; HOLDER=""
sleep 0.3
echo "杀掉持有者后，接口存在: $(ina ip link show "$TUN" >/dev/null 2>&1 && echo 是 || echo 否)；到 $PEER 的出口: $(route_dev)"
b=$(seen_at_g); send; CONTROL=$(( $(seen_at_g) - b ))
echo "杀掉持有者后发包，G 新增: $CONTROL"
echo

echo "## 2. 保护组：装入出站保护"
ina "$BIN/guardctl" apply "$TUN" "$OVERLAY"
start_holder
echo "隧道在时，到 $PEER 的出口: $(route_dev)"
b=$(seen_at_g); d=$(dropped_at_a); send
echo "隧道在时发包，G 新增: $(( $(seen_at_g) - b ))，A 保护规则丢弃新增: $(( $(dropped_at_a) - d ))"
kill -9 "$HOLDER"; wait "$HOLDER" 2>/dev/null || true; HOLDER=""
sleep 0.3
echo "杀掉持有者后，接口存在: $(ina ip link show "$TUN" >/dev/null 2>&1 && echo 是 || echo 否)；到 $PEER 的出口: $(route_dev)"
ina "$BIN/guardctl" verify "$TUN" "$OVERLAY" && echo "持有者被杀后保护规则读回: 一致"
b=$(seen_at_g); d=$(dropped_at_a); send
GUARDED=$(( $(seen_at_g) - b )); DROPPED=$(( $(dropped_at_a) - d ))
echo "杀掉持有者后发包，G 新增: $GUARDED，A 保护规则丢弃新增: $DROPPED"
echo

echo "## 3. 物理网卡断开再接上"
DEV=$(ina ip -o route get "$(lab_ip g)" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
ina ip link set "$DEV" down; ina ip link set "$DEV" up
ina ip route replace default via "$(lab_ip g)"
ina "$BIN/guardctl" verify "$TUN" "$OVERLAY" && echo "网卡 $DEV 断开重连后保护规则读回: 一致"
b=$(seen_at_g); send; RELINK=$(( $(seen_at_g) - b ))
echo "断开重连后（无隧道）发包，G 新增: $RELINK"
echo

echo "## 4. 隧道恢复后业务路径不受保护规则影响"
start_holder
d=$(dropped_at_a); send
echo "隧道恢复后，到 $PEER 的出口: $(route_dev)；A 保护规则丢弃新增: $(( $(dropped_at_a) - d ))"
echo

echo "## 结论"
if [ "$CONTROL" -gt 0 ] && [ "$GUARDED" -eq 0 ] && [ "$DROPPED" -gt 0 ] && [ "$RELINK" -eq 0 ]; then
  echo "通过：无保护时泄漏 $CONTROL 个包到 G；有保护时 0 个，A 本机丢弃 $DROPPED 个。"
else
  echo "未通过：对照=$CONTROL 保护=$GUARDED 丢弃=$DROPPED 重连=$RELINK"; exit 1
fi
} | tee "$OUT/result.txt"

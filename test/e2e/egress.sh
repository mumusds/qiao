#!/usr/bin/env bash
# 内网真机验收：记录本机按阶段的出站，并对照已说明的用途（docs/dev/16 第 1.3 节；SC-04、PRIV-01；T11、T18、T32）。
#
# 用法（root）：
#   test/e2e/egress.sh up <运行目录>               装记录表（nftables，表名 inet qiao_e2e_egress）
#   test/e2e/egress.sh mark <运行目录> <阶段名>    存下这一阶段记到的目的地，然后清空，开始下一阶段
#   test/e2e/egress.sh down <运行目录>             撤掉记录表
#   test/e2e/egress.sh report <运行目录> <允许清单>   逐阶段对照，写 <运行目录>/egress/report.txt；有未说明的出站时退出码 1
#
# 记什么：本机主动发起、从物理接口发出的连接的目的地址与端口，IPv4 与 IPv6 都记；DNS（53）照样记。
#   不记回环与隧道接口（默认 qiao0，用 TUN=名称 改），不记别人连进来时的应答。
#   ICMP 差错（内核对来包的应答）单独记，按 dev/15 不算本机外连，只核对去向。
# 只读连接跟踪的方向与目的，不改任何包，不影响业务；记录表不在时什么都不记。
# 允许清单的写法见同目录的 egress-allow.example.json：照 docs/dev/15 把本次部署的实际地址填进去。
# 本机上与本产品无关的出站（时间同步、包管理等）也会记下：要么在测试期间停掉，要么写进允许清单并注明“非本产品”。
set -euo pipefail

usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -ge 2 ] || usage
OP="$1"; DIR="$2"
TABLE="qiao_e2e_egress"
TUN="${TUN:-qiao0}"
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -d "$DIR" ] || { echo "运行目录不存在：$DIR" >&2; exit 1; }
E="$DIR/egress"

[[ "$TUN" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo "TUN 不是合法的接口名：$TUN" >&2; exit 2; }

case "$OP" in
  up)
    nft list table inet "$TABLE" >/dev/null 2>&1 && { echo "记录表已在，先 down" >&2; exit 1; }
    mkdir -p "$E"
    nft -f - <<NFT
table inet $TABLE {
  set t4 { type ipv4_addr . inet_service; flags dynamic; }
  set u4 { type ipv4_addr . inet_service; flags dynamic; }
  set e4 { type ipv4_addr . icmp_type . icmp_code; flags dynamic; }
  set o4 { type ipv4_addr . inet_proto; flags dynamic; }
  set t6 { type ipv6_addr . inet_service; flags dynamic; }
  set u6 { type ipv6_addr . inet_service; flags dynamic; }
  set e6 { type ipv6_addr . icmpv6_type . icmpv6_code; flags dynamic; }
  set o6 { type ipv6_addr . inet_proto; flags dynamic; }
  chain post {
    type filter hook postrouting priority 500; policy accept;
    oifname { "lo", "$TUN" } return
    meta nfproto ipv4 ct direction original meta l4proto tcp add @t4 { ip daddr . tcp dport }
    meta nfproto ipv4 ct direction original meta l4proto udp add @u4 { ip daddr . udp dport }
    meta nfproto ipv4 meta l4proto icmp ct state related add @e4 { ip daddr . icmp type . icmp code }
    meta nfproto ipv4 ct direction original meta l4proto != { tcp, udp } ct state != related add @o4 { ip daddr . meta l4proto }
    meta nfproto ipv6 ct direction original meta l4proto tcp add @t6 { ip6 daddr . tcp dport }
    meta nfproto ipv6 ct direction original meta l4proto udp add @u6 { ip6 daddr . udp dport }
    meta nfproto ipv6 meta l4proto ipv6-icmp ct state related add @e6 { ip6 daddr . icmpv6 type . icmpv6 code }
    meta nfproto ipv6 ct direction original meta l4proto != { tcp, udp } ct state != related add @o6 { ip6 daddr . meta l4proto }
  }
}
NFT
    date -u '+%Y-%m-%dT%H:%M:%SZ' >"$E/started"
    echo "开始记录（不记 lo、$TUN）。每个阶段结束时运行：$0 mark $DIR <阶段名>"
    ;;
  mark)
    [ $# -ge 3 ] || usage
    nft list table inet "$TABLE" >/dev/null 2>&1 || { echo "记录表不在，先 up" >&2; exit 1; }
    n=0; while [ -e "$E/$n" ]; do n=$((n + 1)); done
    mkdir -p "$E/$n"
    printf '%s\n' "$3" >"$E/$n/name"
    date -u '+%Y-%m-%dT%H:%M:%SZ' >"$E/$n/at"
    nft -j list table inet "$TABLE" >"$E/$n/table.json"
    for s in t4 u4 e4 o4 t6 u6 e6 o6; do nft flush set inet "$TABLE" "$s"; done
    echo "阶段 $n“$3”已存：$E/$n"
    ;;
  down)
    nft delete table inet "$TABLE" 2>/dev/null && echo "已撤掉记录表" || echo "记录表本来就不在"
    ;;
  report)
    [ $# -ge 3 ] || usage
    set +e
    python3 -I "$HERE/egress_report.py" "$E" "$3" | tee "$E/report.txt"
    rc=${PIPESTATUS[0]}
    set -e
    echo "报告：$E/report.txt"
    exit "$rc"
    ;;
  *) usage ;;
esac

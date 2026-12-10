#!/usr/bin/env bash
# M2-B 第 4 批：底层网络（NET-01、NFR-04、NFR-06；T26、T29；CL-02；规格 L220、L328）。
# 需要 root 与已启动的实验网（make lab-up）。S 管理端兼状态签名器，G 网关，A、B、C 端点；全部用编译出的命令操作。
# 业务用真实 SSH（A→B:22）与模型 API（B→C:8443），另有 TCP 长连接。容器内核没有 netem：时延用 test/tools/delayq（NFQUEUE），
# 只在收包一侧推迟（发包一侧推迟会被 TCP 的小队列限制压住，见工具说明）。
#
# 核对：
#   1 延迟工具本身：用户态 RTT、单条 TCP 吞吐、不推迟时经队列的上限、UDP 乱序与丢包
#   2 50 毫秒 RTT（A 收的全部、G/B/C 收的来自 A 的各推迟 25 毫秒）：业务照常；只通 HTTPS 一段时间后放开 UDP 的重连 P95
#     （NFR-04 ≤ 10 秒）；默认中继限速（100 Mbit/s）下经中继的单流吞吐不低于 NFR-04 的 50 Mbit/s，记 4 流合计
#   3 T29 分流：两种应用（curl、Python）访问同一个已授权端口都不需要名单；qiaod 起来前后 C 的路由（除组网段那几条）、
#     DNS、代理配置不变；普通目的地址走原路由
#   4 UDP 大包：载荷超过隧道 MTU − 28 字节的 UDP 在本机被切成分片，闸门不放行分片（POL-01），送不到
#   5 运行中网段冲突（规格 L220）：A 上出现一个占了 C 组网地址的接口：几秒内暂停冲突范围（只有 C）的组网通信，
#     状态、peers、doctor、托盘、事件写明接口与前缀和改法；物理口与冲突接口上没有明文；到 B 照常；删掉接口后自动恢复
#   6 NAT：A 搬到两层 NAT 后（r1 内、r2 外），B 搬到一层 NAT 后（r3），运行中换地址：qiaod 发现网络变化、业务自动恢复，
#     记下各对之间最后是直连还是中继（都算正常，如实记录）
#   7 低 MTU 与丢包：r1 外侧 MTU 1280、经 r1 的包双向 1% 丢弃：scp 8 MiB、HTTPS POST 4 MiB，SHA-256 一致，记吞吐
#   8 NAT 映射变化：r1、r2 的 UDP 映射超时调到 5 秒，r2 的 UDP 出口地址换掉，A 进出的 UDP 在两层 NAT 上断 12 秒（映射过期）：
#     业务自动恢复
#   9 换网：A 从 r1 换到 r4（本机地址与出口都变）：SSH 会话不断，记恢复时间
#  10 休眠唤醒：冻结 A 的全部进程并断开链路，过了证明截止再唤醒，唤醒后先挡住 A 的同步 10 秒：这 10 秒里没有业务交付
#     （唤醒后第一个包就按截止拒绝）；放开后取得新证明、业务自动恢复
#
# 证明寿命 2 分钟（签名器每 30 秒续签）。结束时把 A、B 搬回网桥，删掉路由器命名空间。
# 用法：test/integration/m2b/underlay_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-B/lab}"
mkdir -p "$OUT"
LOG="$OUT/underlay_lab.txt"
: >"$LOG"
ROUNDS="${ROUNDS:-10}"   # 第 2 步“只通 HTTPS → 放开”重连的轮数
source test/integration/lib/lab.sh
SIGNER_ARGS=(--lifetime 2m --interval 30s)
LISTENOF[a]=0.0.0.0:4242; LISTENOF[b]=0.0.0.0:4242   # A、B 之后要搬到 NAT 后面，本机地址会变
go build -o "$BIN/delayq" ./test/tools/delayq
BR="$LAB_BRIDGE"
FZ=/sys/fs/cgroup/freezer/qlab_a
ROUTERS=(r1 r2 r3 r4)
declare -A HOSTPART=([a]=10 [b]=20) WHERE=()   # WHERE：节点的网桥一侧 veth（qlab-a 等）现在在哪个路由器里；空 = 在网桥上
DQS=()
MARK="UL-PLAINTEXT-$(head -c 6 /dev/urandom | base64 | tr -d '/+=')"

# ---------- 拓扑 ----------
rns() { echo "qiao-$1"; }
topo_routers() {
  for r in "${ROUTERS[@]}"; do
    ip netns add "$(rns "$r")"; ip -n "$(rns "$r")" link set lo up
    ip netns exec "$(rns "$r")" sysctl -qw net.ipv4.ip_forward=1
  done
  for r in r2 r3 r4; do   # 外侧接到网桥（“公网”）
    ip link add "qlab-$r" type veth peer name up0 netns "$(rns "$r")"
    ip link set "qlab-$r" master "$BR" up
  done
  ip -n "$(rns r2)" addr add 192.0.2.50/24 dev up0; ip -n "$(rns r3)" addr add 192.0.2.60/24 dev up0; ip -n "$(rns r4)" addr add 192.0.2.70/24 dev up0
  ip -n "$(rns r1)" link add up0 type veth peer name dn0 netns "$(rns r2)"   # r1 在 r2 里面：两层 NAT
  ip -n "$(rns r1)" addr add 172.17.0.2/24 dev up0; ip -n "$(rns r2)" addr add 172.17.0.1/24 dev dn0
  for r in "${ROUTERS[@]}"; do ip -n "$(rns "$r")" link set up0 up; done
  ip -n "$(rns r2)" link set dn0 up
  ip -n "$(rns r1)" route add default via 172.17.0.1
  for r in "${ROUTERS[@]}"; do in_ns "$(rns "$r")" nft -f - <<NFT
table ip lab_nat {
  chain post { type nat hook postrouting priority 100; oifname "up0" masquerade; }
}
NFT
  done
}
# move_node 节点 路由器 前三段：把节点的网桥一侧 veth 挪进路由器，节点换成该路由器内侧网段的地址
move_node() {
  local n="$1" r="$2" p="$3" ns="${NSOF[$1]}" cur="${WHERE[$1]:-}"
  if [ -z "$cur" ]; then ip link set "qlab-$n" nomaster; ip link set "qlab-$n" netns "$(rns "$r")"
  else ip -n "$(rns "$cur")" link set "qlab-$n" netns "$(rns "$r")"; fi
  ip -n "$(rns "$r")" addr add "$p.1/24" dev "qlab-$n"; ip -n "$(rns "$r")" link set "qlab-$n" up
  ip -n "$ns" addr flush dev eth0; ip -n "$ns" addr add "$p.${HOSTPART[$n]}/24" dev eth0
  ip -n "$ns" route replace default via "$p.1"
  WHERE[$n]="$r"
}
# topo_flat：把 A、B 搬回网桥、恢复原地址，删掉路由器（可重复执行，也在出错收尾时用）
topo_flat() {
  for n in a b; do
    for r in "${ROUTERS[@]}"; do
      ip -n "$(rns "$r")" link show "qlab-$n" >/dev/null 2>&1 && ip -n "$(rns "$r")" link set "qlab-$n" netns 1
    done
    if ip link show "qlab-$n" >/dev/null 2>&1; then ip link set "qlab-$n" master "$BR" up; fi
    ip -n "${NSOF[$n]}" route del default 2>/dev/null || true
    ip -n "${NSOF[$n]}" addr flush dev eth0 2>/dev/null || true
    ip -n "${NSOF[$n]}" addr add "$(lab_ip "$n")/24" dev eth0 2>/dev/null || true
    ip -n "${NSOF[$n]}" link set eth0 up 2>/dev/null || true
    WHERE[$n]=""
  done
  for r in "${ROUTERS[@]}"; do ip netns del "$(rns "$r")" 2>/dev/null || true; done
}

# ---------- 时延（delayq，只推迟收包一侧） ----------
dq_on() { # 命名空间 时延 [iptables 匹配…]：这个命名空间从 eth0 收的包推迟这么久
  local ns="$1" d="$2"; shift 2
  ip netns exec "$ns" "$BIN/delayq" --queue 0 --delay "$d" 2>"$W/dq-$ns.log" & DQS+=("$ns:$!"); PIDS+=($!)
  for _ in $(seq 30); do grep -q "推迟" "$W/dq-$ns.log" 2>/dev/null && break; sleep 0.1; done
  in_ns "$ns" iptables-nft -t mangle -A PREROUTING -i eth0 "$@" -j NFQUEUE --queue-num 0
}
dq_off() { # 先删规则再停进程（规则还在时停进程，包会被内核丢掉）
  local e
  for e in "${DQS[@]:-}"; do [ -n "$e" ] && in_ns "${e%%:*}" iptables-nft -t mangle -F PREROUTING 2>/dev/null || true; done
  for e in "${DQS[@]:-}"; do [ -n "$e" ] && { kill "${e##*:}" 2>/dev/null || true; wait "${e##*:}" 2>/dev/null || true; }; done
  DQS=()
}

cleanup() {
  if [ -d "$FZ" ]; then
    echo THAWED >"$FZ/freezer.state" 2>/dev/null || true
    while read -r p; do echo "$p" >/sys/fs/cgroup/freezer/cgroup.procs 2>/dev/null || true; done <"$FZ/cgroup.procs"
    rmdir "$FZ" 2>/dev/null || true
  fi
  dq_off
  lab_cleanup
  for ns in "$A" "$B" "$C"; do in_ns "$ns" nft delete table inet ul_block 2>/dev/null || true; done
  for t in ul_https ul_nosync; do in_ns "$A" nft delete table inet "$t" 2>/dev/null || true; done
  in_ns "$A" ip link del qc0 2>/dev/null || true
  topo_flat
}
trap cleanup EXIT

# ---------- 小工具 ----------
sfield() { ctl "$1" peers --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d.get(k, "") if isinstance(d, dict) else ""
print(str(d).lower() if isinstance(d, bool) else d)' "$2" 2>/dev/null || true; }   # 节点 字段
wait_field() { for _ in $(seq $(( $4 * 5 ))); do [ "$(sfield "$1" "$2")" = "$3" ] && return 0; sleep 0.2; done; return 1; }   # 节点 字段 期望 最长秒
wait_proof() { for _ in $(seq $(( ${2:-60} * 5 ))); do [ "$(sfield "$1" proof_valid_until)" -gt "$(date +%s)" ] 2>/dev/null && [ -z "$(sfield "$1" proof_problem)" ] && return 0; sleep 0.2; done; return 1; }
# 底层直连：两台之间的隧道 UDP 在双方入口丢弃（只用于网桥上的拓扑）
block_init() { for n in a b c; do in_ns "${NSOF[$n]}" nft -f - <<NFT
table inet ul_block {
  set peers { type ipv4_addr; }
  chain in { type filter hook input priority -10; ip saddr @peers udp sport 4242 drop; }
}
NFT
done; }
block() { in_ns "${NSOF[$1]}" nft add element inet ul_block peers "{ $(lab_ip "$2") }"; in_ns "${NSOF[$2]}" nft add element inet ul_block peers "{ $(lab_ip "$1") }"; }
unblock() { in_ns "${NSOF[$1]}" nft delete element inet ul_block peers "{ $(lab_ip "$2") }"; in_ns "${NSOF[$2]}" nft delete element inet ul_block peers "{ $(lab_ip "$1") }"; }
gap() { # 记录文件 起 止（毫秒） [200]：该时段内最长的中断（毫秒）。带 200 时只算结果码为 200 的行
  python3 - "$@" <<'PY'
import sys
f, t0, t1 = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
only200 = len(sys.argv) > 4
ts = []
for l in open(f):
    p = l.split()
    if p and (not only200 or (len(p) > 1 and p[1] == "200")):
        ts.append(int(p[0]))
before = [x for x in ts if x < t0]
pts = ([before[-1]] if before else [t0]) + [x for x in ts if t0 <= x <= t1] + [t1]
print(max(b - a for a, b in zip(pts, pts[1:])))
PY
}
grew() { local n0; n0=$(wc -l <"$1"); sleep "$2"; [ "$(wc -l <"$1")" -gt "$n0" ]; }   # 文件 秒：这段时间里有新行
api_ok() { local t; t=$(ms); sleep "$1"; [ "$(awk -v t="$t" '$1>t && $2==200' "$W/api-client.log" | wc -l)" -gt 0 ]; }
tcount() { awk '{print $2}' "$W/ts-$1.log" 2>/dev/null || echo 0; }
tflowing() { local t0; t0=$(tcount "$1"); for _ in $(seq $(( $2 * 10 ))); do [ "$(tcount "$1")" != "$t0" ] && return 0; sleep 0.1; done; return 1; }   # 端口 最长秒
tsilent() { local t0; t0=$(tcount "$1"); sleep "$2"; [ "$(tcount "$1")" = "$t0" ]; }
alive() { # 真实 SSH、模型 API、两条长连接都还在交付；不在交付时记下是哪一个
  local why=""
  grew "$W/ssh-main.log" 1.5 || why+=" SSH"
  api_ok 1.5 || why+=" 模型API"
  tflowing 7201 3 || why+=" A→B长连接"
  tflowing 7202 3 || why+=" A→C长连接"
  [ -z "$why" ] && return 0; ALIVE_WHY="$why"; return 1
}
wait_alive() { for _ in $(seq "$1"); do alive && return 0; done; return 1; }   # 轮数（每轮约 3 秒）
# 长时间或反复断网之后，TCP 的重传按指数退避，最长 120 秒一次（Linux TCP_RTO_MAX）。A→B 的 SSH 会话里只有 B 在输出，
# 网络恢复后要等 B 的下一次重传才续上，与隧道多快重连无关。ssh_bk 打印 B 端的重传状态；ssh_resume 最多等 140 秒，打印续上用的毫秒数。
ssh_bk() { in_ns "$B" ss -tnio state established '( sport = :22 )' | grep -o 'rto:[0-9]*\|backoff:[0-9]*\|unacked:[0-9]*' | tr '\n' ' '; }
ssh_resume() {
  local t0; t0=$(ms)
  for _ in $(seq 140); do grew "$W/ssh-main.log" 1 && { echo $(( $(ms) - t0 )); return 0; }; done
  echo -1; return 1
}
paths() { echo "A→B $(path a "${VIP[b]}")，A→C $(path a "${VIP[c]}")，B→C $(path b "${VIP[c]}")"; }
wait_any_path() { for _ in $(seq $(( $4 * 5 ))); do case "$(path "$1" "$2")" in direct|relay) return 0;; esac; sleep 0.2; done; return 1; }
# flow_back 起点毫秒：后台盯着 A→B 长连接（A 一侧每 20 毫秒发一次，重传退避短，接近隧道本身的恢复），
# 记下起点之后第一次恢复交付的毫秒数（先等 0.2 秒，让起点时已在路上的包落地）。flow_got 取结果。
flow_back() { : >"$W/fb.txt"; ( sleep 0.2; c0=$(tcount 7201); for _ in $(seq 1200); do [ "$(tcount 7201)" != "$c0" ] && { echo $(( $(ms) - $1 )); exit 0; }; sleep 0.05; done; echo -1 ) >"$W/fb.tmp" && mv "$W/fb.tmp" "$W/fb.txt" & PIDS+=($!); }
flow_got() { for _ in $(seq 700); do [ -s "$W/fb.txt" ] && break; sleep 0.1; done; cat "$W/fb.txt"; }   # 在 $(…) 里调用，wait 不到后台任务，改为等结果写出
bulk() { in_ns "${NSOF[$1]}" python3 "$LIB/bulk.py" send "$2" "$3" "$4"; }   # 节点 地址 端口 秒 → “Mbit/s 字节 秒”
mbit() { echo "$1" | awk '{print $1}'; }
tray() { ctl "$1" peers --json >"$W/tray-status.json"
  (cd desktop && python3 -c 'import json,sys
from qiao_tray import model
status=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$W/tray-status.json" "$2"); }
grant_udp() { # 来源 目的 端口
  local id; id="$(ctl "$1" request --to "${DEV[$2]}" --proto udp --port "$3" --for 8h --json | jget request_id)"
  wait_row "$2" in "$id" state pending 15 && approve "$2" "$id" --for 8h >/dev/null && wait_row "$1" out "$id" effective true 15
}
# T29：C 上与组网无关的网络配置（路由去掉组网口那几条、DNS、代理）。只比对，不写进证据。
t29_state() { in_ns "$C" bash -c 'ip -4 route show table all | grep -v "dev qiao0"; echo ==; ip -6 route show table all 2>&1 | grep -v "dev qiao0"; echo ==
  cat /etc/resolv.conf 2>/dev/null; echo ==; env | grep -i "_proxy=" | sort; cat /etc/environment 2>/dev/null; echo ==; ip route get 192.0.2.1'; }

say "== 0 搭建：建网、网关、三台设备、状态签名器（证明寿命 2 分钟）；真实 SSH、模型 API 与 TCP 长连接"
lab_setup
enroll a; enroll b; enroll c
t29_state >"$W/t29-before.txt"
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
block_init
python3 - "${DEV[a]}" "${DEV[b]}" "${DEV[c]}" >"$W/policy.json" <<'PY'
import json,sys
a,b,c=sys.argv[1:4]
r=lambda s,d,p,proto="tcp": {"src":s,"dst":d,"proto":proto,"port":p}
print(json.dumps({"rules":[r(a,b,22),r(a,b,7201),r(b,c,8443),r(a,c,7202),r(b,a,7203),r(a,c,7301),r(a,c,8443),
  r(a,b,7402,"udp"),r(a,c,7502,"udp")]}))
PY
pv() { ctl "$1" rules --json | jget policy_version; }
v="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/policy.json" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
for _ in $(seq 150); do [ "$(pv a)" = "$v" ] && [ "$(pv b)" = "$v" ] && [ "$(pv c)" = "$v" ] && wait_proof a 1 && wait_proof b 1 && wait_proof c 1 && break; sleep 0.2; done
chmod 755 "$W" "$BIN"
mkdir -p "$W/ssh" /run/sshd; chmod 755 "$W/ssh"
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"; ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 644 "$W/ssh/authorized_keys"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no -o ClientAliveInterval=0 2>>"$W/sshd.log" & PIDS+=($!)
SSHO=(-i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR)
SSH=(in_ns "$A" ssh "${SSHO[@]}" -o ServerAliveInterval=0 "root@${VIP[b]}")
ssh_stream() { # 名称：A→B 的 SSH 会话每 20 毫秒输出一行，A 上逐行记下收到的毫秒时刻
  : >"$W/ssh-$1.log"
  ( "${SSH[@]}" 'while :; do echo t; sleep 0.02; done' 2>/dev/null | python3 -u -c 'import sys,time
for l in sys.stdin: print(int(time.time()*1000), flush=True)' >>"$W/ssh-$1.log" ) & PIDS+=($!)
  for _ in $(seq 50); do [ "$(wc -l <"$W/ssh-$1.log")" -ge 5 ] && return 0; sleep 0.1; done; return 1
}
TOKEN="lab-token-$(head -c 15 /dev/urandom | base64 | tr -d '/+=')"
printf '%s' "$TOKEN" >"$W/api.token"; chmod 600 "$W/api.token"
printf 'Authorization: Bearer %s\n' "$TOKEN" >"$W/api.hdr"; chmod 600 "$W/api.hdr"   # curl 从文件读令牌，不进命令行参数
ip netns exec "$C" python3 "$LIB/modelapi.py" api "${VIP[c]}" 8443 "$W/api-cert" "$W/api.token" "$W/api-access.log" 2>>"$W/api.err" & PIDS+=($!)
for _ in $(seq 50); do [ -s "$W/api-cert/api.crt" ] && in_ns "$C" ss -ltn "sport = :8443" | grep -q LISTEN && break; sleep 0.1; done
ip netns exec "$B" python3 "$LIB/flow.py" serve "${VIP[b]}" 7201 "$W/ts-7201.log" & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/flow.py" serve "${VIP[c]}" 7202 "$W/ts-7202.log" & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 7203 & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/bulk.py" serve "${VIP[c]}" 7301 & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/udpflow.py" recv "${VIP[c]}" 7502 "$W/us-7502.log" & PIDS+=($!)
for p in 22 7201; do grant a b $p permanent >/dev/null || bad "A→B:$p 授权失败"; done
grant b c 8443 permanent >/dev/null || bad "B→C:8443 授权失败"
for p in 7202 7301 8443; do grant a c $p permanent >/dev/null || bad "A→C:$p 授权失败"; done
grant b a 7203 permanent >/dev/null || bad "B→A:7203 授权失败"
grant_udp a b 7402 || bad "A→B udp/7402 授权失败"
grant_udp a c 7502 || bad "A→C udp/7502 授权失败"
ssh_stream main || bad "A→B:22 的 SSH 会话没有建立"
ip netns exec "$B" python3 "$LIB/modelapi.py" client "${VIP[c]}" 8443 "$W/api-cert/api.crt" "$W/api.token" 0.05 "$W/api-client.log" & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/flow.py" pump "${VIP[b]}" 7201 0.02 "$W/tp-7201.state" & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/flow.py" pump "${VIP[c]}" 7202 0.05 "$W/tp-7202.state" & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/udpflow.py" send "${VIP[c]}" 7502 0.05 "$MARK" "$W/up-7502.state" & PIDS+=($!)
wait_alive 10 && ok "业务都在跑：$(paths)" || bad "业务没有都跑起来：$ALIVE_WHY；$(paths)"

say "== 1 延迟工具（test/tools/delayq）本身"
ip netns exec "$B" python3 "$LIB/udpprobe.py" echo "$BIP" 9999 & PIDS+=($!)
ip netns exec "$G" python3 "$LIB/udpprobe.py" echo "$GIP" 9999 & PIDS+=($!)
ip netns exec "$B" python3 "$LIB/bulk.py" serve "$BIP" 7399 & PIDS+=($!)
sleep 0.5
r0="$(in_ns "$A" python3 "$LIB/udpprobe.py" rtt "$BIP" 9999 20)"
note "不推迟：A→B 底层用户态 RTT（min avg p95 max 丢）$r0"
dq_on "$A" 25ms; dq_on "$B" 25ms -s "$AIP"
r1="$(in_ns "$A" python3 "$LIB/udpprobe.py" rtt "$BIP" 9999 30)"
awk -v a="$(echo "$r1" | awk '{print $2}')" 'BEGIN{exit !(a >= 50 && a <= 56)}' \
  && ok "A 收的、B 收的来自 A 的各推迟 25 毫秒：用户态 RTT（min avg p95 max 丢）$r1 毫秒" || bad "推迟后的 RTT：$r1"
note "ping 只算进对端收包一侧的推迟，本机收包一侧的推迟在网卡打时间戳之后、算不进去，所以只有一半：$(in_ns "$A" ping -c 5 -i 0.2 -q "$BIP" | tail -1)"
r="$(bulk a "$BIP" 7399 10)"
awk -v d="$(mbit "$r")" 'BEGIN{exit !(d >= 200)}' && ok "推迟后单条 TCP（A→B 底层，10 秒）$(mbit "$r") Mbit/s，远高于本批要测的中继限值 100" || bad "推迟后单条 TCP：$r"
ip netns exec "$B" python3 "$LIB/udpprobe.py" sink "$BIP" 9998 3 >"$W/useq.out" & SK=$!; sleep 0.3
in_ns "$A" python3 "$LIB/udpprobe.py" blast "$BIP" 9998 200000 1200 >"$W/ublast.out"; wait "$SK" || true
read -r got ooo secs _ <"$W/useq.out"
[ "$ooo" = 0 ] && [ "$got" -ge 199800 ] && ok "UDP 20 万个 1200 字节的包（$(awk '{print $2}' "$W/ublast.out") 秒发完）：收到 $got，乱序 $ooo" || bad "UDP 乱序或丢包：收到 $got，乱序 $ooo"
dq_off
dq_on "$B" 0s -s "$AIP"
r="$(bulk a "$BIP" 7399 10)"; dq_off
r2="$(bulk a "$BIP" 7399 10)"
note "经队列不推迟时的上限：单条 TCP $(mbit "$r") Mbit/s（不经队列 $(mbit "$r2") Mbit/s）"

say "== 2 50 毫秒 RTT：A 收的全部、G/B/C 收的来自 A 的各推迟 25 毫秒"
dq_on "$A" 25ms; for ns in "$G" "$B" "$C"; do dq_on "$ns" 25ms -s "$AIP"; done
note "A→G 用户态 RTT $(in_ns "$A" python3 "$LIB/udpprobe.py" rtt "$GIP" 9999 20)；A→B $(in_ns "$A" python3 "$LIB/udpprobe.py" rtt "$BIP" 9999 20)（min avg p95 max 丢，毫秒）"
wait_alive 10 && ok "50 毫秒 RTT 下业务照常：$(paths)" || bad "50 毫秒 RTT 下业务不通：$ALIVE_WHY"
https_only() { in_ns "$A" nft -f - <<NFT
table inet ul_https {
  chain out { type filter hook output priority -10; oifname "eth0" meta l4proto udp drop; }
  chain in { type filter hook input priority -10; iifname "eth0" meta l4proto udp drop; }
}
NFT
}
echo "轮,断开秒,重连_ms,路径" >"$OUT/underlay-reconnect-50ms.csv"
for n in $(seq "$ROUNDS"); do
  https_only; off=$(( 20 + RANDOM % 9 )); sleep "$off"
  t0=$(ms); in_ns "$A" nft delete table inet ul_https; p=none
  for _ in $(seq 150); do p="$(path a "${VIP[b]}")"; { [ "$p" = direct ] || [ "$p" = relay ]; } && break; sleep 0.2; done
  echo "$n,$off,$(( $(ms) - t0 )),$p" >>"$OUT/underlay-reconnect-50ms.csv"
  wait_path a "${VIP[b]}" direct 30 >/dev/null || true
done
r2=0; python3 - "$OUT/underlay-reconnect-50ms.csv" >"$W/reconnect.out" <<'PY' || r2=$?
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
ok = [int(r["重连_ms"]) for r in rows if r["路径"] in ("direct", "relay")]
v = sorted(ok); pct = lambda p: v[min(len(v) - 1, int(round(p * (len(v) - 1))))]
paths = {}
for r in rows:
    paths[r["路径"]] = paths.get(r["路径"], 0) + 1
print("%d 轮，重连 %d 轮（%s）；P50 %d / P95 %d / 最大 %d 毫秒" % (len(rows), len(ok), "、".join(f"{k} {n}" for k, n in sorted(paths.items())), pct(.5), pct(.95), v[-1]) if v else "没有一轮重连")
sys.exit(0 if v and len(ok) == len(rows) and pct(.95) <= 10000 else 1)
PY
while read -r l; do say "  $l"; done <"$W/reconnect.out"
[ "$r2" = 0 ] && ok "50 毫秒 RTT 下只通 HTTPS 20～28 秒后放开 UDP：每轮都自动重连，P95 ≤ 10 秒（NFR-04；underlay-reconnect-50ms.csv）" || bad "重连不满足（underlay-reconnect-50ms.csv）"
SSH_BK="$(ssh_bk)"; t="$(ssh_resume)" && ok "同一个 SSH 会话在最后一轮放开后 ${t}ms 续上，没有断（放开时 B 端 sshd 的 TCP 重传状态：${SSH_BK:-读不到}）" \
  || bad "SSH 会话 140 秒内没有续上（B 端 TCP 重传状态：$SSH_BK）"
wait_alive 10 || bad "重连后业务没恢复：$ALIVE_WHY"
block a c
wait_path a "${VIP[c]}" relay 40 >/dev/null || bad "A→C 没有转入中继"
for _ in $(seq 10); do bulk a "${VIP[c]}" 7301 2 >/dev/null && break; sleep 1; done   # 预热
r="$(bulk a "${VIP[c]}" 7301 15)"
awk -v d="$(mbit "$r")" 'BEGIN{exit !(d >= 50 && d <= 105)}' && ok "50 毫秒 RTT、默认中继限速 100 Mbit/s：单流经中继 $(mbit "$r") Mbit/s，不低于 NFR-04 的 50 Mbit/s（$r）" || bad "单流经中继：$r"
ps=(); for i in 1 2 3 4; do in_ns "$A" python3 "$LIB/bulk.py" send "${VIP[c]}" 7301 15 >"$W/m4-$i.out" & ps+=($!); done; wait "${ps[@]}" || true
note "4 流同时经中继：$(cat "$W"/m4-*.out | awk '{s+=$1; printf "%s ", $1} END {printf "合计 %.2f Mbit/s", s}')"
unblock a c
wait_path a "${VIP[c]}" direct 60 >/dev/null || note "A→C 还没回到直连"
dq_off
wait_alive 10 || bad "去掉时延后业务没恢复：$ALIVE_WHY"

say "== 3 T29 分流：两种应用、qiaod 起来前后的路由与 DNS、普通目的地址"
t29_state >"$W/t29-after.txt"
cmp -s "$W/t29-before.txt" "$W/t29-after.txt" && ok "C 的路由（除组网口的几条）、DNS（resolv.conf）、代理配置与 qiaod 起来前相同（摘要 $(sha256sum <"$W/t29-after.txt" | cut -c1-12)）" \
  || bad "C 的网络配置变了：$(diff "$W/t29-before.txt" "$W/t29-after.txt" | head -3 | tr '\n' ' ')"
note "组网口的路由：$(in_ns "$C" ip -4 route show dev qiao0 | tr '\n' ' ')"
g="$(in_ns "$C" ip route get 192.0.2.1 | head -1)"; o="$(in_ns "$C" ip route get "${VIP[b]}" | head -1)"
echo "$g" | grep -q "dev eth0" && echo "$o" | grep -q "dev qiao0" && ok "普通目的地址走原路由（$g）；只有组网地址走组网口（$o）" || bad "路由：$g / $o"
c1="$(in_ns "$B" curl -s --noproxy '*' --max-time 5 --cacert "$W/api-cert/api.crt" -H @"$W/api.hdr" -o /dev/null -w '%{http_code}' "https://${VIP[c]}:8443/v1/models" || true)"
c2="$(in_ns "$B" python3 -c 'import ssl,sys,urllib.request
ctx=ssl.create_default_context(cafile=sys.argv[2]); tok=open(sys.argv[3]).read().strip()
req=urllib.request.Request(sys.argv[1], headers={"Authorization": "Bearer "+tok})
print(urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)).open(req, timeout=5).status)' \
  "https://${VIP[c]}:8443/v1/models" "$W/api-cert/api.crt" "$W/api.token" 2>/dev/null || true)"
[ "$c1" = 200 ] && [ "$c2" = 200 ] && ok "B 上 curl 与 Python 两种应用访问同一个已授权端口 C:8443 都是 200，没有按应用的名单" || bad "两种应用：curl $c1，Python $c2"

say "== 4 UDP 大包：载荷超过隧道 MTU − 28（1300 − 28 = 1272 字节）"
ip netns exec "$B" python3 "$LIB/udpprobe.py" sink "${VIP[b]}" 7402 4 >"$W/usize.out" & SK=$!; sleep 0.3
in_ns "$A" python3 "$LIB/udpprobe.py" blast "${VIP[b]}" 7402 1 1272 >/dev/null; in_ns "$A" python3 "$LIB/udpprobe.py" blast "${VIP[b]}" 7402 1 1273 >/dev/null
wait "$SK" || true; read -r got _ _ big <"$W/usize.out"
[ "$got" = 1 ] && [ "$big" = 1272 ] && ok "1272 字节的 UDP 送到，1273 字节的被切成分片、闸门不放行（POL-01：分片判定不了端口，丢弃）" || bad "UDP 大包：收到 $got 个，最大 $big 字节"

say "== 5 运行中网段冲突：A 上出现一个占了 C 组网地址的接口"
read -r CPFX CADDR < <(python3 - "${VIP[c]}" "${VIP[a]}" "${VIP[b]}" "${VIP[c]%.*}.1" <<'PY'
import ipaddress, sys
c = ipaddress.ip_address(sys.argv[1]); others = [ipaddress.ip_address(x) for x in sys.argv[2:] if x]
for bits in (30, 31):
    n = ipaddress.ip_network(f"{c}/{bits}", strict=False)
    if not any(o in n for o in others):
        host = next(h for h in [n.network_address, *n.hosts(), n.broadcast_address] if h != c)
        print(n, f"{host}/{bits}"); break
PY
)
in_ns "$A" ip link add qc0 type veth peer name qc1; in_ns "$A" ip link set qc0 up; in_ns "$A" ip link set qc1 up
ip netns exec "$A" python3 test/integration/m0a/sniff.py eth0 25 "$MARK" "$OUT/underlay-sniff-a-eth0.json" & S1=$!; PIDS+=($S1)
ip netns exec "$A" python3 test/integration/m0a/sniff.py qc0 25 "$MARK" "$OUT/underlay-sniff-a-qc0.json" & S2=$!; PIDS+=($S2)
gdrop() { in_ns "$A" nft list table inet qiao_guard 2>/dev/null | grep -o 'packets [0-9]*' | awk '{s+=$2} END {print s+0}'; }
d0="$(gdrop)"
t0=$(ms); in_ns "$A" ip addr add "$CADDR" dev qc0
for _ in $(seq 50); do [ -n "$(sfield a conflict)" ] && break; sleep 0.1; done
cf="$(sfield a conflict)"
echo "$cf" | grep -q "qc0" && echo "$cf" | grep -q "$CPFX" && ok "$(( $(ms) - t0 ))ms 后 A 暂停冲突范围的组网通信：$cf" || bad "A 没有发现冲突（conflict=$cf）"
sleep 0.3; u0="$(awk '{print $2}' "$W/us-7502.log" 2>/dev/null || echo 0)"   # 冲突生效以后再记：加地址前已在路上的包会稍后落地
tsilent 7202 3 && ok "冲突范围内的 C：A→C 长连接停止交付" || bad "冲突时 A→C 仍在交付"
tflowing 7201 3 && grew "$W/ssh-main.log" 1.5 && ok "冲突范围外的 B：A→B 的长连接与 SSH 照常" || bad "冲突时 A→B 也停了"
ctl a peers >"$OUT/underlay-peers-a-conflict.txt" 2>&1 || true
grep -q "组网网段冲突：.*qc0" "$OUT/underlay-peers-a-conflict.txt" && grep -q "让管理员为组网换一个网段" "$OUT/underlay-peers-a-conflict.txt" \
  && ok "qiaoctl peers 写明冲突的接口、前缀与改法（underlay-peers-a-conflict.txt）" || bad "peers 没写明冲突"
r="$(rc ctl a doctor --json)"; python3 -c 'import json,sys
c={x["id"]:x for x in json.load(open(sys.argv[1]))["checks"]}["overlay-conflict"]; print(c["status"]); sys.exit(c["status"]!="fail")' "$W/last.out" >/dev/null \
  && ok "doctor 的网段冲突一项失败（退出码 $r）" || bad "doctor 没报网段冲突"
ctl a events --json >"$W/ev.json" 2>/dev/null || true
python3 -c 'import json,sys; sys.exit(not any(e["kind"]=="conflict" and not e.get("resolved") for e in json.load(open(sys.argv[1]))))' "$W/ev.json" && ok "事件：网段冲突（仍在发生）" || bad "没有网段冲突事件"
t="$(tray a 'model.tray_state(status)[0] + " | " + str([r for r in model.footer(status) if r[0] == "组网网段"])')"
case "$t" in limited\ \|*冲突*) ok "托盘：连接受限，底栏“组网网段 冲突：冲突范围内的对端暂停组网通信”";; *) bad "托盘：$t";; esac
sleep 2; d1="$(gdrop)"; u1="$(awk '{print $2}' "$W/us-7502.log" 2>/dev/null || echo 0)"
lr=$(( $(awk '{print $1}' "$W/us-7502.log") / 1000000 - t0 ))
if [ "$lr" -lt 0 ]; then lr="加冲突地址前 $(( -lr ))ms"; else lr="加冲突地址后 ${lr}ms"; fi
[ "$d1" -gt "$d0" ] && [ "$u1" = "$u0" ] && ok "发往 C 的明文被出站保护挡住（计数 $d0 → $d1），冲突期间 C 没收到带标记的 UDP（最后一个在${lr}落地）" || bad "出站保护计数 $d0 → $d1，C 收到 $u0 → $u1（最后一个在${lr}落地）"
kill -TERM "$S2" 2>/dev/null || true; wait "$S2" 2>/dev/null || true   # 接口删掉后抓包会出错，先让它收尾写出结果
t0=$(ms); in_ns "$A" ip link del qc0
for _ in $(seq 50); do [ -z "$(sfield a conflict)" ] && break; sleep 0.1; done
[ -z "$(sfield a conflict)" ] && tflowing 7202 10 && ok "删掉接口后 $(( $(ms) - t0 ))ms 自动恢复：冲突消失，A→C 长连接重新交付" || bad "删掉接口后没恢复（conflict=$(sfield a conflict)）"
wait "$S1" 2>/dev/null || true
h1="$(jget marker_hits <"$OUT/underlay-sniff-a-eth0.json" 2>/dev/null || echo 缺)"; h2="$(jget marker_hits <"$OUT/underlay-sniff-a-qc0.json" 2>/dev/null || echo 缺)"
[ "$h1" = 0 ] && [ "$h2" = 0 ] && ok "A 的物理口（冲突前后 25 秒）与冲突接口（冲突期间）上都没有明文标记（underlay-sniff-a-*.json）" || bad "抓到明文：eth0 $h1，qc0 $h2"

say "== 6 NAT：A 搬到两层 NAT 后（r1 → r2），B 搬到一层 NAT 后（r3）"
topo_routers
n0="$(grep -c '本机网络变化' "$W/a.qiaod.log" || true)"
t0=$(ms); move_node a r1 172.16.1; move_node b r3 172.18.0; flow_back "$t0"
note "A 现在是 172.16.1.10（出口 r1 172.17.0.2 → r2 192.0.2.50），B 是 172.18.0.20（出口 r3 192.0.2.60）"
for _ in $(seq 100); do [ "$(grep -c '本机网络变化' "$W/a.qiaod.log" || true)" -gt "$n0" ] && break; sleep 0.1; done
[ "$(grep -c '本机网络变化' "$W/a.qiaod.log" || true)" -gt "$n0" ] && ok "A 的 qiaod 发现本机网络变化，重新通告地址" || bad "A 的 qiaod 没发现网络变化"
wait_alive 20 && t1=$(ms) && ok "业务自动恢复：A→B 长连接 $(flow_got)ms 恢复交付；SSH 最长中断 $(gap "$W/ssh-main.log" "$t0" "$t1") 毫秒，模型 API $(gap "$W/api-client.log" "$t0" "$t1" 200) 毫秒；同一个 SSH 会话没有断" \
  || bad "搬到 NAT 后业务没恢复：$ALIVE_WHY；$(paths)"
for p in "a ${VIP[b]}" "a ${VIP[c]}" "b ${VIP[c]}"; do wait_any_path $p direct 20 || true; done
sleep 15   # 打洞或回切有冷却，给它时间
note "NAT 后的路径：$(paths)（直连与中继都算正常，如实记录）"
ctl a peers >"$OUT/underlay-peers-a-nat.txt" 2>&1 || true
for r in r2 r3; do echo "== $r（$(ip -n "$(rns "$r")" -br addr show up0 | awk '{print $3}')）的 UDP 映射"; in_ns "$(rns "$r")" grep ' udp ' /proc/net/nf_conntrack || true; done >"$OUT/underlay-nat-conntrack.txt"

say "== 7 低 MTU 与丢包：r1 外侧 MTU 1280，经 r1 的包双向 1% 丢弃"
ip -n "$(rns r1)" link set up0 mtu 1280; ip -n "$(rns r2)" link set dn0 mtu 1280
in_ns "$(rns r1)" nft -f - <<'NFT'
table inet lab_loss {
  chain through { type filter hook forward priority 0; numgen random mod 100 < 1 counter drop; }
}
NFT
head -c 8388608 /dev/urandom >"$W/scp.bin"; head -c 4194304 /dev/urandom >"$W/up.bin"; chmod 644 "$W/scp.bin" "$W/up.bin"
t0=$(ms); r=0; in_ns "$A" scp -q "${SSHO[@]}" "$W/scp.bin" "root@${VIP[b]}:$W/scp-dst.bin" || r=$?; t1=$(ms)
[ "$r" = 0 ] && [ "$(sha256sum <"$W/scp.bin")" = "$(sha256sum <"$W/scp-dst.bin" 2>/dev/null)" ] \
  && ok "scp 8 MiB A→B：SHA-256 一致，$(( t1 - t0 ))ms（$(awk -v ms=$(( t1 - t0 )) 'BEGIN{printf "%.1f", 8*8.388608/(ms/1000)}') Mbit/s）" || bad "scp：退出码 $r"
t0=$(ms); resp="$(in_ns "$A" curl -s --noproxy '*' --max-time 60 --cacert "$W/api-cert/api.crt" -H @"$W/api.hdr" --data-binary @"$W/up.bin" "https://${VIP[c]}:8443/v1/upload" || true)"; t1=$(ms)
[ "$(echo "$resp" | jget sha256 2>/dev/null)" = "$(sha256sum <"$W/up.bin" | cut -d' ' -f1)" ] \
  && ok "HTTPS POST 4 MiB A→C：服务端算的 SHA-256 一致，$(( t1 - t0 ))ms（$(awk -v ms=$(( t1 - t0 )) 'BEGIN{printf "%.1f", 8*4.194304/(ms/1000)}') Mbit/s）" || bad "HTTPS POST：$resp"
note "r1 丢弃 $(in_ns "$(rns r1)" nft list table inet lab_loss | grep -o 'packets [0-9]*' | head -1)；路径 $(paths)"
pm() { in_ns "$1" ip route get "$2" | grep -o 'mtu [0-9]*' || echo 没有记下; }
note "路径 MTU 发现（外层包 1300 + 隧道封装，超过 1280）：A 到 C（192.0.2.30）$(pm "$A" 192.0.2.30)；C 到 A 的出口（192.0.2.50）$(pm "$C" 192.0.2.50)"
wait_alive 10 && ok "低 MTU 与丢包下 SSH、模型 API、长连接照常" || bad "低 MTU 与丢包下业务中断：$ALIVE_WHY"
in_ns "$(rns r1)" nft delete table inet lab_loss
ip -n "$(rns r1)" link set up0 mtu 1500; ip -n "$(rns r2)" link set dn0 mtu 1500

say "== 8 NAT 映射变化：UDP 映射超时 5 秒，r2 的 UDP 出口换成 192.0.2.51，A 进出的 UDP 在 r1、r2 上断 12 秒"
to1="$(in_ns "$(rns r2)" sysctl -n net.netfilter.nf_conntrack_udp_timeout)"; to2="$(in_ns "$(rns r2)" sysctl -n net.netfilter.nf_conntrack_udp_timeout_stream)"
for r in r1 r2; do in_ns "$(rns "$r")" sysctl -qw net.netfilter.nf_conntrack_udp_timeout=5 net.netfilter.nf_conntrack_udp_timeout_stream=5; done
ip -n "$(rns r2)" addr add 192.0.2.51/24 dev up0
in_ns "$(rns r2)" nft flush chain ip lab_nat post
in_ns "$(rns r2)" nft add rule ip lab_nat post oifname up0 meta l4proto udp snat to 192.0.2.51
in_ns "$(rns r2)" nft add rule ip lab_nat post oifname up0 masquerade
# 在 conntrack 之前（prerouting -300）双向切断：对端发来的包若还能经过 r2、r1 的 conntrack，会一直刷新映射，映射过不了期。
cut() { in_ns "$(rns "$1")" nft -f - <<NFT
table inet lab_cut {
  chain pre { type filter hook prerouting priority -300; iifname "$2" meta l4proto udp drop; }
}
NFT
}
cut r1 qlab-a; cut r2 up0
sleep 12; t0=$(ms); for r in r1 r2; do in_ns "$(rns "$r")" nft delete table inet lab_cut; done; flow_back "$t0"
wait_alive 20 && t1=$(ms) && ok "映射过期、出口地址变了以后业务自动恢复：放开后 A→B 长连接 $(flow_got)ms 恢复交付，$(( $(awk -v t="$t0" '$1>t {print $1; exit}' "$W/ssh-main.log") - t0 ))ms SSH 收到第一行（这一段中断从切断算起 $(gap "$W/ssh-main.log" "$t0" "$t1") 毫秒，含 12 秒切断与 TCP 重传退避）；SSH 会话没有断" \
  || bad "映射变化后业务没恢复：$ALIVE_WHY；$(paths)"
sleep 10; note "映射变化后的路径：$(paths)"
for r in r1 r2; do in_ns "$(rns "$r")" sysctl -qw net.netfilter.nf_conntrack_udp_timeout="$to1" net.netfilter.nf_conntrack_udp_timeout_stream="$to2"; done

say "== 9 换网：A 从 r1 换到 r4（本机 172.16.4.10，出口 192.0.2.70）"
n0="$(grep -c '本机网络变化' "$W/a.qiaod.log" || true)"
t0=$(ms); move_node a r4 172.16.4; flow_back "$t0"
wait_alive 20 && t1=$(ms) && ok "换网后业务自动恢复：A→B 长连接 $(flow_got)ms 恢复交付；SSH 最长中断 $(gap "$W/ssh-main.log" "$t0" "$t1") 毫秒（同一个会话没有断），模型 API 不经 A、不受影响" \
  || bad "换网后业务没恢复：$ALIVE_WHY；$(paths)"
[ "$(grep -c '本机网络变化' "$W/a.qiaod.log" || true)" -gt "$n0" ] && ok "A 的 qiaod 发现网络变化并重新通告地址" || bad "A 的 qiaod 没发现网络变化"
sleep 10; note "换网后的路径：$(paths)"

say "== 10 休眠唤醒：冻结 A 的全部进程并断开链路，过了证明截止再唤醒"
wait_proof a 10 || true
end="$(sfield a proof_valid_until)"
mkdir -p "$FZ"
for p in $(ip netns pids "$A"); do echo "$p" >"$FZ/cgroup.procs" 2>/dev/null || true; done
echo FROZEN >"$FZ/freezer.state"
for _ in $(seq 50); do [ "$(cat "$FZ/freezer.state")" = FROZEN ] && break; sleep 0.1; done
ip -n "$A" link set eth0 down
note "A 已冻结（$(wc -l <"$FZ/cgroup.procs") 个进程）、链路断开；A 的证明截止 $(date -d @"$end" +%T)"
for _ in $(seq 1500); do [ "$(date +%s)" -gt "$((end + 5))" ] && break; sleep 0.2; done
in_ns "$A" nft -f - <<NFT
table inet ul_nosync {
  chain out { type filter hook output priority -10; ip daddr $GIP tcp dport 8443 drop; }
}
NFT
ip -n "$A" link set eth0 up; ip -n "$A" route replace default via 172.16.4.1
tw=$(ms); echo THAWED >"$FZ/freezer.state"
sleep 10
ln="$(awk -v a=$((tw + 1500)) '$1>a' "$W/ssh-main.log" | wc -l)"; lb=$(( $(awk '{print $1}' "$W/ts-7201.log") / 1000000 - tw ))
[ "$ln" = 0 ] && [ "$lb" -lt 0 ] && ok "唤醒后 10 秒（同步被挡住）：SSH 与 A→B 长连接都没有交付（B 最后一次收到在唤醒前 $(( -lb ))ms；唤醒后第一个包就按截止拒绝）" \
  || bad "证明已过截止仍有交付：唤醒后 SSH $ln 行，B 最后一次收到在唤醒后 ${lb}ms"
pp="$(sfield a proof_problem)"; hl="$(sfield a halt)"
[ -n "$pp" ] && [ -z "$hl" ] && ok "A 显示证明不可用（$pp），没有误判成时钟跳变" || bad "A：proof_problem=$pp halt=$hl"
t0=$(ms); in_ns "$A" nft delete table inet ul_nosync
wait_proof a 60 && ok "放开同步后 $(( $(ms) - t0 ))ms 取得新证明" || bad "放开同步后没有新证明"
tflowing 7201 20 && ok "A→B 长连接在放开同步后 $(( $(ms) - t0 ))ms 恢复交付（A 一侧在发，下一次发送即续上）" || bad "唤醒后 A→B 长连接没恢复"
SSH_BK="$(ssh_bk)"; t="$(ssh_resume)" && ok "同一个 SSH 会话在取得新证明后 ${t}ms 续上，没有断（B 端 sshd 的 TCP 重传状态：${SSH_BK:-读不到}）" \
  || bad "SSH 会话 140 秒内没有续上（B 端 TCP 重传状态：$SSH_BK）"
wait_alive 20 && ok "业务都已恢复：$(paths)" || bad "唤醒后业务没恢复：$ALIVE_WHY；$(paths)"
while read -r p; do echo "$p" >/sys/fs/cgroup/freezer/cgroup.procs 2>/dev/null || true; done <"$FZ/cgroup.procs"; rmdir "$FZ" 2>/dev/null || true

say "== 收尾：A、B 搬回网桥"
t0=$(ms); topo_flat
wait_alive 20 && ok "搬回网桥后业务自动恢复（$(( $(ms) - t0 ))ms）：$(paths)" || bad "搬回网桥后业务没恢复：$ALIVE_WHY"
cp "$W/a.qiaod.log" "$OUT/underlay-a.qiaod.log"
if grep -q "$TOKEN" "$OUT"/underlay* 2>/dev/null || grep -q "$(cat "$W/unlock")" "$OUT"/underlay* 2>/dev/null; then bad "证据里出现了令牌或解锁材料"; fi
if [ "$FAILS" = 0 ]; then say "全部通过"; else say "未通过 $FAILS 项"; fi
exit "$FAILS"

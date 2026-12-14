#!/usr/bin/env bash
# M3-A 第九批：规模与资源（NFR-02、NFR-05；T15）。用法：
#   QIAO_DIST=候选包/dist QIAO_RELEASE_FP=发布根指纹 test/integration/m3a/scale_lab.sh [输出目录]
# 候选包用 test/integration/lib/candidate.sh 生成；不给 QIAO_DIST 时从当前源码编译（只用于调试脚本，结果不作证据）。
# 需要 root 与 make lab-up（用其中的 G、S 与网桥）；另建 SCALE_N 个端点命名空间 qiao-e01…（底层 192.0.2.101 起），结束时删掉。
#
# 拓扑与负载（NFR-05：50 个在线端点、100 条策略、1,000 个并发业务流）：
#   - 端点排成一个环，每台向下一台访问 tcp/9000 与 udp/9001。中央策略恰好是这 2×SCALE_N 条规则；
#     每台向下一台申请这两项、由对方批准，共 2×SCALE_N 条授权。
#   - SCALE_RULES=wildcard 时中央策略只有一条 * → * any/*（ADR 0016 的默认规则），申请与授权不变。
#     每台都把其余 SCALE_N-1 台当对端，但只探测、保活有授权往来的两台（下一台、上一台），其余显示 idle。
#   - 每台一个 lib/mesh.py：向下一台开 SCALE_TCP 条 TCP、SCALE_UDP 条 UDP 流，每条每秒 SCALE_RATE 条、每条约 200 字节，
#     收方逐条核对序号；每隔 BURST_EVERY 分钟所有流同时突发 SCALE_BURST 条。
#   - 时长参数单位为分钟；服务参数取产品默认（同步 15 秒、路径探测 5 秒、证明寿命 15 分钟，dev/10）。
#
# 步骤：
#   0 搭建：网关、签名器、SCALE_N 台端点入网并起服务；发布中央策略，等全部设备签名确认已生效；记录安装体积
#   1 空闲（NFR-02）：只有到网关的隧道、没有业务。预热 IDLE_WARM 分钟后连续 IDLE_MEASURE 分钟每 SAMPLE 秒采样
#   2 授权：2×SCALE_N 条申请与批准，全部生效
#   3 业务（NFR-05）：FLOW_MIN 分钟；固定速率，每 BURST_EVERY 分钟一次突发；第 RESTART_AT 分钟一次控制面重启
#     （网关停 30 秒后起来，签名器随后重启）：端点之间的直连业务不受影响，各端随后自己重新同步。
#     内存走势从重启后 10 分钟算起，避开重启与预热
#   4 收尾核对：TCP 断连与序号错、UDP 丢失（常态与突发分开）、审计缺口与拒收、闸门与出站保护的丢弃、内存走势
#   5 签名器一轮的耗时与推送体积
#   6 秘密
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-$(mktemp -d)}"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
LOG="$OUT/scale_lab.txt"; : >"$LOG"
SCALE_RULES="${SCALE_RULES:-named}"; SCALE_N="${SCALE_N:-50}"; SCALE_TCP="${SCALE_TCP:-10}"; SCALE_UDP="${SCALE_UDP:-10}"
SCALE_RATE="${SCALE_RATE:-10}"; SCALE_BURST="${SCALE_BURST:-50}"
IDLE_WARM="${IDLE_WARM:-10}"; IDLE_MEASURE="${IDLE_MEASURE:-30}"
FLOW_MIN="${FLOW_MIN:-60}"; BURST_EVERY="${BURST_EVERY:-10}"; RESTART_AT="${RESTART_AT:-5}"; SAMPLE="${SAMPLE:-10}"
SYNC_INTERVAL="${SYNC_INTERVAL:-15s}"; PROBE_INTERVAL="${PROBE_INTERVAL:-5s}"
# 授权时长：整个实验在 24 小时内结束的用 24h，更长的用 permanent（产品提供的选项；中央规则不设上限）。
GRANT_FOR=24h; [ $(( IDLE_WARM + IDLE_MEASURE + FLOW_MIN )) -lt $(( 22 * 60 )) ] || GRANT_FOR=permanent
source test/integration/lib/lab.sh

NODES=(); for i in $(seq 1 "$SCALE_N"); do NODES+=("$(printf 'e%02d' "$i")"); done
nxt() { local i; for i in "${!NODES[@]}"; do [ "${NODES[$i]}" = "$1" ] && { echo "${NODES[$(( (i + 1) % SCALE_N ))]}"; return; }; done; }
for i in "${!NODES[@]}"; do n="${NODES[$i]}"; NSOF[$n]="qiao-$n"; LISTENOF[$n]="192.0.2.$((101 + i)):4242"; done
declare -A MPID
PT="$W/pids"; : >"$PT"   # 采样的进程表：名称 进程号
pids_write() { { echo "gw $GWPID"; echo "signer $SIGPID"; for n in "${NODES[@]}"; do echo "qiaod-$n ${QPID[$n]}"; done; } >"$PT"; }

ns_up() { # 节点 底层地址
  local ns="qiao-$1" hif="qlab-$1"
  ip netns del "$ns" 2>/dev/null || true; ip link del "$hif" 2>/dev/null || true
  ip netns add "$ns"
  ip link add "$hif" type veth peer name eth0 netns "$ns"
  ip link set "$hif" master "$LAB_BRIDGE"; ip link set "$hif" up
  ip -n "$ns" link set lo up; ip -n "$ns" link set eth0 up
  ip -n "$ns" addr add "$2/24" dev eth0
}
scale_cleanup() {
  [ -n "${SAMPPID:-}" ] && kill "$SAMPPID" 2>/dev/null || true
  for n in "${NODES[@]}"; do ip netns del "qiao-$n" 2>/dev/null || true; ip link del "qlab-$n" 2>/dev/null || true; done
}
trap 'exec 2>>"$W/cleanup.err"; lab_cleanup; scale_cleanup' EXIT   # 收尾杀进程时 shell 的“Killed”提示不进输出

# survey 标签：逐台取本机接口的完整状态（一行一台），打印汇总。
survey() {
  local f="$W/survey-$1.jsonl"; : >"$f"
  for n in "${NODES[@]}"; do
    ctl "$n" peers --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); print(json.dumps({"node":sys.argv[1],"next":sys.argv[2],"d":d}))' "$n" "${VIP[$(nxt "$n")]}" >>"$f" || echo "{\"node\":\"$n\",\"d\":null}" >>"$f"
  done
  python3 - "$f" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
bad = [r["node"] for r in rows if r["d"] is None]
ok = [r for r in rows if r["d"] is not None]
on = sum(r["d"]["control"] == "online" for r in ok)
seqs = sorted({r["d"]["proof_sequence"] for r in ok})
direct = sum(any(p["ip"] == r["next"] and p.get("path") == "direct" for p in r["d"]["peers"]) for r in ok)
unsent = sum(r["d"]["audit"]["unsent"] for r in ok)
rej = [r["node"] for r in ok if r["d"]["audit"].get("rejected")]
drops = {k: sum(r["d"][k] for r in ok) for k in ("drop_out_dst", "drop_out_src", "drop_in_src")}
problems = [f'{r["node"]}：{r["d"].get("proof_problem") or r["d"].get("halt") or r["d"].get("unfinished")}' for r in ok
            if r["d"].get("proof_problem") or r["d"].get("halt") or r["d"].get("unfinished")]
paths = {}
for r in ok:
    for p in r["d"]["peers"]:
        paths[p.get("path") or "空"] = paths.get(p.get("path") or "空", 0) + 1
json.dump(paths, open(sys.argv[1][:-len(".jsonl")] + ".paths.json", "w"))
print(f"答复 {len(ok)}/{len(rows)}；控制面在线 {on}；证明序号 {seqs}；对端路径 {dict(sorted(paths.items()))}；到下一台直连 {direct}；"
      f"未传审计批 {unsent}；拒收 {len(rej)}；闸门丢弃 {drops}；问题 {problems or '无'}"
      + (f"；没答复：{bad}" if bad else ""))
PY
}
guard_drops() { local s=0 n v; for n in "${NODES[@]}"; do v="$(in_ns "${NSOF[$n]}" nft list table inet qiao_guard 2>/dev/null | grep -o 'packets [0-9]*' | awk '{s+=$2} END {print s+0}')"; s=$((s + ${v:-0})); done; echo "$s"; }
# applied 版本：已签名确认“这一版”生效的台数与总台数。带签名器时网关按最新一组签名对象里的策略算“已发布”，
# 新版签出来之前旧版仍算已发布、各台对旧版的确认都在，所以必须指定版本，否则会把旧版的确认当成新版的。
applied() { in_ns "$G" "$BIN/qiao-gateway" policy-status --dir "$W/g" --json 2>/dev/null | python3 -c 'import json,sys
r=json.load(sys.stdin); print(sum(x["state"]=="applied" and str(x["published"])==sys.argv[1] for x in r), len(r))' "${1:-}" 2>/dev/null || echo "0 0"; }
mesh_sum() { python3 - "$W/mesh" "$@" <<'PY'
import glob, json, sys
d = [json.load(open(f)) for f in sorted(glob.glob(sys.argv[1] + "/*.json"))]
tx = {p: {k: sum(x["tx"][p][k] for x in d) for k in "sb"} for p in ("tcp", "udp")}
rx = {p: {k: sum(s[p][k] for x in d for s in x["rx"].values()) for k in "sb"} for p in ("tcp", "udp")}
keys = ("tcp_connects", "tcp_disconnects", "tcp_connect_fail", "tcp_seq_err", "udp_dup", "udp_reorder")
c = {k: sum(x[k] for x in d) for k in keys}
lag = max(x["max_lag_ms"] for x in d) if d else 0
if len(sys.argv) > 2 and sys.argv[2] == "json":
    print(json.dumps({"tx": tx, "rx": rx, **c, "max_lag_ms": lag, "done": all(x["done"] for x in d), "n": len(d)}))
else:
    print(f"进程 {len(d)}；TCP 发 {tx['tcp']['s']}+{tx['tcp']['b']} 收 {rx['tcp']['s']}+{rx['tcp']['b']}；"
          f"UDP 发 {tx['udp']['s']}+{tx['udp']['b']} 收 {rx['udp']['s']}+{rx['udp']['b']}（常态+突发）；"
          f"连接 {c['tcp_connects']} 断开 {c['tcp_disconnects']} 连接失败 {c['tcp_connect_fail']} 序号错 {c['tcp_seq_err']}；"
          f"UDP 重复 {c['udp_dup']} 乱序 {c['udp_reorder']}；发送最大落后 {lag} 毫秒")
PY
}
gwdb() { python3 - "$W/g/gateway.db" "$@" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
for r in c.execute(sys.argv[2], sys.argv[3:]): print(*r)
PY
}

[ "$SCALE_RULES" = named ] || [ "$SCALE_RULES" = wildcard ] || { echo "SCALE_RULES 只能是 named 或 wildcard" >&2; exit 2; }
say "== 0 搭建：网关、签名器、$SCALE_N 台端点；中央策略$([ "$SCALE_RULES" = wildcard ] && echo "一条 * → * any/*" || echo " $(( 2 * SCALE_N )) 条")"
note "参数：每台 TCP $SCALE_TCP 条、UDP $SCALE_UDP 条流（合计 $(( SCALE_N * (SCALE_TCP + SCALE_UDP) )) 条），每流每秒 $SCALE_RATE 条；突发每流 $SCALE_BURST 条、每 $BURST_EVERY 分钟一次；空闲预热 $IDLE_WARM + 测量 $IDLE_MEASURE 分钟，业务 $FLOW_MIN 分钟；同步 $SYNC_INTERVAL、路径探测 $PROBE_INTERVAL；授权时长 $GRANT_FOR"
note "主机：$(nproc) 核，内存 $(free -m | awk '/^Mem:/{print $2}') MiB，内核 $(uname -r)；所有命名空间共用这台机器的 CPU 与内存"
for i in "${!NODES[@]}"; do ns_up "${NODES[$i]}" "192.0.2.$((101 + i))"; done
lab_setup
t0=$(ms)
for n in "${NODES[@]}"; do enroll "$n"; done
note "$SCALE_N 台入网（邀请、申请、管理员批准、领取身份，逐台）：$(( $(ms) - t0 ))ms"
for n in "${NODES[@]}"; do start_qiaod "$n"; done
start_signer
if [ "$SCALE_RULES" = wildcard ]; then echo '{"rules":[{"src":"*","dst":"*","proto":"any","port":"*"}]}' >"$W/policy.json"
else { echo '{"rules":['; first=1; for n in "${NODES[@]}"; do m="$(nxt "$n")"
    for pp in "tcp 9000" "udp 9001"; do set -- $pp; [ $first = 1 ] || echo ','; first=0
      printf '{"src":"%s","dst":"%s","proto":"%s","port":%s}' "${DEV[$n]}" "${DEV[$m]}" "$1" "$2"; done; done; echo ']}'; } >"$W/policy.json"
fi
t0=$(ms); PV="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/policy.json" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
[ -n "$PV" ] || bad "发布策略没有返回版本号"
for _ in $(seq 120); do set -- $(applied "$PV"); [ "$1" = "$SCALE_N" ] && break; sleep 1; done
set -- $(applied "$PV")
[ "$1" = "$SCALE_N" ] && ok "中央策略 $(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["rules"]))' "$W/policy.json") 条：发布后 $(( $(ms) - t0 ))ms 全部 $SCALE_N 台签名确认已生效（policy-status）" || bad "策略生效：$1/$2"
survey setup | sed 's/^/  记录  /' | tee -a "$LOG"
note "安装体积（候选包解开后）：$(if [ -n "${QIAO_DIST:-}" ]; then for c in qiao-gateway qiao-client qiao-admin; do printf '%s %s MiB；' "$c" "$(du -sm "$W/pkgroot/opt/qiao/$c" | cut -f1)"; done; else echo 未用候选包; fi)"

say "== 1 空闲（NFR-02）：预热 $IDLE_WARM 分钟，测量 $IDLE_MEASURE 分钟"
pids_write
python3 "$LIB/procstat.py" sample "$PT" "$SAMPLE" "$OUT/procstat.csv" & SAMPPID=$!; PIDS+=($SAMPPID)
sleep $(( IDLE_WARM * 60 ))
I0=$(date +%s); sleep $(( IDLE_MEASURE * 60 )); I1=$(date +%s)
r="$(rc python3 "$LIB/procstat.py" report "$OUT/procstat.csv" "$I0" "$I1" qiaod=80/1 gw=300/100)"
cp "$W/last.out" "$OUT/idle-report.txt"
sed -n '/^按类/,$p' "$W/last.out" | sed 's/^/  /' | tee -a "$LOG" >/dev/null
[ "$r" = 0 ] && ok "无头端 qiaod 空闲常驻内存 ≤80 MiB、CPU ≤单核 1%；网关 $SCALE_N 个在线端点无业务时 ≤300 MiB（idle-report.txt）" || bad "空闲资源超限（idle-report.txt）"
survey idle | sed 's/^/  记录  /' | tee -a "$LOG" >/dev/null
# paths_are 标签 期望（JSON）：survey 记下的对端路径分布与期望完全相同
paths_are() { python3 -c 'import json,sys; sys.exit(json.load(open(sys.argv[1])) != json.loads(sys.argv[2]))' "$W/survey-$1.paths.json" "$2"; }
if [ "$SCALE_RULES" = wildcard ]; then
  paths_are idle "{\"idle\": $(( SCALE_N * (SCALE_N - 1) ))}" \
    && ok "通配规则、没有授权时：每台把其余 $(( SCALE_N - 1 )) 台都当对端，全部不探测（idle），端点之间没有隧道（ADR 0016）" \
    || bad "通配规则、没有授权时的对端路径：$(cat "$W/survey-idle.paths.json")"
fi

say "== 2 授权：$(( 2 * SCALE_N )) 条"
declare -A RQ
t0=$(ms)
for n in "${NODES[@]}"; do m="$(nxt "$n")"
  RQ[$n.tcp]="$(request "$n" "${DEV[$m]}" 9000 --for "$GRANT_FOR")"
  RQ[$n.udp]="$(request "$n" "${DEV[$m]}" 9001 --proto udp --for "$GRANT_FOR")"
done
for n in "${NODES[@]}"; do m="$(nxt "$n")"
  for p in tcp udp; do
    wait_row "$m" in "${RQ[$n.$p]}" state pending 30 && approve "$m" "${RQ[$n.$p]}" --for "$GRANT_FOR" >/dev/null || bad "$m 批准 $n 的 $p 申请"
  done
done
eff=0
for n in "${NODES[@]}"; do for p in tcp udp; do wait_row "$n" out "${RQ[$n.$p]}" effective true 60 && eff=$((eff + 1)); done; done
[ "$eff" = $(( 2 * SCALE_N )) ] && ok "$eff 条授权全部生效（申请、批准、回执），用时 $(( $(ms) - t0 ))ms" || bad "生效的授权 $eff/$(( 2 * SCALE_N ))"

say "== 3 业务（NFR-05）：$(( SCALE_N * (SCALE_TCP + SCALE_UDP) )) 条流，$FLOW_MIN 分钟"
mkdir -p "$W/mesh"
for n in "${NODES[@]}"; do
  ip netns exec "${NSOF[$n]}" python3 "$LIB/mesh.py" run "${VIP[$n]}" "${VIP[$(nxt "$n")]}" 9000 9001 "$SCALE_TCP" "$SCALE_UDP" "$SCALE_RATE" "$SCALE_BURST" "$W/mesh/$n.json" 2>>"$W/mesh/$n.err" &
  MPID[$n]=$!; PIDS+=(${MPID[$n]})
done
for _ in $(seq 60); do
  c="$(mesh_sum json 2>/dev/null | jget tcp_connects 2>/dev/null || echo 0)"; [ "$c" -ge $(( SCALE_N * SCALE_TCP )) ] && break; sleep 1
done
[ "$c" -ge $(( SCALE_N * SCALE_TCP )) ] && ok "TCP $c 条连接已建立，UDP $(( SCALE_N * SCALE_UDP )) 条流在发" || bad "TCP 连接只建立了 $c 条"
G0="$(guard_drops)"
F0=$(date +%s); FEND=$(( F0 + FLOW_MIN * 60 )); NB=0; RESTARTED=; RS1=$F0
REST_AT=$(( F0 + RESTART_AT * 60 )); NEXTB=$(( F0 + BURST_EVERY * 60 ))
restart_cp() {
  say "  -- 控制面重启（第 $(( ($(date +%s) - F0) / 60 )) 分钟）：网关停 30 秒后起来，签名器随后重启"
  local m0 m1 up=0 t0
  m0="$(mesh_sum json)"
  stop_gw; sleep 30; t0=$(ms); start_gw; pids_write
  stop_signer; start_signer; pids_write
  for _ in $(seq 120); do set -- $(applied "$PV"); [ "$1" = "$SCALE_N" ] && break; sleep 1; done
  for _ in $(seq 60); do up="$(survey restart | grep -o '控制面在线 [0-9]*' | awk '{print $2}')"; [ "$up" = "$SCALE_N" ] && break; sleep 2; done
  m1="$(mesh_sum json)"
  [ "$up" = "$SCALE_N" ] && ok "网关起来后 $(( $(ms) - t0 ))ms 内 $SCALE_N 台都重新同步（控制面在线），签名器重启后全部签名确认已生效" || bad "网关重启后控制面在线 $up/$SCALE_N"
  python3 - "$m0" "$m1" <<'PY' && ok "网关停机与重启期间 TCP 没有断开、序号没有错（业务走端点之间的直连）" || bad "网关重启期间业务受影响"
import json, sys
a, b = (json.loads(x) for x in sys.argv[1:])
sys.exit(0 if b["tcp_disconnects"] == a["tcp_disconnects"] and b["tcp_seq_err"] == a["tcp_seq_err"] else 1)
PY
  survey restart | sed 's/^/  记录  /' | tee -a "$LOG"
  RESTARTED=1; RS1=$(date +%s)
}
while :; do
  now=$(date +%s)
  [ "$now" -lt "$FEND" ] || break
  if [ -z "$RESTARTED" ] && [ "$now" -ge "$REST_AT" ]; then restart_cp; continue; fi
  if [ "$now" -ge "$NEXTB" ]; then
    for n in "${NODES[@]}"; do kill -USR1 "${MPID[$n]}" 2>/dev/null || true; done; NB=$((NB + 1)); NEXTB=$(( NEXTB + BURST_EVERY * 60 ))
    note "第 $(( (now - F0) / 60 )) 分钟：第 $NB 次突发；$(mesh_sum)"
    continue
  fi
  nexte=$FEND; [ -z "$RESTARTED" ] && [ "$REST_AT" -lt "$nexte" ] && nexte=$REST_AT; [ "$NEXTB" -lt "$nexte" ] && nexte=$NEXTB
  sleep $(( nexte - now ))
done
[ -n "$RESTARTED" ] || note "业务段短于 $RESTART_AT 分钟，没有做控制面重启"
F1=$(date +%s)
survey flows | sed 's/^/  记录  /' | tee -a "$LOG" >"$OUT/survey-flows.txt"
if [ "$SCALE_RULES" = wildcard ]; then
  paths_are flows "{\"direct\": $(( 2 * SCALE_N )), \"idle\": $(( SCALE_N * (SCALE_N - 3) ))}" \
    && ok "通配规则、业务结束时：每台只与有授权往来的两台（上一台、下一台）直连，其余 $(( SCALE_N - 3 )) 台仍不探测（idle）" \
    || bad "通配规则、业务结束时的对端路径：$(cat "$W/survey-flows.paths.json")"
fi
cp "$W/survey-flows.jsonl" "$OUT/survey-flows.jsonl" 2>/dev/null || true
G1="$(guard_drops)"
# UDP 丢在哪里：各端的套接字接收队列溢出（ss 的 skmem d：隧道监听 :4242、业务 :9001），qiao0 的收发丢弃，内核 UDP 计数。
# 业务进程还在时取，业务套接字才在。
for n in "${NODES[@]}"; do
  echo "## $n"; in_ns "${NSOF[$n]}" ss -uamn; in_ns "${NSOF[$n]}" ip -s link show qiao0; in_ns "${NSOF[$n]}" grep '^Udp:' /proc/net/snmp
done >"$OUT/udp-diag.txt" 2>&1
for n in "${NODES[@]}"; do kill -TERM "${MPID[$n]}" 2>/dev/null || true; done
for n in "${NODES[@]}"; do wait "${MPID[$n]}" 2>/dev/null || true; done
cp -a "$W/mesh" "$OUT/mesh"

say "== 4 收尾核对"
note "$(mesh_sum)"
r=0; python3 - "$W/mesh" "$SCALE_N" "$SCALE_TCP" <<'PY' >"$W/flows.txt" || r=$?
import glob, json, sys
d = {f.rsplit("/", 1)[1][:-5]: json.load(open(f)) for f in sorted(glob.glob(sys.argv[1] + "/*.json"))}
n, ntcp = int(sys.argv[2]), int(sys.argv[3])
bad = 0
tcp_tx = sum(x["tx"]["tcp"][k] for x in d.values() for k in "sb")
tcp_rx = sum(s["tcp"][k] for x in d.values() for s in x["rx"].values() for k in "sb")
loss = {k: (sum(x["tx"]["udp"][k] for x in d.values()), sum(s["udp"][k] for x in d.values() for s in x["rx"].values())) for k in "sb"}
disc = sum(x["tcp_disconnects"] for x in d.values()); serr = sum(x["tcp_seq_err"] for x in d.values())
conn = sum(x["tcp_connects"] for x in d.values())
print(f"TCP：发出 {tcp_tx} 条，收到 {tcp_rx} 条；连接 {conn} 次（{n * ntcp} 条流），已建立后断开 {disc} 次，序号错 {serr} 次")
for k, name in (("s", "常态"), ("b", "突发")):
    tx, rx = loss[k]
    print(f"UDP {name}：发出 {tx}，收到 {rx}，丢失 {tx - rx}（{(tx - rx) / tx * 100 if tx else 0:.4f}%）")
done = all(x["done"] for x in d.values())
print(f"各业务进程正常收尾：{'是' if done else '否'}")
if not done or disc or serr or conn != n * ntcp or tcp_tx != tcp_rx:
    bad = 1
sys.exit(bad)
PY
sed 's/^/  记录  /' "$W/flows.txt" | tee -a "$LOG" >/dev/null; cp "$W/flows.txt" "$OUT/flows.txt"
[ "$r" = 0 ] && ok "TCP 全程无断开、无序号错，发出的每一条都按序收到" || bad "TCP 业务有断开、序号错或丢失（flows.txt）"
python3 - "$OUT/udp-diag.txt" <<'PY' | sed 's/^/  记录  /' | tee -a "$LOG"
import re, sys
sock, link, snmp = {}, {"rx_dropped": 0, "tx_dropped": 0}, {}
lines = open(sys.argv[1]).read().splitlines()
port = None
for i, l in enumerate(lines):
    m = re.match(r"^\S+\s+\d+\s+\d+\s+\S+:(\d+)\s", l)
    if m:
        port = m.group(1); continue
    m = re.search(r"skmem:\(.*\bd(\d+)\)", l)
    if m and port:
        k = {"4242": "隧道监听 :4242", "9001": "业务接收 :9001"}.get(port, "其他")
        sock[k] = sock.get(k, 0) + int(m.group(1)); port = None; continue
    if l.strip().startswith("RX:") and i + 1 < len(lines):
        link["rx_dropped"] += int(lines[i + 1].split()[3])
    if l.strip().startswith("TX:") and i + 1 < len(lines):
        link["tx_dropped"] += int(lines[i + 1].split()[3])
    if l.startswith("Udp:") and i + 1 < len(lines) and lines[i + 1].startswith("Udp:") and not l.split()[1].isdigit():
        for k, v in zip(l.split()[1:], lines[i + 1].split()[1:]):
            snmp[k] = snmp.get(k, 0) + int(v)
print("UDP 丢在哪里（各端合计）：套接字接收队列溢出 " + "，".join(f"{k} {v}" for k, v in sorted(sock.items())) +
      f"；qiao0 接收丢弃 {link['rx_dropped']}、发送丢弃 {link['tx_dropped']}；内核 UDP 计数 RcvbufErrors {snmp.get('RcvbufErrors', 0)}、SndbufErrors {snmp.get('SndbufErrors', 0)}（udp-diag.txt）")
PY
python3 - "$W/flows.txt" <<'PY' && ok "UDP 常态流没有丢包" || note "UDP 常态流有丢包，见 flows.txt 与上一行"
import re, sys
m = re.search(r"UDP 常态：发出 (\d+)，收到 (\d+)", open(sys.argv[1]).read())
sys.exit(0 if m and m.group(1) == m.group(2) else 1)
PY
gaps="$(gwdb 'select q.device_id, q.queue_id, q.pruned_through, count(b.batch_seq), coalesce(min(b.batch_seq),0), coalesce(max(b.batch_seq),0) from audit_queues q left join audit_batches b on b.device_id=q.device_id and b.queue_id=q.queue_id group by q.device_id, q.queue_id' | python3 -c 'import sys
qs={}; gaps=0; n=0
for l in sys.stdin:
    dev,q,pr,cnt,lo,hi=l.split(); pr,cnt,lo,hi=int(pr),int(cnt),int(lo),int(hi); n+=1
    qs[dev]=qs.get(dev,0)+1
    if cnt and (lo!=pr+1 or hi-lo+1!=cnt): gaps+=1
print(n, sum(v>1 for v in qs.values()), gaps)')"
rej="$(gwdb 'select count(*) from audit_rejects')"
set -- $gaps
unsent="$(python3 -c 'import json,sys;print(sum(json.loads(l)["d"]["audit"]["unsent"] for l in open(sys.argv[1]) if json.loads(l)["d"]))' "$W/survey-flows.jsonl")"
[ "$3" = 0 ] && [ "$2" = 0 ] && [ "$rej" = 0 ] && ok "审计：网关上 $1 条设备日志链，没有缺批、没有换队列、没有拒收；业务结束时各端未传 $unsent 批" || bad "审计缺口：链 $1、换队列 $2、缺批 $3、拒收 $rej"
[ "$G1" = "$G0" ] && ok "出站保护在业务期间没有丢包（发往组网段的包都走了隧道）" || note "出站保护丢包：业务前 $G0，业务后 $G1"
python3 - "$W/survey-flows.jsonl" <<'PY' && ok "各端闸门没有丢弃（发往未获准地址、源地址不符、未获准来源都是 0）" || note "闸门有丢弃，见 survey-flows.jsonl"
import json, sys
s = sum(r["d"][k] for r in map(json.loads, open(sys.argv[1])) if r["d"] for k in ("drop_out_dst", "drop_out_src", "drop_in_src"))
sys.exit(0 if s == 0 else 1)
PY
TW0=$(( RS1 + 600 )); [ "$TW0" -lt $(( F1 - 300 )) ] || TW0=$RS1
note "内存走势的时间窗：业务开始后第 $(( (TW0 - F0) / 60 )) 分钟到结束，共 $(( (F1 - TW0) / 60 )) 分钟"
r="$(rc python3 "$LIB/procstat.py" report "$OUT/procstat.csv" "$TW0" "$F1")"
cp "$W/last.out" "$OUT/flows-report.txt"
sed -n '/^按类/,$p' "$W/last.out" | sed 's/^/  /' | tee -a "$LOG" >/dev/null
python3 - "$OUT/flows-report.txt" <<'PY' && ok "时间窗内各进程后三分之一的平均常驻内存比前三分之一多不到 10%（flows-report.txt）" || note "有进程后三分之一的平均常驻内存比前三分之一多 10% 以上，见 flows-report.txt（时长不足以判断是否持续增长时如实登记）"
import sys
bad = 0
for l in open(sys.argv[1]):
    p = l.rstrip("\n").split("\t")
    if len(p) == 10 and p[1].isdigit():   # 进程换过的（多一列）不比
        first, last = float(p[6]), float(p[7])
        if last > first * 1.10:
            bad += 1
sys.exit(1 if bad else 0)
PY
note "网关在业务期间的常驻内存与 CPU 见 flows-report.txt 的 gw 一行"
# 稳态日志量：业务段里各进程每小时写多少行、写的是什么（周期性的重复行应当没有；状态变化与告警照常记）。
python3 - "$W" "$F0" "$F1" >"$OUT/log-volume.txt" <<'PY'
import collections, datetime, glob, os, re, sys
w, f0, f1 = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
hours = (f1 - f0) / 3600
groups = {"网关": [w + "/gw.log"], "签名器": [w + "/signer.log"], "qiaod": sorted(glob.glob(w + "/*.qiaod.log"))}
print(f"业务段 {(f1 - f0) // 60} 分钟内的日志行数（含控制面重启那一段）")
for name, files in groups.items():
    n, kinds, levels = 0, collections.Counter(), collections.Counter()
    for f in files:
        if not os.path.exists(f):
            continue
        for l in open(f, errors="replace"):
            m = re.match(r'time=(\S+) level=(\S+) msg=("[^"]*"|\S+)', l)
            if not m:
                continue
            t = datetime.datetime.fromisoformat(m.group(1).replace("Z", "+00:00")).timestamp()
            if f0 <= t <= f1:
                n += 1; levels[m.group(2)] += 1; kinds[m.group(3).strip('"')] += 1
    per = f"，每台每小时 {n / len(files) / hours:.1f} 行" if len(files) > 1 else ""
    print(f"{name}（{len(files)} 个进程）：{n} 行，每小时 {n / hours:.1f} 行{per}；级别 " + "，".join(f"{k} {v}" for k, v in sorted(levels.items())))
    for k, v in kinds.most_common(8):
        print(f"  {v:6d}  {k}")
PY
grep -v '^  ' "$OUT/log-volume.txt" | sed 's/^/  记录  /' | tee -a "$LOG" >/dev/null

say "== 5 签名器一轮：$SCALE_N 台设备的按设备证明与推送体积"
stop_signer
ts=()
for _ in 1 2 3; do t0=$(ms); "${ADM[@]}" signer "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --once 2>>"$W/signer.log" >/dev/null || bad "signer --once 失败"; ts+=($(( $(ms) - t0 ))); done
start_signer; pids_write
sz="$(gwdb 'select (select count(*) from state_views), (select sum(length(proof)+length(policy)) from state_views), (select length(proof)+length(policy)+length(membership)+length(revocation) from state_bundle where id=1)')"
set -- $sz
note "signer --once 三次：${ts[*]}ms（含解锁、为 $SCALE_N 台签证明、写最新提交记录、推给网关）"
note "推送内容：全网一份 $3 字节，加 $1 台设备各自的证明与策略视图共 $2 字节（原文；JSON 里按 base64 再大约三分之一）"

say "== 6 秘密"
leak=0
for s in "$(cat "$W/unlock")"; do grep -rqF -- "$s" "$OUT" && leak=1; done
[ "$leak" = 0 ] && ok "证据里没有解锁秘密" || bad "证据里出现了解锁秘密"

say ""
[ "$FAILS" = 0 ] && say "结果：全部通过" || say "结果：$FAILS 项未通过"
exit "$FAILS"

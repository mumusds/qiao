#!/usr/bin/env bash
# M3-A 第十批：中央设备撤销的在线传播（NFR-03；T07）。用法：
#   QIAO_DIST=候选包/dist QIAO_RELEASE_FP=发布根指纹 test/integration/m3a/propagate_lab.sh [输出目录]
# 候选包用 test/integration/lib/candidate.sh 生成；不给 QIAO_DIST 时从当前源码编译（只用于调试脚本，结果不作证据）。
# 需要 root 与 make lab-up（用其中的 G、S 与网桥）；另建 PROP_O 个观察端 qiao-o01…（底层 192.0.2.101 起）与
# PROP_V 个被撤销端 qiao-v01…（底层 192.0.2.151 起），结束时删掉。
# 服务参数全取产品默认：同步 15 秒、路径探测 5 秒；签名器按默认间隔查看登记簿，有变化即另签（dev/10）。
# SIGNER_ARGS="--poll 2s" 可复现第十二批之前的查看间隔，用于改前改后对比。
#
# NFR-03 原文：“在线撤销传播 P95 ≤5 秒……持续流和新连接至少测 100 次……中央设备撤销从权威状态源受理到端点执行计。
# 使用各端独立日志核对”。做法：
#   - 每台被撤销端向每台观察端申请 tcp/9000、由观察端批准（PROP_V×PROP_O 条中央规则与授权），并对每台观察端保持一条
#     心跳连接（每 50 毫秒一行，lib/beat.py）。
#   - 逐台撤销被撤销端。从发出 qiao-admin revoke 起计（比“受理”略早，结果偏保守），到观察端自己的服务日志里
#     撤销之后的第一条“规则已更新”为止；qiaod 在新规则装进数据面之后才写这一条，即该观察端的执行时刻。
#     一台被撤销端给出 PROP_O 个样本，共 PROP_V×PROP_O 个。
#   - 持续流：观察端执行之后不再收到这台被撤销端的数据（容差 PROP_TOL 毫秒，留给已在套接字里的数据）。
#     新连接：全部观察端执行之后，被撤销端向每台观察端新建连接，都连不上。
#   - 两次撤销之间随机等 0～PROP_GAP 秒，让撤销时刻相对各端同步周期的相位分散。
#
# 步骤：
#   0 搭建：网关、签名器、全部端点入网并起服务；发布中央策略，等全部设备签名确认已生效
#   1 授权与心跳流
#   2 逐台撤销，记各观察端的执行时刻
#   3 汇总：P50、P95、最大；P95 ≤5 秒为通过。另按签名器日志（“已为新的权威状态签发证明”的时刻与 took_ms）
#     把每个样本拆成四段：撤销命令、命令返回到签名器开始这一轮、这一轮（签发、写最新提交记录、交给网关）、
#     网关收下到观察端执行（状态提示、同步、验签、装规则）
#   4 秘密
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-$(mktemp -d)}"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
LOG="$OUT/propagate_lab.txt"; : >"$LOG"
PROP_O="${PROP_O:-10}"; PROP_V="${PROP_V:-10}"; PROP_GAP="${PROP_GAP:-15}"; PROP_TOL="${PROP_TOL:-100}"; PROP_WAIT="${PROP_WAIT:-60}"
SYNC_INTERVAL="${SYNC_INTERVAL:-15s}"; PROBE_INTERVAL="${PROBE_INTERVAL:-5s}"
source test/integration/lib/lab.sh

OBS=(); VIC=()
for i in $(seq 1 "$PROP_O"); do OBS+=("$(printf 'o%02d' "$i")"); done
for i in $(seq 1 "$PROP_V"); do VIC+=("$(printf 'v%02d' "$i")"); done
declare -A UIP
for i in "${!OBS[@]}"; do n="${OBS[$i]}"; UIP[$n]="192.0.2.$((101 + i))"; done
for i in "${!VIC[@]}"; do n="${VIC[$i]}"; UIP[$n]="192.0.2.$((151 + i))"; done
for n in "${OBS[@]}" "${VIC[@]}"; do NSOF[$n]="qiao-$n"; LISTENOF[$n]="${UIP[$n]}:4242"; done

ns_up() { # 节点
  local ns="qiao-$1" hif="qlab-$1"
  ip netns del "$ns" 2>/dev/null || true; ip link del "$hif" 2>/dev/null || true
  ip netns add "$ns"
  ip link add "$hif" type veth peer name eth0 netns "$ns"
  ip link set "$hif" master "$LAB_BRIDGE"; ip link set "$hif" up
  ip -n "$ns" link set lo up; ip -n "$ns" link set eth0 up
  ip -n "$ns" addr add "${UIP[$1]}/24" dev eth0
}
prop_cleanup() {
  for n in "${OBS[@]}" "${VIC[@]}"; do ip netns del "qiao-$n" 2>/dev/null || true; ip link del "qlab-$n" 2>/dev/null || true; done
}
trap 'exec 2>>"$W/cleanup.err"; lab_cleanup; prop_cleanup' EXIT   # 收尾杀进程时 shell 的“Killed”提示不进输出
# applied 版本：已签名确认“这一版”生效的台数与总台数。带签名器时网关按最新一组签名对象里的策略算“已发布”，
# 新版签出来之前旧版仍算已发布、各台对旧版的确认都在，所以必须指定版本，否则会把旧版的确认当成新版的。
applied() { in_ns "$G" "$BIN/qiao-gateway" policy-status --dir "$W/g" --json 2>/dev/null | python3 -c 'import json,sys
r=json.load(sys.stdin); print(sum(x["state"]=="applied" and str(x["published"])==sys.argv[1] for x in r), len(r))' "${1:-}" 2>/dev/null || echo "0 0"; }
ALL=$(( PROP_O + PROP_V ))

say "== 0 搭建：网关、签名器、$PROP_O 台观察端、$PROP_V 台被撤销端；中央策略 $(( PROP_O * PROP_V )) 条"
say "  程序：$QIAO_BUILT"
note "参数：同步 $SYNC_INTERVAL、路径探测 $PROBE_INTERVAL（产品默认）；两次撤销之间随机等 0～$PROP_GAP 秒；持续流容差 $PROP_TOL 毫秒"
note "主机：$(nproc) 核，内存 $(free -m | awk '/^Mem:/{print $2}') MiB，内核 $(uname -r)；所有命名空间共用这台机器的 CPU 与内存"
for n in "${OBS[@]}" "${VIC[@]}"; do ns_up "$n"; done
lab_setup
for n in "${OBS[@]}" "${VIC[@]}"; do enroll "$n"; done
for n in "${OBS[@]}" "${VIC[@]}"; do start_qiaod "$n"; done
start_signer
{ echo '{"rules":['; first=1; for v in "${VIC[@]}"; do for o in "${OBS[@]}"; do [ $first = 1 ] || echo ','; first=0
    printf '{"src":"%s","dst":"%s","proto":"tcp","port":9000}' "${DEV[$v]}" "${DEV[$o]}"; done; done; echo ']}'; } >"$W/policy.json"
t0=$(ms); PV="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/policy.json" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
[ -n "$PV" ] || bad "发布策略没有返回版本号"
for _ in $(seq 120); do set -- $(applied "$PV"); [ "$1" = "$ALL" ] && break; sleep 1; done
set -- $(applied "$PV")
[ "$1" = "$ALL" ] && ok "中央策略发布后 $(( $(ms) - t0 ))ms 全部 $ALL 台签名确认已生效" || bad "策略生效：$1/$2"

say "== 1 授权与心跳流"
declare -A RQ
t0=$(ms)
for v in "${VIC[@]}"; do for o in "${OBS[@]}"; do RQ[$v.$o]="$(request "$v" "${DEV[$o]}" 9000 --for 8h)"; done; done
for v in "${VIC[@]}"; do for o in "${OBS[@]}"; do
  wait_row "$o" in "${RQ[$v.$o]}" state pending 60 && approve "$o" "${RQ[$v.$o]}" --for 8h >/dev/null || bad "$o 批准 $v 的申请"
done; done
eff=0
for v in "${VIC[@]}"; do for o in "${OBS[@]}"; do wait_row "$v" out "${RQ[$v.$o]}" effective true 60 && eff=$((eff + 1)); done; done
[ "$eff" = $(( PROP_O * PROP_V )) ] && ok "$eff 条授权全部生效，用时 $(( $(ms) - t0 ))ms" || bad "生效的授权 $eff/$(( PROP_O * PROP_V ))"
mkdir -p "$W/beat"
for o in "${OBS[@]}"; do
  ip netns exec "${NSOF[$o]}" python3 "$LIB/beat.py" serve "${VIP[$o]}" 9000 "$W/beat/$o.json" 2>>"$W/beat/$o.err" & PIDS+=($!)
done
sleep 1
for v in "${VIC[@]}"; do
  dsts=(); for o in "${OBS[@]}"; do dsts+=("${VIP[$o]}"); done
  ip netns exec "${NSOF[$v]}" python3 "$LIB/beat.py" send "${VIP[$v]}" 9000 50 "$W/beat/$v.json" "${dsts[@]}" 2>>"$W/beat/$v.err" & PIDS+=($!)
done
# alive 毫秒：各观察端在这么久之内都收到了每台还没撤销的被撤销端的数据，打印缺的对数。
alive() { python3 - "$W/beat" "$1" "${@:2}" <<'PY'
import json, sys, time
d, within, pairs = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
now = time.time() * 1000
miss = 0
for p in pairs:
    o, vip = p.split("=")
    try:
        last = json.load(open(f"{d}/{o}.json")).get(vip, 0)
    except (OSError, ValueError):
        last = 0
    miss += now - last > within
print(miss)
PY
}
pairs_of() { local o v; for v in "$@"; do for o in "${OBS[@]}"; do echo "$o=${VIP[$v]}"; done; done; }
for _ in $(seq 60); do [ "$(alive 2000 $(pairs_of "${VIC[@]}"))" = 0 ] && break; sleep 1; done
m="$(alive 2000 $(pairs_of "${VIC[@]}"))"
[ "$m" = 0 ] && ok "$(( PROP_O * PROP_V )) 条心跳连接都在送达（每 50 毫秒一行）" || bad "心跳没有送达的有 $m 对"

say "== 2 逐台撤销：从发出撤销命令起，到每台观察端自己的日志写下“规则已更新”"
CSV="$OUT/propagate.csv"; echo "victim,observer,revoke_start_ms,revoke_return_ms,exec_ms,propagate_ms,last_rx_after_exec_ms,signed_ms,sign_took_ms" >"$CSV"
FLOWBAD=0; NEWBAD=0; MISS=0
for k in "${!VIC[@]}"; do v="${VIC[$k]}"
  sleep "$(python3 -c "import random; print(round(random.uniform(0, $PROP_GAP), 2))")"
  m="$(alive 2000 $(pairs_of "$v"))"; [ "$m" = 0 ] || note "$v 撤销之前有 $m 台观察端 2 秒内没收到它的心跳"
  declare -A LN=(); for o in "${OBS[@]}"; do LN[$o]="$(wc -l <"$W/$o.qiaod.log")"; done
  SL="$(wc -l <"$W/signer.log")"
  t0=$(ms)
  "${ADM[@]}" revoke "${AF[@]}" --device "${DEV[$v]}" >/dev/null || bad "撤销 $v 失败"
  t1=$(ms)
  args=(); for o in "${OBS[@]}"; do args+=("$o=$W/$o.qiaod.log=${LN[$o]}"); done
  res="$(python3 - "$t0" "$PROP_WAIT" "${args[@]}" <<'PY'
import datetime, sys, time
t0, wait = int(sys.argv[1]), float(sys.argv[2])
want = {}
for a in sys.argv[3:]:
    o, path, skip = a.split("=")
    want[o] = (path, int(skip))
found = {}
deadline = time.time() + wait
while len(found) < len(want) and time.time() < deadline:
    for o, (path, skip) in want.items():
        if o in found:
            continue
        for i, line in enumerate(open(path, errors="replace")):
            if i < skip or "msg=规则已更新" not in line:
                continue
            ts = line.split(" ", 1)[0].removeprefix("time=")
            t = int(datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)
            if t >= t0:
                found[o] = t
                break
    time.sleep(0.1)
for o in want:
    print(o, found.get(o, 0))
PY
)"
  sleep 1   # 让观察端写出执行之后的心跳记录（每 0.1 秒一次）
  # 撤销之后签名器第一次为新状态签发：完成时刻（日志行的时刻）与这一轮的用时
  sg="$(python3 - "$W/signer.log" "$SL" "$t0" <<'PY'
import datetime, re, sys
path, skip, t0 = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
for i, line in enumerate(open(path, errors="replace")):
    if i < skip or "msg=已为新的权威状态签发证明" not in line:
        continue
    ts = line.split(" ", 1)[0].removeprefix("time=")
    t = int(datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)
    m = re.search(r"took_ms=(\d+)", line)
    if t >= t0 and m:
        print(t, m.group(1)); break
else:
    print(",")
PY
)"; read -r sd st <<<"${sg/,/ }"
  while read -r o te; do
    if [ "$te" = 0 ]; then MISS=$((MISS + 1)); bad "$o 在 $PROP_WAIT 秒内没有执行对 $v 的撤销"; echo "$v,$o,$t0,$t1,,,,${sd:-},${st:-}" >>"$CSV"; continue; fi
    lr="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], 0))' "$W/beat/$o.json" "${VIP[$v]}")"
    after=$(( lr - te )); [ "$after" -le "$PROP_TOL" ] || { FLOWBAD=$((FLOWBAD + 1)); note "$o 执行之后 ${after}ms 仍收到 $v 的数据"; }
    echo "$v,$o,$t0,$t1,$te,$(( te - t0 )),$after,${sd:-},${st:-}" >>"$CSV"
  done <<<"$res"
  cp=(); : >"$W/newconn"
  for o in "${OBS[@]}"; do
    { in_ns "${NSOF[$v]}" timeout 3 bash -c "exec 3<>/dev/tcp/${VIP[$o]}/9000" 2>/dev/null && echo "$o" >>"$W/newconn"; } & cp+=($!)
  done
  for p in "${cp[@]}"; do wait "$p" || true; done
  for o in $(cat "$W/newconn"); do NEWBAD=$((NEWBAD + 1)); note "撤销之后 $v 仍能新连到 $o:9000"; done
  note "$v：撤销命令 $(( t1 - t0 ))ms；各观察端执行 $(echo "$res" | awk -v t0="$t0" '$2>0{printf "%s %d；", $1, $2-t0}')"
done
[ "$MISS" = 0 ] && ok "$(( PROP_O * PROP_V )) 个样本全部在 $PROP_WAIT 秒内执行" || bad "$MISS 个样本没有执行"
[ "$FLOWBAD" = 0 ] && ok "持续流：观察端执行之后不再收到被撤销端的数据（容差 ${PROP_TOL}ms）" || bad "持续流：$FLOWBAD 对在执行之后仍收到数据"
[ "$NEWBAD" = 0 ] && ok "新连接：撤销之后被撤销端向每台观察端新建连接都失败（$(( PROP_O * PROP_V )) 次）" || bad "新连接：$NEWBAD 次撤销之后仍连得上"

say "== 3 汇总（NFR-03：在线撤销传播 P95 ≤5 秒）"
r="$(python3 - "$CSV" <<'PY'
import csv, math, sys
v = sorted(int(r["propagate_ms"]) for r in csv.DictReader(open(sys.argv[1])) if r["propagate_ms"])
if not v:
    print("没有样本"); sys.exit(1)
q = lambda p: v[max(0, math.ceil(p * len(v)) - 1)]
print(f"样本 {len(v)} 个；P50 {q(0.5)}、P95 {q(0.95)}、最大 {v[-1]}、最小 {v[0]} 毫秒（就近取秩）")
sys.exit(0 if len(v) >= 100 and q(0.95) <= 5000 else 2)
PY
)" && rr=0 || rr=$?
note "$r（明细 propagate.csv）"
python3 - "$CSV" <<'PY' | while read -r line; do note "$line"; done
import csv, math, sys
rows = [r for r in csv.DictReader(open(sys.argv[1])) if r["propagate_ms"] and r["signed_ms"] and r["sign_took_ms"]]
if not rows:
    print("分段：签名器日志里没有找到本轮签发的时刻"); sys.exit(0)
def seg(f):
    v = sorted(f(r) for r in rows)
    q = lambda p: v[max(0, math.ceil(p * len(v)) - 1)]
    return f"P50 {q(0.5)}、P95 {q(0.95)}、最大 {v[-1]}"
i = lambda r, k: int(r[k])
print(f"分段（毫秒，{len(rows)} 个样本，就近取秩）：")
print("  从撤销命令返回（登记簿已提交，约等于规格的“受理”）到观察端执行：" + seg(lambda r: i(r, "exec_ms") - i(r, "revoke_return_ms")))
print("  撤销命令：" + seg(lambda r: i(r, "revoke_return_ms") - i(r, "revoke_start_ms")))
print("  命令返回到签名器开始这一轮：" + seg(lambda r: i(r, "signed_ms") - i(r, "sign_took_ms") - i(r, "revoke_return_ms")))
print("  签名器这一轮（签发、写最新提交记录、交给网关）：" + seg(lambda r: i(r, "sign_took_ms")))
print("  网关收下到观察端执行：" + seg(lambda r: i(r, "exec_ms") - i(r, "signed_ms")))
PY
[ "$rr" = 0 ] && ok "在线撤销传播 P95 ≤5 秒，样本 ≥100 个" || bad "在线撤销传播未达 NFR-03：$r"
for o in "${OBS[@]}"; do grep -c 'msg=规则已更新' "$W/$o.qiaod.log" | sed "s/^/$o 规则已更新 /"; done >"$OUT/rule-updates.txt"
grep -h 'level=WARN\|level=ERROR' "$W"/o*.qiaod.log 2>/dev/null | sed 's/^time=[^ ]* //' | sort | uniq -c | sort -rn | head -20 >"$OUT/observer-warnings.txt" || true

say "== 4 秘密"
sec="$(cat "$W/unlock")"
if grep -rqF "$sec" "$OUT" "$W"/*.qiaod.log "$W/gw.log" "$W/signer.log" 2>/dev/null; then bad "输出或服务日志里出现解锁秘密"; else ok "输出与服务日志里没有解锁秘密"; fi

say ""
[ "$FAILS" = 0 ] && say "结果：全部通过" || say "结果：$FAILS 项未通过"
exit $(( FAILS > 0 ))

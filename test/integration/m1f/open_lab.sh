#!/usr/bin/env bash
# M1-F：默认规则、通配规则与“全部端口”的授权（ADR 0016）。需要 root 与已启动的实验网（make lab-up）。
# S 管理端兼状态签名器，G 网关，A、B、C 端点。全部用编译出的命令操作。
#
# 核对（POL-01、UX-01、UX-06、PRIV-01；T05、T06、T27、T28 的实验网部分）：
#   1 全新网络不发布任何策略：签名器签入默认规则，设备之间互相看得到、可以申请；没有往来的对端不探测
#   2 默认规则下申请具体端口：仍要目的端批准才通
#   3 全部端口的授权：批准后任意 TCP 端口可达；方向与设备粒度不变
#   4 全部端口与具体端口并存：撤回其一不误报；撤回全部端口后立即全断
#   5 把默认规则换成 tcp/*、udp/*：全部端口的申请没有规则覆盖，具体端口照常
#   6 只写具体规则：恢复原来的口径（无关设备互相不可见、不能申请）
#   7 规则文件漏写端口不会被当成任意端口
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M1-F/lab}"
mkdir -p "$OUT"
LOG="$OUT/open_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh

eff() { row "$1" "$2" "$3" effective; }
state() { row "$1" "$2" "$3" state; }
related() { ctl "$1" peers --json | python3 -c 'import json,sys
d=json.load(sys.stdin)
print(sum(1 for p in d["peers"] if p.get("related")))'; }
wait_policy() { # 节点 版本 最长秒
  for _ in $(seq $(( $3 * 5 ))); do [ "$(ctl "$1" rules --json | jget policy_version 2>/dev/null || echo 0)" = "$2" ] && return 0; sleep 0.2; done
  return 1
}

say "== 0 搭建：建网、网关、三台设备、状态签名器；不发布任何策略"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
for _ in $(seq 100); do [ "$(ctl a rules --json | jget proof_valid_until)" != 0 ] && [ "$(ctl b rules --json | jget proof_valid_until)" != 0 ] && [ "$(ctl c rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.2; done
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"
for p in 9000 9001 9002; do ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" $p & PIDS+=($!); done
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 9000 & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/tcp.py" serve "${VIP[c]}" 9000 & PIDS+=($!)

say "== 1 默认规则（ADR 0016）"
"${ADM[@]}" policy "${AF[@]}" >"$OUT/policy-default.txt"
grep -q "任意设备 → 任意设备" "$OUT/policy-default.txt" && grep -q "1 条规则" "$OUT/policy-default.txt" && ok "从未发布过策略的网络：签名器签入一条默认规则（任意设备 → 任意设备）" || bad "默认规则不对：$(cat "$OUT/policy-default.txt")"
[ "$(related a)" = 2 ] && [ "$(related b)" = 2 ] && [ "$(related c)" = 2 ] && ok "每台设备都看得到另外两台，并且可以向它们申请" || bad "可申请的设备数：A=$(related a) B=$(related b) C=$(related c)"
sleep 3
[ "$(path a "${VIP[b]}")" = idle ] && [ "$(path a "${VIP[c]}")" = idle ] && [ "$(path b "${VIP[c]}")" = idle ] && ok "没有申请或授权往来的对端：不探测、不建隧道（路径显示“尚未连接”）" || bad "没有往来却建了路径：a-b=$(path a "${VIP[b]}") a-c=$(path a "${VIP[c]}") b-c=$(path b "${VIP[c]}")"
ctl a doctor --json >"$OUT/doctor-a.json" && ok "doctor 全部通过：尚未连接不算故障" || bad "doctor 把尚未连接当成了故障"
ctl a peers >"$OUT/peers-a.txt"
send a "${VIP[b]}" 9000 x 1 >/dev/null 2>&1 && bad "没有授权却连通" || ok "默认规则只是允许申请：没有目的端同意，A→B 不通（默认拒绝）"

say "== 2 默认规则下申请具体端口"
ID1="$(request a "${DEV[b]}" 9000)"
wait_row b in "$ID1" state pending 15 && ok "A 向 B 申请 tcp/9000：隧道按需建立，B 的入口出现待处理" || bad "B 没有收到申请"
send a "${VIP[b]}" 9000 x 1 >/dev/null 2>&1 && bad "B 未批准却连通" || ok "B 未批准：不通"
approve b "$ID1" >/dev/null
wait_row a out "$ID1" effective true 15 && send a "${VIP[b]}" 9000 hello 2 >/dev/null && ok "B 批准后 A→B tcp/9000 连通" || bad "批准后未连通"
[ "$(row a out "$ID1" not_after)" = 0 ] && ok "默认规则不限时长：未指定时长的批准是永久" || bad "默认批准的截止是 $(row a out "$ID1" not_after)"
send a "${VIP[b]}" 9001 x 1 >/dev/null 2>&1 && bad "未申请的 9001 连通" || ok "同一台设备的其他端口（9001）不通"
[ "$(path a "${VIP[c]}")" = idle ] && ok "A 与 C 仍没有往来：仍不探测" || bad "A-C 的路径变成了 $(path a "${VIP[c]}")"

say "== 3 全部端口的授权"
[ "$(rc ctl a request --to "${DEV[b]}" --json)" != 0 ] && ok "不写 --port 的申请被拒绝（不会被当成全部端口）" || bad "不写端口的申请被接受"
IDALL="$(request a "${DEV[b]}" '*')"
wait_row b in "$IDALL" state pending 15 && [ "$(row b in "$IDALL" proto)" = any ] && [ "$(row b in "$IDALL" port)" = 0 ] && ok "A 申请 B 的全部端口（--port '*'）：B 收到 any/0 的申请" || bad "全部端口的申请未到 B"
ctl b show --id "$IDALL" >"$OUT/card-all.txt"
grep -q "全部端口" "$OUT/card-all.txt" && grep -q "全部 TCP 与 UDP 端口" "$OUT/card-all.txt" && ok "批准卡片写明“全部端口”及其后果" || bad "卡片没有全部端口的提示"
send a "${VIP[b]}" 9001 x 1 >/dev/null 2>&1 && bad "未批准却连通" || ok "B 未批准：9001 不通"
approve b "$IDALL" >/dev/null
wait_row a out "$IDALL" effective true 15 && ok "B 批准并生效后 A 显示已允许" || bad "A 没有变为已允许"
send a "${VIP[b]}" 9001 x 2 >/dev/null && send a "${VIP[b]}" 9002 y 2 >/dev/null && ok "A→B 的任意 TCP 端口（9001、9002）连通" || bad "全部端口授权后仍不通"
in_ns "$A" ping -c 1 -W 1 "${VIP[b]}" >/dev/null 2>&1 && bad "ICMP 也通了" || ok "全部端口只含 TCP 与 UDP：ping 不通"
send b "${VIP[a]}" 9000 x 1 >/dev/null 2>&1 && bad "反向 B→A 连通" || ok "反向 B→A 不通（授权有方向）"
send c "${VIP[b]}" 9000 x 1 >/dev/null 2>&1 && bad "C→B 连通" || ok "C→B 不通（授权只给 A）"
send a "${VIP[c]}" 9000 x 1 >/dev/null 2>&1 && bad "A→C 连通" || ok "A→C 不通（C 没有同意过）"
ctl a rules >"$OUT/rules-a.txt"; ctl b rules >"$OUT/rules-b.txt"

say "== 4 全部端口与具体端口并存、撤回"
r="$(rc ctl b withdraw --id "$ID1")"
[ "$r" = 0 ] && wait_row a out "$ID1" effective false 15 && ok "撤回具体端口 tcp/9000：成功，不因另有全部端口的授权而误报" || bad "撤回具体端口（退出码 $r）：$(cat "$W/last.out")"
send a "${VIP[b]}" 9000 x 2 >/dev/null && ok "9000 仍由全部端口的授权放行（这是全部端口的含义）" || bad "全部端口仍在却不通"
t0=$(ms)
ctl b withdraw --id "$IDALL" >/dev/null
send a "${VIP[b]}" 9001 x 1 >/dev/null 2>&1 && bad "撤回全部端口后仍连通" || ok "B 撤回全部端口：9001 立即不通（$(( $(ms) - t0 )) ms 内完成撤回与复测）"
send a "${VIP[b]}" 9000 x 1 >/dev/null 2>&1 && bad "撤回后 9000 仍连通" || ok "9000 同样不通：两条授权都已撤回"
wait_row a out "$IDALL" effective false 15 && ok "A 收到通知后不再显示已允许" || bad "A 仍显示已允许"

say "== 5 不允许全部端口：把默认规则换成 tcp/*、udp/*"
cat >"$W/p-proto.json" <<JSON
{"rules":[{"src":"*","dst":"*","proto":"tcp","port":"*","max":"8h"},{"src":"*","dst":"*","proto":"udp","port":"*"}]}
JSON
publish "$W/p-proto.json"
VER="$("${ADM[@]}" policy "${AF[@]}" | sed -n 's/^策略第 \([0-9]*\) 版.*/\1/p')"
wait_policy a "$VER" 30 && wait_policy b "$VER" 30 || bad "新策略没有到达设备"
r="$(rc ctl a request --to "${DEV[b]}" --port '*' --json)"
[ "$r" != 0 ] && grep -q "没有覆盖" "$W/last.out" && ok "全部端口的申请没有规则覆盖：提交被拒" || bad "全部端口的申请仍被接受（退出码 $r）：$(cat "$W/last.out")"
ID5="$(request a "${DEV[b]}" 9002 --for permanent)"
wait_row b in "$ID5" state pending 15 || bad "9002 申请未到 B"
approve b "$ID5" --for permanent >/dev/null
wait_row a out "$ID5" effective true 15 && send a "${VIP[b]}" 9002 z 2 >/dev/null && ok "具体端口照常申请、批准、连通" || bad "tcp/* 规则下具体端口未连通"
na="$(row a out "$ID5" not_after)"; nb="$(row a out "$ID5" not_before)"
[ "$na" != 0 ] && [ $(( na - nb )) = 28800 ] && ok "规则的上限 8 小时把“永久”的批准截短到 8 小时" || bad "上限没有生效：起 $nb 止 $na"

say "== 6 只写具体规则：恢复原来的口径"
cat >"$W/p-named.json" <<JSON
{"rules":[{"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9000}]}
JSON
publish "$W/p-named.json"
VER="$("${ADM[@]}" policy "${AF[@]}" | sed -n 's/^策略第 \([0-9]*\) 版.*/\1/p')"
wait_policy a "$VER" 30 && wait_policy b "$VER" 30 && wait_policy c "$VER" 30 || bad "新策略没有到达设备"
sleep 2
[ "$(related a)" = 1 ] && [ "$(related c)" = 0 ] && ok "A 只与 B 有规则；C 与谁都没有规则，不再能申请" || bad "可申请的设备数：A=$(related a) C=$(related c)"
wait_row a out "$ID5" effective false 15 && ok "tcp/9002 不再有规则覆盖：已有的授权随即停止" || bad "规则删除后 9002 的授权仍有效"
send a "${VIP[b]}" 9002 x 1 >/dev/null 2>&1 && bad "规则删除后 9002 仍连通" || ok "9002 不通"
[ "$(rc ctl c request --to "${DEV[b]}" --port 9000 --json)" != 0 ] && ok "C 向 B 申请被拒：没有规则" || bad "没有规则的申请被接受"
[ "$(path a "${VIP[b]}")" != idle ] && ok "写明两端的规则：照旧主动探测（路径 $(path a "${VIP[b]}")）" || bad "具体规则下没有探测"

say "== 7 规则文件的写法"
echo "{\"rules\":[{\"src\":\"${DEV[a]}\",\"dst\":\"${DEV[b]}\",\"proto\":\"tcp\"}]}" >"$W/p-noport.json"
[ "$(rc "${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/p-noport.json")" != 0 ] && ok "漏写端口的规则被拒绝（不会被当成任意端口）" || bad "漏写端口的规则被接受"
echo "{\"rules\":[{\"src\":\"*\",\"dst\":\"*\",\"proto\":\"any\",\"port\":22}]}" >"$W/p-any22.json"
[ "$(rc "${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/p-any22.json")" != 0 ] && ok "协议 any 配具体端口被拒绝" || bad "any/22 被接受"
echo "{\"rules\":[{\"src\":\"*\",\"dst\":\"*\",\"proto\":\"icmp\",\"port\":\"*\"}]}" >"$W/p-icmp.json"
[ "$(rc "${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/p-icmp.json")" != 0 ] && ok "tcp、udp、any 之外的协议被拒绝" || bad "icmp 规则被接受"
"${ADM[@]}" policy "${AF[@]}" >"$OUT/policy-final.txt"

leak=0
grep -qF -- "$(cat "$W/unlock")" "$W"/*.log "$LOG" && leak=1
dump_status
grep -q "PRIVATE KEY" "$W"/*.log "$W"/*/status-dump.json 2>/dev/null && leak=1
[ "$leak" = 0 ] && ok "服务日志、状态文件里没有解锁秘密与私钥" || bad "发现秘密外泄"
grep -q "$AIP\|$BIP\|$CIP" "$W"/*/status-dump.json && bad "本机接口的状态里出现了对端真实地址" || ok "本机接口的状态不含任何对端的真实地址"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

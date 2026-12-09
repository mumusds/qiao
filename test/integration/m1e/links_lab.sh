#!/usr/bin/env bash
# M1-E2：本机连接日志（ADR 0017；勘误 D1、D2）。需要 root 与已启动的实验网（make lab-up）。
# S 管理端兼状态签名器，G 网关，A、B 端点。全部用编译出的命令操作。
#
# 核对（T09、X04 的本机部分）：
#   1 隧道建立：两端各自记下一条“仍连着”的记录
#   2 对端断电：本机记下断开时间；对端恢复后是一条新记录
#   3 本机服务重启：没来得及记断开的记录标为“结束时间未知”，不编造时间；记录不丢
#   4 写满：覆盖最旧的，业务不受影响
#   5 查看：按对端筛选；输出不含真实地址；记录没有上传网关
#
# 用法：test/integration/m1e/links_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M1-E2/lab}"
mkdir -p "$OUT"
LOG="$OUT/links_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh

# links：节点 对端设备编号 → 每行“id 路径 结束方式 是否有结束时间”，新的在前。
links() { ctl "$1" connections --json --limit 1000 | python3 -c 'import json,sys
for l in json.load(sys.stdin):
    if l["peer"]==sys.argv[1]: print(l["id"], l["path"], l["ended"] or "open", 1 if l.get("down") else 0)' "$2"; }
top() { links "$1" "$2" | head -1; }
wait_top() { for _ in $(seq $(( $4 * 5 ))); do top "$1" "$2" | grep -q "$3" && return 0; sleep 0.2; done; return 1; }  # 节点 对端 期望 最长秒
count() { ctl "$1" connections --json --limit 1000 | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))'; }

say "== 0 搭建：建网、网关、两台设备、状态签名器；默认规则"
lab_setup
enroll a; enroll b
start_qiaod a; start_qiaod b
start_signer
for _ in $(seq 100); do [ "$(ctl a rules --json | jget proof_valid_until)" != 0 ] && [ "$(ctl b rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.2; done
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 9000 & PIDS+=($!)
[ "$(ctl a connections)" = "没有连接记录。" ] && ok "没有往来时连接日志为空" || bad "初始应为空：$(ctl a connections)"

say "== 1 隧道建立"
ID1="$(grant a b 9000)" && ok "A 申请、B 批准 tcp/9000" || bad "授权没有建立"
wait_top a "${DEV[b]}" "direct open" 15 && ok "A 记下：与 B 直连，仍连着" || bad "A 的记录：$(top a "${DEV[b]}")"
wait_top b "${DEV[a]}" "direct open" 15 && ok "B 也各自记下：与 A 直连，仍连着" || bad "B 的记录：$(top b "${DEV[a]}")"
ctl a connections >"$OUT/connections-1.txt"
grep -q "node-b" "$OUT/connections-1.txt" && grep -q "直连  仍连着" "$OUT/connections-1.txt" && grep -q "只保存在本机" "$OUT/connections-1.txt" && ok "命令行输出写明对端名称、路径、仍连着，并说明只保存在本机" || bad "输出：$(cat "$OUT/connections-1.txt")"

say "== 2 对端断电，再恢复"
FIRST="$(top a "${DEV[b]}" | cut -d' ' -f1)"
stop_qiaod b
wait_top a "${DEV[b]}" "direct down 1" 90 && ok "B 停止后，A 记下断开时间" || bad "A 没有记到断开：$(top a "${DEV[b]}")"
start_qiaod b
wait_top a "${DEV[b]}" "direct open" 60 && [ "$(top a "${DEV[b]}" | cut -d' ' -f1)" != "$FIRST" ] && ok "B 恢复后是一条新记录，旧记录保持已断开" || bad "恢复后的记录：$(links a "${DEV[b]}" | tr '\n' ';')"
links b "${DEV[a]}" | grep -q "direct unknown 0" && ok "B 自己那条没来得及记断开的记录：结束时间未知，没有编造时间" || bad "B 的旧记录：$(links b "${DEV[a]}" | tr '\n' ';')"

say "== 3 本机服务重启"
N="$(count a)"
stop_qiaod a; start_qiaod a
wait_top a "${DEV[b]}" "direct open" 60 || bad "A 重启后没有新记录"
links a "${DEV[b]}" | sed -n 2p | grep -q "direct unknown 0" && ok "A 重启前仍连着的那条：结束时间未知" || bad "A 的旧记录：$(links a "${DEV[b]}" | tr '\n' ';')"
[ "$(count a)" = $((N + 1)) ] && ok "重启不丢记录（重启前 $N 条，之后 $((N + 1)) 条）" || bad "重启前 $N 条，之后 $(count a) 条"
ctl a connections >"$OUT/connections-3.txt"
grep -q "结束时间未知" "$OUT/connections-3.txt" && grep -q "断开，持续" "$OUT/connections-3.txt" && ok "命令行分别写出“断开，持续多久”与“结束时间未知”" || bad "输出不全"

say "== 4 写满：覆盖最旧的"
stop_qiaod a
QIAOD_ARGS+=(--connections-max 2); start_qiaod a; unset "QIAOD_ARGS[-1]" "QIAOD_ARGS[-1]"
wait_top a "${DEV[b]}" "direct open" 60 || bad "A 重启后没有新记录"
[ "$(count a)" = 2 ] && ok "上限设为 2 条：只留最新的 2 条，最旧的被覆盖" || bad "上限 2 条时有 $(count a) 条"
wait_row a out "$ID1" effective true 30 && send a "${VIP[b]}" 9000 hello 2 >/dev/null && ok "写满之后业务照常：A→B tcp/9000 连通" || bad "写满之后业务受影响"

say "== 5 查看与去向"
[ "$(ctl a connections --peer node-b --json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))')" = 2 ] && ok "按对端名称筛选" || bad "按名称筛选不对"
[ "$(rc ctl a connections --peer no-such-device)" != 0 ] && ok "不认识的对端：报错，不返回别人的记录" || bad "不认识的对端没有报错"
ctl a connections --json >"$OUT/connections.json"
grep -q "$AIP\|$BIP\|$GIP" "$OUT/connections.json" "$OUT"/connections-*.txt && bad "连接日志里出现了真实地址" || ok "连接日志不含任何真实地址（只有设备编号、名称、组网地址）"
python3 - "$W/g/gateway.db" >"$W/gwtables.txt" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
print(" ".join(r[0] for r in c.execute("select name from sqlite_master where type='table'")))
print(c.execute("select count(*) from audit_events where kind not like 'request.%' and kind not like 'grant.%'").fetchone()[0])
PY
! grep -qw links "$W/gwtables.txt" && [ "$(sed -n 2p "$W/gwtables.txt")" = 0 ] && ok "网关库里没有连接记录：没有这张表，上报的事件里也只有授权事件" || bad "网关上出现了连接记录"
UNLOCK="$(cat "$W/unlock")"
grep -qF "$UNLOCK" "$W"/*.log "$OUT"/* 2>/dev/null && bad "发现秘密外泄" || ok "服务日志与输出里没有解锁秘密"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

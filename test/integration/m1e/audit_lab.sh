#!/usr/bin/env bash
# M1-E1：授权日志上传（ADR 0017）。需要 root 与已启动的实验网（make lab-up）。
# S 管理端兼状态签名器，G 网关，A、B、C 端点。全部用编译出的命令操作。
#
# 核对（AUD-01、AUD-03、AUD-04 的授权事件部分）：
#   1 申请、批准、生效：两端各自签名上报，网站“授权”页合并显示，审计页列出经过
#   2 撤回：授权页状态随之变化
#   3 网关不可达期间的事件留在本机队列，恢复后补传
#   4 网关丢了一批：页面明示缺少日志
#   5 网站只读：三种角色都能看，没有任何批准、撤回入口；未登录看不到
#   6 上传的内容与服务日志不含秘密与真实地址之外的多余信息
#
# 用法：test/integration/m1e/audit_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M1-E1/lab}"
mkdir -p "$OUT"
LOG="$OUT/audit_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
source "$LIB/web.sh"

# grow：授权页里“来源 目的 端口”所在行的第 N 个单元格（去标签）。
grow() { python3 -c 'import re,sys,html
src,dst,scope,n=sys.argv[1:5]
for row in re.findall(r"<tr>(.*?)</tr>", sys.stdin.read(), re.S):
    tds=[html.unescape(re.sub(r"\s+"," ",re.sub(r"<[^>]+>"," ",t))).strip() for t in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
    if len(tds)>=6 and tds[0]==src and tds[1]==dst and tds[2]==scope:
        print(tds[int(n)]); break' "$@"; }
gstate() { page adm /grants | grow "node-$1" "node-$2" "$3" 3; }   # 来源 目的 端口 → 状态一列
wait_gstate() { for _ in $(seq $(( $5 * 5 ))); do gstate "$1" "$2" "$3" | grep -q "$4" && return 0; sleep 0.2; done; return 1; }  # 来源 目的 端口 期望 最长秒
gwdb() { python3 - "$W/g/gateway.db" "$@" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
for r in c.execute(sys.argv[2], sys.argv[3:]): print(*r)
c.commit()
PY
}

say "== 0 搭建：建网、网关、三台设备、状态签名器、网站；不发布策略（默认规则）"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
web_setup
"${GW[@]}" account add "${GD[@]}" --email ro@corp.test --role auditor >>"$LOG"
stop_gw; start_gw; web_wait
r1="$(login adm admin@corp.test)"; r2="$(login ro ro@corp.test)"
[ "$r1$r2" = "303 $URL/overview303 $URL/overview" ] && ok "管理员、只读审计员登录" || bad "登录：$r1 / $r2"
for _ in $(seq 100); do [ "$(ctl a rules --json | jget proof_valid_until)" != 0 ] && [ "$(ctl b rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.2; done
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 9000 & PIDS+=($!)
page adm /grants >"$OUT/grants-empty.html"
grep -q "还没有设备上报授权" "$OUT/grants-empty.html" && ok "还没有任何授权时，授权页写明“还没有设备上报”" || bad "空授权页不对"

say "== 1 申请、批准、生效"
ID1="$(request a "${DEV[b]}" 9000)"
wait_row b in "$ID1" state pending 15 || bad "B 没有收到申请"
wait_gstate a b tcp/9000 "等待批准" 20 && ok "A 申请 B 的 tcp/9000：授权页出现这一条，状态“等待批准”" || bad "授权页没有出现待批准的申请：$(gstate a b tcp/9000)"
approve b "$ID1" >/dev/null
wait_row a out "$ID1" effective true 15 && send a "${VIP[b]}" 9000 hello 2 >/dev/null && ok "B 批准后 A→B tcp/9000 连通" || bad "批准后未连通"
wait_gstate a b tcp/9000 "生效中" 20 && ok "授权页状态变为“生效中”" || bad "授权页状态：$(gstate a b tcp/9000)"
for _ in $(seq 50); do page adm /grants | grow node-a node-b tcp/9000 3 | grep -q "说法不同\|只有" || break; sleep 0.2; done
page adm /grants >"$OUT/grants-active.html"
[ "$(grow node-a node-b tcp/9000 3 <"$OUT/grants-active.html")" = "生效中" ] && ok "两端都已上报且说法一致：不显示差异说明" || bad "两端说法：$(grow node-a node-b tcp/9000 3 <"$OUT/grants-active.html")"
[ "$(grow node-a node-b tcp/9000 4 <"$OUT/grants-active.html")" = "直到撤回" ] && ok "期限显示“直到撤回”（默认永久）" || bad "期限：$(grow node-a node-b tcp/9000 4 <"$OUT/grants-active.html")"
page adm /audit >"$OUT/audit-1.html"
for w in "发出申请" "申请已送达对方" "收到申请" "批准" "授权已生效" "确认授权已生效"; do grep -q ">$w<" "$OUT/audit-1.html" || bad "审计页缺少事件“$w”"; done
grep -q "设备上报" "$OUT/audit-1.html" && grep -q "没有连接记录" "$OUT/audit-1.html" && ok "审计页列出两端上报的六条经过，标明“设备上报”，并写明没有连接记录" || bad "审计页说明不全"
grep -q "日志不完整" "$OUT/audit-1.html" && bad "没有缺口却显示日志不完整" || ok "日志完整时不显示缺口提示"

say "== 2 撤回"
ctl b withdraw --id "$ID1" >/dev/null
wait_gstate a b tcp/9000 "已撤回" 20 && ok "B 撤回：授权页状态变为“已撤回”" || bad "撤回后授权页状态：$(gstate a b tcp/9000)"
send a "${VIP[b]}" 9000 x 1 >/dev/null 2>&1 && bad "撤回后仍连通" || ok "撤回后 A→B 不通"

say "== 3 网关不可达期间的事件：留在本机，恢复后补传"
stop_gw
ID2="$(request a "${DEV[b]}" 9001)"
wait_row b in "$ID2" state pending 15 && ok "网关停止期间 A 仍能向 B 申请（两端直连）" || note "网关停止期间申请没有送达 B（无直连路径）"
sleep 4
UNSENT="$(ctl a peers --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["audit"]["unsent"])')"
[ "$UNSENT" -ge 1 ] && ok "A 的本机队列里有 $UNSENT 批尚未传到网关" || bad "网关不可达时本机队列应有未传批次"
start_gw; web_wait
login adm admin@corp.test >/dev/null
wait_gstate a b tcp/9001 "等待批准\|已申请" 30 && ok "网关恢复后，期间的申请出现在授权页" || bad "恢复后没有补传：$(gstate a b tcp/9001)"
for _ in $(seq 50); do [ "$(ctl a peers --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["audit"]["unsent"])')" = 0 ] && break; sleep 0.2; done
[ "$(ctl a peers --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["audit"]["unsent"])')" = 0 ] && ok "补传完成后 A 的未传批数回到 0" || bad "A 仍有未传批次"
has adm /audit "日志不完整" && bad "补传之后不应有缺口" || ok "补传之后链完整，没有缺口提示"

say "== 4 网关丢了一批：页面明示"
stop_gw
gwdb "select count(*) from audit_batches where device_id = ?" "${DEV[a]}" >"$W/n.txt"
gwdb "delete from audit_batches where device_id = ? and batch_seq = 1" "${DEV[a]}"
start_gw; web_wait
login adm admin@corp.test >/dev/null
page adm /audit >"$OUT/audit-gap.html"
[ "$(cat "$W/n.txt")" -ge 2 ] && grep -q "日志不完整" "$OUT/audit-gap.html" && grep -q "缺少日志" "$OUT/audit-gap.html" && grep -q "第 1 批没有收到" "$OUT/audit-gap.html" \
  && ok "从网关库里删掉 A 的第 1 批（共 $(cat "$W/n.txt") 批）：审计页显示“缺少日志，第 1 批没有收到”" || bad "删掉一批后页面没有显示缺口"
has adm /grants "有设备的日志不完整" && ok "授权页同时提示有设备的日志不完整" || bad "授权页没有提示日志不完整"

say "== 5 网站只读"
[ "$(where ro /grants | cut -d' ' -f1)" = 200 ] && ok "只读审计员能看授权页" || bad "只读审计员看授权页：$(where ro /grants)"
page ro /grants >"$OUT/grants-ro.html"
grep -q 'action="/grants' "$OUT/grants-ro.html" && bad "授权页出现了提交入口" || ok "授权页没有任何批准、撤回入口"
grep -q "网站不能批准、修改或撤回" "$OUT/grants-ro.html" && ok "页面写明网站不能批准、修改或撤回授权" || bad "页面缺少说明"
[ "$(where anon /grants)" = "303 $URL/login" ] && ok "未登录访问授权页被带到登录页" || bad "未登录访问授权页：$(where anon /grants)"
grep -qi "<script" "$OUT/grants-ro.html" "$OUT/audit-gap.html" && bad "页面含脚本" || ok "授权页与审计页不含脚本"
r="$(in_ns "$S" curl -sk --noproxy '*' --max-time 5 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"auth":"AA==","batches":["AA=="]}' "https://$GIP:8443/v1/audit/batches")"
[ "$r" = 401 ] && ok "没有设备凭据的上传被拒（401）" || bad "无凭据上传返回 $r"

say "== 6 秘密与真实地址"
UNLOCK="$(cat "$W/unlock")"
leak=0
for f in "$W"/*.log "$W"/gw.log "$OUT"/*.html; do grep -qF "$UNLOCK" "$f" 2>/dev/null && leak=1; done
[ "$leak" = 0 ] && ok "服务日志与页面里没有解锁秘密" || bad "发现秘密外泄"
grep -q "$AIP\|$BIP\|$CIP" "$OUT"/grants-*.html "$OUT"/audit-*.html && bad "页面出现了设备的真实地址" || ok "授权页与审计页不含任何设备的真实地址"
gwdb "select count(*) from audit_events where proto not in ('tcp','udp','any')" >"$W/x.txt"
[ "$(cat "$W/x.txt")" = 0 ] && ok "网关保存的事件只有授权元数据（协议、端口、设备编号、时间）" || bad "事件里有意外内容"

# 存作证据的页面里有会话的防伪令牌：会话随实验结束而失效，仍然抹掉再留存。
sed -i 's/name="csrf" value="[^"]*"/name="csrf" value="（已抹去）"/g' "$OUT"/*.html

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

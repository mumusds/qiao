#!/usr/bin/env bash
# M1-D：本机受限接口与无头操作。需要 root 与已启动的实验网（make lab-up）。
#
# 覆盖：T20（只用 CLI 全程操作、卡片、修订与摘要、JSON 与退出码）、T24 / T14（无权 OS 账户被拒并留痕、
# 只读账户不能批准、对外暴露诊断）、T22（并发操作不产生中间态）、T23 / T27（许可、路径、服务可用性
# 分别显示并带来源；缺回执不显示已允许）、X05 / POL-07（看不到无关设备的关系，本机的策略视图里没有它们的规则）、
# OPS-04（事件只通知一次、无头可查）。
#
# 用法：test/integration/m1d/local_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M1-D/lab}"
mkdir -p "$OUT"
LOG="$OUT/local_lab.txt"
: >"$LOG"
RG=qiaolab-read; OG=qiaolab-op
QIAOD_ARGS="--read-group $RG --operator-group $OG --check-interval 2s --alert-after 3s"
source test/integration/lib/lab.sh

stage() { row "$1" "$2" "$3" stage; }
state() { row "$1" "$2" "$3" state; }
xc() { set +e; "$@" >"$W/last.out" 2>"$W/last.err"; local r=$?; set -e; echo $r; }   # 退出码；输出留在 last.out / last.err
uctl() { # 账户 节点 命令 参数…：以另一个 OS 账户调用 qiaoctl（不给状态目录：它本来也读不了）
  local u="$1" n="$2" c="$3"; shift 3
  in_ns "${NSOF[$n]}" setpriv --reuid "$u" --regid "$(id -g "$u")" --init-groups "$BIN/qiaoctl" "$c" --socket "$SOCKS/$n.sock" "$@"
}
users_cleanup() { for u in qiaolab-biz qiaolab-view qiaolab-oper; do userdel "$u" 2>/dev/null || true; done; groupdel "$RG" 2>/dev/null || true; groupdel "$OG" 2>/dev/null || true; }
trap 'lab_cleanup; users_cleanup' EXIT
users_cleanup
groupadd "$RG"; groupadd "$OG"
useradd -M -N -s /usr/sbin/nologin qiaolab-biz                 # 业务账户：不在任何组网组里（例如运行 AI 生成代码的账户）
useradd -M -N -s /usr/sbin/nologin -G "$RG" qiaolab-view        # 只读
useradd -M -N -s /usr/sbin/nologin -G "$OG" qiaolab-oper        # 操作者
chmod 755 "$W" "$BIN"

say "== 0 搭建：建网、网关、三台设备、状态签名器"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
cat >"$W/policy.json" <<JSON
{"rules":[
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":22,"max":"8h"},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9000},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9001},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9002},
 {"src":"${DEV[b]}","dst":"${DEV[c]}","proto":"tcp","port":8443}
]}
JSON
publish "$W/policy.json"
for _ in $(seq 100); do [ "$(ctl a rules --json 2>/dev/null | jget proof_valid_until)" != 0 ] && [ "$(ctl b rules --json | jget proof_valid_until)" != 0 ] && [ "$(ctl c rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.2; done
wait_path a "${VIP[b]}" direct 20 >/dev/null || true
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 9000 & SVC9000=$!; PIDS+=($SVC9000)
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"

say "== 1 本机接口只在 Unix 套接字上（CL-03）"
[ -S "$SOCKS/b.sock" ] && ok "qiaod 建立了本机接口套接字" || bad "没有套接字"
sleep 0.5
l="$(in_ns "$B" ss -ltnH | awk '{print $4}' | sed 's/%qiao0//' | sort | tr '\n' ' ')"
[ "$l" = "${VIP[b]}:4243 ${VIP[b]}:9000 " ] && ok "B 上的 TCP 监听只有对端控制端口与测试服务：本机接口没有监听任何网络端口（$l）" || bad "多出了 TCP 监听：$l"
[ ! -e "$W/b/status.json" ] && [ ! -e "$W/b/qiaod.pid" ] && ok "不再有全员可读的状态文件与进程号文件" || bad "旧的状态文件仍在"

say "== 2 无头机只用 CLI 走完全程（T20）"
ID="$(request a "${VIP[b]}" 22 --for 8h)"
wait_row b in "$ID" state pending 15 && ok "A 用组网地址指定对端并提交申请；B 的入口出现待处理" || bad "B 没有收到申请"
[ "$(stage a out "$ID")" = wait_peer ] && ok "A 显示“已送达 · 待对端批准”（注明在等谁）" || bad "A 的阶段是 $(stage a out "$ID")"
[ "$(ctl b in --filter pending --json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))')" = 1 ] && [ "$(ctl b peers --json | jget pending_in)" = 1 ] && ok "B 的入口筛选“待处理”有 1 条，待办数为 1" || bad "待处理筛选或待办数不对"
ctl b show --id "$ID" >"$OUT/card.txt"
AFP="$(ctl a peers --json | jget self.fingerprint)"; BFP="$(ctl b peers --json | jget self.fingerprint)"
grep -q "${VIP[a]}" "$OUT/card.txt" && grep -q "${VIP[b]}" "$OUT/card.txt" && grep -q "$AFP" "$OUT/card.txt" && grep -q "$BFP" "$OUT/card.txt" && grep -q "SSH · TCP 22" "$OUT/card.txt" && grep -q "申请 8 小时" "$OUT/card.txt" && grep -q "修订" "$OUT/card.txt" \
  && ok "批准前的卡片含双方组网地址、双方完整身份指纹、方向、TCP 22、申请时长、修订与摘要" || bad "卡片缺字段"
REV="$(row b in "$ID" revision)"; DIG="$(row b in "$ID" digest)"
[ "$(xc ctl b approve --id "$ID" --for 1h </dev/null)" = 2 ] && ok "非交互批准不带 --expect：拒绝（退出码 2）" || bad "不带 --expect 的非交互批准没有被拒"
[ "$(xc ctl b approve --id "$ID" --for 1h --expect "$((REV+1)):$DIG")" = 6 ] && [ "$(xc ctl b approve --id "$ID" --expect "$REV:0000000000000000")" = 6 ] && ok "修订或摘要不符：拒绝（退出码 6）" || bad "错误的 --expect 没有被拒"
[ "$(state b in "$ID")" = pending ] && ok "以上被拒的批准都没有改变状态" || bad "状态被改成 $(state b in "$ID")"
[ "$(xc ctl b approve --id "$ID" --for 1h --expect "$REV:$DIG" --json)" = 0 ] && [ "$(jget request_id <"$W/last.out")" = "$ID" ] && ok "带正确修订与摘要批准成功，JSON 输出申请编号" || { bad "批准失败"; cat "$W/last.err" >>"$LOG"; }
wait_row a out "$ID" stage allowed 15 && [ "$(row a out "$ID" effective)" = true ] && ok "A 收到生效回执后显示“✓ 已允许”" || bad "A 未显示已允许：$(stage a out "$ID")"
ctl a out >"$OUT/out-a.txt"; ctl b in >"$OUT/in-b.txt"
grep -q "✓ 已允许" "$OUT/out-a.txt" && grep -q "剩余" "$OUT/out-a.txt" && grep -q "至 " "$OUT/out-a.txt" && ok "列表同时显示“剩余多久”与“到哪个时间”" || bad "列表缺少时限显示"
na="$(row b in "$ID" not_after)"; nb="$(row b in "$ID" not_before)"
[ $((na - nb)) = 3600 ] && ok "A 申请 8 小时、B 批 1 小时：有效期为 1 小时" || bad "有效期是 $((na - nb)) 秒"
# 编辑：成为新修订，原批准作废，旧的修订与摘要不能再用。
[ "$(xc ctl a request --edit "$ID" --port 22 --for 1h)" = 0 ] || bad "编辑失败"
wait_row b in "$ID" state pending 15 && [ "$(row b in "$ID" revision)" != "$REV" ] && [ "$(row b in "$ID" digest)" != "$DIG" ] && ok "A 编辑申请后成为新修订：B 重新显示为待处理，摘要变化" || bad "编辑后 B 的状态不对"
[ "$(row a out "$ID" effective)" = false ] && ok "编辑后原批准立即作废：A 不再放行" || bad "编辑后 A 仍放行"
[ "$(xc ctl b approve --id "$ID" --expect "$REV:$DIG")" = 6 ] && ok "拿旧修订的摘要去批准新修订：拒绝（过期点击不放行）" || bad "旧修订的批准被接受"
approve b "$ID" --for 1h >/dev/null; wait_row a out "$ID" stage allowed 15 || bad "重新批准后未生效"
# 撤回并删除。
[ "$(xc ctl b withdraw --id "$ID" --delete)" = 0 ] && [ -z "$(state b in "$ID")" ] && ok "B 撤回并删除：入口列表不再显示" || bad "撤回并删除失败"
wait_row a out "$ID" stage ended 15 && [ "$(row a out "$ID" stage_text)" = "已撤回" ] && ok "A 一侧显示“已撤回”" || bad "A 的阶段是 $(stage a out "$ID")"
[ "$(xc ctl a delete --id "$ID" --direction out)" = 0 ] && [ -z "$(state a out "$ID")" ] && ok "A 从出口列表删除已结束的记录" || bad "A 删除失败"
ID0="$(request a "${DEV[b]}" 9000 --for 8h)"; wait_row b in "$ID0" state pending 15
approve b "$ID0" --for 8h >/dev/null; wait_row a out "$ID0" stage allowed 15 || bad "9000 未生效"
[ "$(xc ctl b delete --id "$ID0" --direction in)" = 6 ] && [ "$(state b in "$ID0")" = approved ] && ok "仍在放行的行不能直接删除（须先撤回）" || bad "放行中的行被删除"
ctl a status --json >/dev/null && ctl a rules >/dev/null && ok "status、rules 等只读命令可用" || bad "只读命令失败"
grep -aq "$(cat "$W/unlock")" /proc/${QPID[b]}/cmdline && bad "解锁秘密出现在进程参数里" || ok "qiaod 的进程参数里没有解锁秘密（只有文件路径）"

say "== 3 按 OS 账户鉴权：业务账户不能看也不能批准，只读账户不能批准（T24、T14，发布阻断项 3）"
IDP="$(request a "${DEV[b]}" 9001 --for 8h)"; wait_row b in "$IDP" state pending 15
REV="$(row b in "$IDP" revision)"; DIG="$(row b in "$IDP" digest)"
[ "$(xc uctl qiaolab-biz b in --json)" = 5 ] && ok "业务账户查看入口：拒绝（退出码 5）" || bad "业务账户能查看：$(cat "$W/last.out")"
[ "$(xc uctl qiaolab-biz b approve --id "$IDP" --for permanent --expect "$REV:$DIG")" = 5 ] && ok "业务账户申请永久批准：拒绝（退出码 5）" || bad "业务账户的批准没有被拒"
# qiaoctl 在读取申请时就已被拒；再绕过它直接向套接字发批准请求，确认服务端自己把关。
raw_op() { in_ns "$B" setpriv --reuid "$1" --regid "$(id -g "$1")" --init-groups curl -s -w ' %{http_code}' --unix-socket "$SOCKS/b.sock" -H 'Content-Type: application/json' -d "$2" http://qiaod/v1/ops; }
body() { printf '{"kind":"approve","id":"%s","seconds":%s,"expect_revision":%s,"expect_digest":"%s"}' "$IDP" "$1" "$REV" "$DIG"; }
raw_op qiaolab-biz "$(body 0)" | tr -d "\n" | grep -q '"code":"forbidden".* 403$' && ok "业务账户绕过 qiaoctl 直接向套接字发批准请求（修订与摘要都正确）：服务端返回 403" || bad "直接请求没有被拒"
raw_op qiaolab-view "$(body 3600)" | grep -q ' 403$' && ok "只读账户直接发批准请求：403" || bad "只读账户的直接请求没有被拒"
[ "$(xc uctl qiaolab-biz b withdraw --id "$ID0")" = 5 ] && [ "$(xc uctl qiaolab-biz b request --to "${VIP[c]}" --port 8443)" = 5 ] && ok "业务账户撤回、申请：拒绝" || bad "业务账户的操作没有被拒"
[ "$(xc uctl qiaolab-view b in --json)" = 0 ] && grep -q "$IDP" "$W/last.out" && ok "只读组账户可以查看入口" || bad "只读账户不能查看"
[ "$(xc uctl qiaolab-view b approve --id "$IDP" --expect "$REV:$DIG")" = 5 ] && [ "$(xc uctl qiaolab-view b deny --id "$IDP")" = 5 ] && ok "只读组账户批准、拒绝：拒绝（退出码 5）" || bad "只读账户的操作没有被拒"
[ "$(state b in "$IDP")" = pending ] && [ "$(state b in "$ID0")" = approved ] && ok "以上越权调用都没有改变任何状态" || bad "状态被改动"
ctl b events --json >"$OUT/events-b.json"
python3 - "$OUT/events-b.json" "$(id -u qiaolab-biz)" "$(id -u qiaolab-view)" "$IDP" <<'PY' && ok "越权尝试留痕：事件里有两个账户的 uid、动作与对象，同类尝试合并计数" || bad "越权事件不符"
import json, sys
evs = [e for e in json.load(open(sys.argv[1])) if e["kind"] == "ipc_denied"]
keys = {e["key"]: e for e in evs}
biz, view, idp = sys.argv[2], sys.argv[3], sys.argv[4]
for k in (f"ipc/{biz}/status", f"ipc/{biz}/approve", f"ipc/{biz}/withdraw", f"ipc/{biz}/request", f"ipc/{view}/approve", f"ipc/{view}/deny"):
    assert k in keys, (k, list(keys))
assert keys[f"ipc/{biz}/approve"]["subject"] == idp
assert all("uid" in e["detail"] for e in evs)
PY
grep -q "本机接口拒绝越权调用" "$W/b.qiaod.log" && ok "服务日志同样记下了被拒的调用（uid、pid、动作）" || bad "日志里没有越权记录"
[ "$(xc uctl qiaolab-oper b approve --id "$IDP" --for 8h --expect "$REV:$DIG")" = 0 ] && wait_row a out "$IDP" stage allowed 15 && ok "操作组账户（非 root）批准成功并生效" || { bad "操作组账户不能批准"; cat "$W/last.err" >>"$LOG"; }

say "== 4 事先批准的精确范围（OPS-02）"
ctl b withdraw --id "$IDP" >/dev/null; ctl a request --submit "$IDP" >/dev/null 2>&1 || true
ctl a request --edit "$IDP" --port 9001 --for 8h >/dev/null; wait_row b in "$IDP" state pending 15
IDQ="$(request a "${DEV[b]}" 9002 --for 8h)"; wait_row b in "$IDQ" state pending 15
printf '[{"peer":"%s","proto":"tcp","port":9001,"for":"1h"}]' "${DEV[a]}" >"$W/pre.json"
chmod 666 "$W/pre.json"; [ "$(xc ctl b approve --from-file "$W/pre.json")" != 0 ] && [ "$(state b in "$IDP")" = pending ] && ok "别人可改写的批准文件：拒绝使用" || bad "不安全的文件被接受"
chmod 600 "$W/pre.json"; [ "$(xc ctl b approve --from-file "$W/pre.json")" = 0 ] && [ "$(state b in "$IDP")" = approved ] && [ "$(state b in "$IDQ")" = pending ] && ok "权限受限的文件：只批准文件里列出的精确范围（9001），没列出的（9002）不动" || bad "按文件批准的结果不对"

say "== 5 并发操作不产生中间态（T22）"
REV="$(row b in "$IDQ" revision)"; DIG="$(row b in "$IDQ" digest)"
for i in 1 2 3 4 5; do
  ( ctl b approve --id "$IDQ" --for permanent --expect "$REV:$DIG" >/dev/null 2>&1 || true ) & p1=$!
  ( ctl b deny --id "$IDQ" >/dev/null 2>&1 || true ) & p2=$!
  ( uctl qiaolab-oper b withdraw --id "$IDQ" >/dev/null 2>&1 || true ) & p3=$!
  wait $p1 $p2 $p3
  sb="$(state b in "$IDQ")"; eb="$(row b in "$IDQ" effective)"
  case "$sb/$eb" in approved/true|denied/false|withdrawn/false) ;; *) bad "第 $i 轮：B 处于中间态 $sb/$eb";; esac
  for _ in $(seq 50); do sa="$(stage a out "$IDQ")"; { [ "$sb" = approved ] && [ "$sa" = allowed ]; } || { [ "$sb" != approved ] && [ "$sa" = ended ]; } && break; sleep 0.1; done
  { [ "$sb" = approved ] && [ "$sa" = allowed ]; } || { [ "$sb" != approved ] && [ "$sa" = ended ]; } || bad "第 $i 轮：两端不一致 B=$sb A=$sa"
  [ "$sb" = approved ] && ctl b withdraw --id "$IDQ" >/dev/null
  ctl a request --edit "$IDQ" --port 9002 --for 8h >/dev/null; wait_row b in "$IDQ" state pending 15 || bad "第 $i 轮：重新提交未到达"
  REV="$(row b in "$IDQ" revision)"; DIG="$(row b in "$IDQ" digest)"
done
ok "CLI（root）批准、CLI 拒绝、另一操作账户撤回同时发起 5 轮：结果总是三者之一，两端一致，没有中间态"

say "== 6 许可、路径、服务可用性分别显示并带来源（T23、T27、UX-04）"
[ "$(xc ctl a check --id "$ID0" --json)" = 0 ] && [ "$(jget state <"$W/last.out")" = open ] && ok "连接检查：授权有效且服务在运行 → 有服务应答" || bad "检查结果 $(cat "$W/last.out")"
kill "$SVC9000"; wait "$SVC9000" 2>/dev/null || true; sleep 2.2
[ "$(xc ctl a check --id "$ID0" --json)" = 1 ] && [ "$(jget state <"$W/last.out")" = refused ] && ok "停掉 B 上的服务：连接检查显示“没有服务在监听”" || bad "服务停机后检查结果 $(cat "$W/last.out")"
[ "$(stage a out "$ID0")" = allowed ] && [ "$(row a out "$ID0" effective)" = true ] && [ "$(state b in "$ID0")" = approved ] && ok "服务停机不改变授权字段：两端仍是已允许 / 已批准，可用性另行显示" || bad "服务停机影响了授权显示"
ctl a show --id "$ID0" >"$OUT/card-service-down.txt"
grep -q "服务连通　　对端主机拒绝连接" "$OUT/card-service-down.txt" && grep -q "本机检查于" "$OUT/card-service-down.txt" && grep -q "数据路径　　直连（本机观察" "$OUT/card-service-down.txt" && ok "卡片上许可、数据路径（本机观察）、服务连通（本机检查，带时间）各占一行" || bad "卡片没有分开显示"
[ "$(xc ctl a check --id "$ID0" --json)" = 1 ] && [ "$(jget state <"$W/last.out")" = refused ] && ok "限频：间隔内重复检查返回上次结果，不重新发起" || bad "限频行为不对"
# 策略被拒：中央没有规则。
[ "$(xc ctl a request --to "${VIP[b]}" --port 7777)" != 0 ] && grep -q "中央策略没有覆盖" "$W/last.err" && ok "中央策略没有覆盖的端口：申请被拒并说明原因" || bad "无规则的申请：$(cat "$W/last.err")"
# 对端陈旧：B 的服务停止。
stop_qiaod b
wait_path a "${VIP[b]}" none 30 >/dev/null && ok "B 的 qiaod 停止后，A 观察到路径变为“没有可用数据路径”（来源：本机观察）" || bad "A 没有观察到路径中断"
sleep 2.2; [ "$(xc ctl a check --id "$ID0" --json)" = 1 ] && [ "$(jget state <"$W/last.out")" = no_path ] && ok "此时连接检查显示“没有可用数据路径”，与“服务未监听”区分开" || bad "路径中断时检查结果 $(cat "$W/last.out")"
[ "$(xc ctl b in)" = 7 ] && ok "B 的本机服务未运行：qiaoctl 明确报告（退出码 7），不显示陈旧数据" || bad "服务未运行时退出码不是 7"
for _ in $(seq 60); do ctl a events --json | grep -q '"kind":"path_down"' && break; sleep 0.2; done
ctl a events --json | grep -q '"kind":"path_down"' && ok "持续断线记为一条异常事件" || bad "没有断线事件"
start_qiaod b
wait_path a "${VIP[b]}" direct 30 >/dev/null || true
for _ in $(seq 60); do [ "$(ctl a events --json | python3 -c 'import json,sys;print(sum(1 for e in json.load(sys.stdin) if e["kind"]=="path_down" and e.get("resolved")))')" != 0 ] && break; sleep 0.2; done
[ "$(ctl a events --json | python3 -c 'import json,sys;print(sum(1 for e in json.load(sys.stdin) if e["kind"]=="path_down" and e.get("resolved")))')" != 0 ] && ok "路径恢复后该事件标记为已恢复" || bad "断线事件没有标记恢复"
wait_row a out "$ID0" stage allowed 20 && ok "B 重启后 A 先与 B 核对再恢复“已允许”" || bad "B 重启后 A 的阶段是 $(stage a out "$ID0")：$(row a out "$ID0" reason)"

say "== 7 事件：一次性请求只通知一次，无头机可查（OPS-04）"
n1="$(ctl b events --json | python3 -c 'import json,sys;print(sum(1 for e in json.load(sys.stdin) if e["kind"]=="request_new"))')"
sleep 4   # 期间 A 会因重连而重送申请原文
n2="$(ctl b events --json | python3 -c 'import json,sys;print(sum(1 for e in json.load(sys.stdin) if e["kind"]=="request_new"))')"
uniq="$(ctl b events --json | python3 -c 'import json,sys;k=[e["key"] for e in json.load(sys.stdin) if e["kind"]=="request_new"];print(len(k)==len(set(k)))')"
[ "$n1" = "$n2" ] && [ "$uniq" = True ] && [ "$n1" -ge 4 ] && ok "每条申请的每个修订只产生一条“新的访问申请”事件（共 $n1 条），重送不重复通知" || bad "事件数 $n1 → $n2，唯一=$uniq"
ctl b events >"$OUT/events-b.txt"; grep -q "新的访问申请" "$OUT/events-b.txt" && grep -q "越权尝试" "$OUT/events-b.txt" && ok "无头机用 qiaoctl events 查看同一批事件" || bad "事件文本输出不对"

say "== 8 看不到无关设备的关系（X05、T23）"
ctl c peers --json >"$OUT/c-status.json"
# 成员目录默认开启（ADR 0008）：C 能看到 A 的名称、组网地址与指纹，但只是“仅目录”条目——
# 没有规则、没有数据路径、没有真实地址。关闭目录后连这些也看不到，见 site_lab.sh。
python3 -c 'import json,sys
ps=[p for p in json.load(open(sys.argv[1]))["peers"] if p["device_id"]==sys.argv[2]]
sys.exit(0 if all((not p["related"]) and p.get("path","none") in ("","none") for p in ps) else 1)' "$OUT/c-status.json" "${DEV[a]}" \
  && ! grep -q "$AIP" "$OUT/c-status.json" && ok "C 与 A 之间没有中央规则：A 在 C 上至多是目录条目，没有规则、数据路径或真实地址" || bad "C 的状态里 A 带有规则、数据路径或真实地址"
grep -q "$ID0\|$IDP\|$IDQ" "$OUT/c-status.json" && bad "C 看到了 A–B 之间的申请" || ok "C 看不到 A–B 之间的任何申请与授权"
[ "$(xc ctl c request --to "${VIP[a]}" --port 22)" != 0 ] && ok "C 不能向与它没有中央规则的 A 发起申请" || bad "C 向 A 的申请被接受"
# 端点只收到自己的策略视图（POL-07、ADR 0026）。规则编号由管理端按“来源、目的、协议、端口”算出（admin.ruleID），
# 在签名对象里是明文，直接按字节查本机落盘的 policy.cbor。
rid() { python3 -c 'import hashlib,sys;print("r-"+hashlib.sha256("\0".join(sys.argv[1:]).encode()).hexdigest()[:16])' "$@"; }
RAB="$(rid "${DEV[a]}" "${DEV[b]}" tcp 22)"; RBC="$(rid "${DEV[b]}" "${DEV[c]}" tcp 8443)"
has() { grep -qaF "$2" "$W/$1/policy.cbor"; }
has a "$RAB" && has b "$RAB" && ! has c "$RAB" && ok "A→B:22 的规则（$RAB）在 A、B 的策略视图里，不在 C 的里" || bad "A→B:22 的规则在各端视图里的分布不对"
has b "$RBC" && has c "$RBC" && ! has a "$RBC" && ok "B→C:8443 的规则（$RBC）在 B、C 的策略视图里，不在 A 的里" || bad "B→C:8443 的规则在各端视图里的分布不对"
grep -qaF "qiao.policy-view.v1" "$W/c/policy.cbor" && ! grep -qaF "qiao.policy-snapshot.v1" "$W/c/policy.cbor" && ok "C 落盘的是 qiao.policy-view.v1，不是全网策略" || bad "C 落盘的策略类型不对"
# 生效策略摘要与模拟判定（POL-06、X05）：rules --json 带版本、证明、与本机有关的中央规则；simulate 标明时刻、版本、证明与本机看不到的对端状态。
ctl c rules --json >"$OUT/c-rules.json"; ctl a rules --json >"$OUT/a-rules.json"
python3 - "$OUT/a-rules.json" "$OUT/c-rules.json" "$RAB" "$RBC" <<'PY' && ok "rules --json 有策略版本、证明序号与中央规则：A 的有 A→B:22、没有 B→C:8443；C 的反之" || bad "rules --json 的中央规则不对"
import json, sys
a, c = (json.load(open(f)) for f in sys.argv[1:3])
ids = lambda s: {r["rule_id"] for r in s["central_rules"]}
assert a["policy_version"] > 0 and a["proof_sequence"] > 0 and a["updated_at"] > 0, a
assert sys.argv[3] in ids(a) and sys.argv[4] not in ids(a), ids(a)
assert sys.argv[4] in ids(c) and sys.argv[3] not in ids(c), ids(c)
PY
r="$(xc ctl a simulate --direction out --peer "${VIP[b]}" --port 22 --json)"; cp "$W/last.out" "$OUT/a-simulate.json"
python3 - "$OUT/a-simulate.json" "$(date +%s)" "$r" <<'PY' && ok "simulate 标明判定时刻、策略版本、证明序号与有效期，并列出本机看不到的对端状态；退出码与结论一致（a-simulate.json）" || bad "simulate 的标注不对（退出码 $r）"
import json, sys
s, now = json.load(open(sys.argv[1])), int(sys.argv[2])
assert s["allowed"] == (sys.argv[3] == "0") and abs(s["judged_at"] - now) < 30 and s["policy_version"] > 0 and s["proof_sequence"] > 0 and s["proof_valid_until"] > now, s
assert any("对端本机的授权表" in u for u in s["unknown"]), s
PY
ctl a simulate --direction out --peer "${VIP[b]}" --port 22 >"$OUT/a-simulate.txt" 2>&1 || true
grep -q "^判定时刻 .*依据策略第 [0-9]* 版；中央状态证明序号" "$OUT/a-simulate.txt" && grep -q "本机看不到" "$OUT/a-simulate.txt" && ok "文字输出同样带这些标注（a-simulate.txt）" || bad "simulate 文字输出缺标注"

say "== 9 对外暴露诊断（T14、CL-04）"
ip netns exec "$B" python3 "$LIB/tcp.py" serve 0.0.0.0 9001 & PIDS+=($!)
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 9000 & PIDS+=($!)
sleep 0.5
r="$(xc ctl b doctor --mesh-only 9001,9000 --json)"; cp "$W/last.out" "$OUT/doctor-exposure.json"
python3 - "$OUT/doctor-exposure.json" <<'PY' && [ "$r" = 1 ] && ok "声明仅组网可达的 9001 实际监听在所有接口：自检不通过并指出端口；只监听组网地址的 9000 不报" || bad "暴露诊断不符（退出码 $r）"
import json, sys
c = next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "exposure")
assert c["status"] == "fail" and "TCP 9001 监听在所有接口" in c["detail"] and "TCP 9000" not in c["detail"], c
PY
in_ns "$A" python3 "$LIB/tcp.py" send "$BIP" 9001 x 2 >/dev/null 2>&1 && ok "实测：9001 确实能从底层网络（不经组网、不经授权）连上——诊断属实" || bad "通配监听的端口从底层网络连不上"
in_ns "$A" python3 "$LIB/tcp.py" send "$BIP" 9000 x 2 >/dev/null 2>&1 && bad "只监听组网地址的 9000 从底层网络连上了" || ok "实测：只监听组网地址的 9000 从底层网络连不上"
r="$(xc ctl b doctor --mesh-only 9000 --json)"
python3 -c 'import json,sys;c=next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"]=="exposure");assert c["status"]=="pass" and "9001" in c["detail"],c' "$W/last.out" && ok "只声明 9000：该项通过，同时提示已批准的 9001 在组网之外同样可达" || bad "暴露诊断（仅 9000）不符"

say "== 10 泄漏检查"
dump_status
leak=0
grep -q "PRIVATE KEY" "$W"/*.log "$W"/*/status-dump.json "$OUT"/*.json "$OUT"/*.txt 2>/dev/null && leak=1
grep -q "$(cat "$W/unlock")" "$W"/*.log "$W"/*/status-dump.json "$OUT"/* 2>/dev/null && leak=1
[ $leak = 0 ] && ok "日志、接口输出与证据文件里没有私钥或解锁秘密" || bad "发现秘密泄漏"
grep -q "$AIP\|$BIP\|$CIP" "$W"/*/status-dump.json && bad "本机接口的状态里出现了对端真实地址" || ok "本机接口的状态不含任何对端的真实地址"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

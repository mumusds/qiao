#!/usr/bin/env bash
# M2-A 第六批：三机业务（Agent 在 B）与端点失陷（T05、T08、UX-03；规格 2 节“AI 会话的授权归属”、6 节场景表）。
# 需要 root 与已启动的实验网（make lab-up）。S 管理端兼状态签名器，G 网关，A、B、C 端点；全部用编译出的命令操作。
# 每台端点用各自的解锁文件。
#
# 核对：
#   1 两跳业务：A 经真实 SSH 以 B 上的低权限账户登录，在会话里调 C 的模型 API（HTTPS + 令牌）；
#     令牌错时由应用拒绝；只有 A→B:22、B→C:8443 两条路径；C 把第二跳归给 B
#   2 C 在本机撤回 B→C：第二跳断开、SSH 会话照常；重新同步、换一份构建、重启之后仍拒绝；重新申请须 C 再批
#   3 重复申请与申请频率（UX-03）：已有有效授权时不另建；同一端口两条授权时取消或撤回一条不连累另一条；
#     同一对端最多 10 条待处理，超出的本机不提交，对端也拒收、处理后自动送达；B 上的 Agent 账户批不了、撤不了
#   4 端点失陷（T08）：A 的解锁材料打不开 B 的密钥；A 的 root 用自己的身份另起隧道（不经 qiao 策略层）：
#     B、C 上没批的端口全不通，冒用 B 的地址访问 C 被拒，伪造与重放的对象不被采用，超范围申请由中央拒绝；
#     已批准的 A→B:22 仍可用（风险单列）；撤销 A 后连这条也断
#   5 秘密
#
# 规格没有定义“C 的管理页”：这里取 C 上的 9443（HTTP），从不授权。
#
# 用法：test/integration/m2a/business_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/business_lab.txt"
: >"$LOG"
AGENT=qiaolab-agent
source test/integration/lib/lab.sh
go build -o "$BIN/rogue" ./test/tools/rogue
users_cleanup() { userdel "$AGENT" 2>/dev/null || true; }
trap 'lab_cleanup; users_cleanup' EXIT
users_cleanup
for n in a b c; do printf 'unlock-%s-%s' "$n" "$(head -c 12 /dev/urandom | base64)" >"$W/$n.unlock"; chmod 600 "$W/$n.unlock"; UNLOCKOF[$n]="$W/$n.unlock"; done

reach() { in_ns "${NSOF[$1]}" timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; }   # 节点 目的 端口：TCP 连得上就算通（不要求服务回显）
blocked() { ! reach "$@"; }
wait_proof() { for _ in $(seq 150); do [ "$(ctl "$1" rules --json | jget proof_valid_until)" != 0 ] && return 0; sleep 0.2; done; return 1; }
pv() { ctl "$1" rules --json | jget policy_version; }
pub() { # 策略文件 → 等 A、B、C 都按这一版执行
  local v; v="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$1" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
  for _ in $(seq 150); do [ "$(pv a)" = "$v" ] && [ "$(pv b)" = "$v" ] && [ "$(pv c)" = "$v" ] && return 0; sleep 0.2; done
  bad "策略第 $v 版没有到达三端（A=$(pv a) B=$(pv b) C=$(pv c)）"
}
state() { row "$1" "$2" "$3" state; }
stage() { row "$1" "$2" "$3" stage; }
dbraw() { python3 - "$1" "$2" "$3" <<'PY'
import sqlite3,sys
c=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True)
print(c.execute(f"select {sys.argv[3]} from outbound where request_id=?",(sys.argv[2],)).fetchone()[0].hex())
PY
}

say "== 0 搭建：建网、网关、三台设备（各自的解锁文件）、状态签名器"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
wait_proof a && wait_proof b && wait_proof c || bad "三台设备没有都拿到状态证明"
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"

# B：真实 sshd，只监听组网地址；Agent 账户有 shell，不在任何组网组里。
chmod 755 "$W" "$BIN"
mkdir -p "$W/ssh" "$W/agent" /run/sshd; chmod 755 "$W/ssh" "$W/agent"
useradd -M -N -d "$W/agent" -s /bin/bash "$AGENT"; usermod -p '*' "$AGENT"   # 口令字段为 *：不能用口令登录，但账户没被锁
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 644 "$W/ssh/authorized_keys"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no -o ClientAliveInterval=1 2>>"$W/sshd.log" & PIDS+=($!)
for _ in $(seq 50); do in_ns "$B" ss -ltn "sport = :22" | grep -q LISTEN && break; sleep 0.1; done
AG=(in_ns "$A" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3
  -o ServerAliveInterval=1 -o ServerAliveCountMax=3 -o LogLevel=ERROR "$AGENT@${VIP[b]}")

# C：假模型 API（HTTPS，令牌认证，8443）与“管理页”（HTTP，9443）。令牌只在 C 与 B 上 Agent 账户可读的文件里。
TOKEN="lab-token-$(head -c 15 /dev/urandom | base64 | tr -d '/+=')"
printf '%s' "$TOKEN" >"$W/api.token"; chmod 600 "$W/api.token"
ip netns exec "$C" python3 "$LIB/modelapi.py" api "${VIP[c]}" 8443 "$W/api-cert" "$W/api.token" "$W/api-access.log" 2>>"$W/api.err" & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/modelapi.py" page "${VIP[c]}" 9443 2>>"$W/api.err" & PIDS+=($!)
for _ in $(seq 50); do [ -s "$W/api-cert/api.crt" ] && in_ns "$C" ss -ltn "sport = :8443" | grep -q LISTEN && break; sleep 0.1; done
cp "$W/api-cert/api.crt" "$W/agent/ca.crt"
printf 'Authorization: Bearer %s\n' "$TOKEN" >"$W/agent/good.hdr"
printf 'Authorization: Bearer wrong-%s\n' "$(head -c 6 /dev/urandom | base64 | tr -d '/+=')" >"$W/agent/bad.hdr"
chown "$AGENT" "$W/agent/good.hdr" "$W/agent/bad.hdr"; chmod 600 "$W/agent/good.hdr" "$W/agent/bad.hdr"
api() { # 请求头文件 [路径] → HTTP 码：经 A→B 的 SSH，在 B 上以 Agent 账户调 C 的模型 API（令牌从文件读，不进命令行）
  "${AG[@]}" "curl -s -m 3 -o /dev/null -w '%{http_code}' --cacert $W/agent/ca.crt -H @$W/agent/$1 https://${VIP[c]}:8443${2:-/v1/models}; true" 2>/dev/null || echo ssh-failed
}
# B 上另起几个只在组网地址上监听、从不授权的服务：用来确认“端口没批就不通”，而不是“没人监听”。
for p in 5432 8080 9000; do ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" $p & PIDS+=($!); done
for p in 7001 7002; do ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" $p & PIDS+=($!); done   # 第 3 步用
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 22 & PIDS+=($!)   # A:22 有服务在听，“B→A:22 不通”才有意义

cat >"$W/policy.json" <<JSON
{"rules":[
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":22,"max":"8h"},
 {"src":"${DEV[b]}","dst":"${DEV[c]}","proto":"tcp","port":8443}
]}
JSON
pub "$W/policy.json"
ok "中央策略只有 A→B tcp/22 与 B→C tcp/8443 两条（显式发布，替换默认规则），三端都已执行"

say "== 1 两跳业务（T05）"
[ "$("${AG[@]}" true 2>/dev/null; echo $?)" != 0 ] && ok "未申请与批准：A 连不上 B 的 SSH" || bad "未批准即可 SSH"
ID22="$(grant a b 22 8h)" && ok "A 申请 A→B tcp/22，B 批准，A 收到生效回执" || bad "A→B tcp/22 授权失败（$ID22）"
who="$("${AG[@]}" 'id -un' 2>&1 || true)"; grp="$("${AG[@]}" 'id -Gn' 2>&1 || true)"
[ "$who" = "$AGENT" ] && ! echo " $grp " | grep -q " qiao \| qiao-operator " && ok "真实 SSH：A 以 B 上的低权限账户 $AGENT 登录（所属组：$grp；不在 qiao、qiao-operator 组）" || bad "SSH 登录：$who / $grp"
[ "$(api good.hdr)" = 000 ] && ok "B→C 还没有授权：会话里调 C 的模型 API 连不上（000）" || bad "B→C 未授权却能调 API"
IDBC="$(grant b c 8443 8h)" && ok "B 申请 B→C tcp/8443，C 批准，B 收到生效回执" || bad "B→C tcp/8443 授权失败（$IDBC）"
OLD="$(dbraw "$W/b/grants.db" "$IDBC" notice_raw)"   # C 签给 B 的生效回执：第 2、4 步拿来重放
[ "$(api good.hdr)" = 200 ] && ok "A 登录 B 后在会话里调 C 的模型 API：200（TLS + 令牌，应用认证通过）" || bad "API 调用：$(api good.hdr)"
[ "$(api bad.hdr)" = 401 ] && ok "令牌不对：C 的应用拒绝（401），网络层放行不等于应用放行" || bad "错误令牌：$(api bad.hdr)"
blocked a "${VIP[c]}" 8443 && ok "A 直连 C:8443：不通（A 的 SSH 授权不带来到 C 的网络权限）" || bad "A 直连 C:8443 通了"
blocked a "${VIP[c]}" 9443 && ok "A 直连 C 的管理页 9443：不通" || bad "A 连到了 C:9443"
blocked b "${VIP[c]}" 9443 && ok "B→C 的管理页 9443：不通（B 只有 8443）" || bad "B 连到了 C:9443"
blocked c "${VIP[b]}" 22 && ok "C 主动连 B:22：不通（授权有方向）" || bad "C→B:22 通了"
blocked b "${VIP[a]}" 22 && ok "B 主动连 A:22：不通" || bad "B→A:22 通了"
for p in 5432 8080 9000; do blocked a "${VIP[b]}" $p || bad "A→B:$p 通了"; done; ok "A→B 的 5432、8080、9000（有服务在监听，未授权）：都不通"
[ "$(rc ctl b request --to "${DEV[c]}" --port 9443)" != 0 ] && ok "B 申请 C:9443：本机就拒绝（$(tail -1 "$W/last.out" | sed 's/^qiaoctl：//' | trunc 60)）" || bad "B 能申请 C:9443"
[ "$(rc ctl a request --to "${DEV[c]}" --port 8443)" != 0 ] && ok "A 申请 C:8443：没有中央规则，拒绝" || bad "A 能申请 C:8443"
ctl a rules >"$OUT/business-rules-a.txt"; ctl b rules >"$OUT/business-rules-b.txt"; ctl c rules >"$OUT/business-rules-c.txt"
grep -q "${VIP[a]}" "$OUT/business-rules-b.txt" && grep -q "${VIP[c]}" "$OUT/business-rules-b.txt" && grep -q "22" "$OUT/business-rules-b.txt" && grep -q 8443 "$OUT/business-rules-b.txt" \
  && ok "B 的规则同时列出 A→B tcp/22 与 B→C tcp/8443（business-rules-b.txt）" || bad "B 的规则不全"
grep -q "${VIP[b]}" "$OUT/business-rules-c.txt" && grep -q 8443 "$OUT/business-rules-c.txt" && ! grep -q "${VIP[a]}" "$OUT/business-rules-c.txt" \
  && ok "C 的规则只有 B→C tcp/8443，没有 A" || bad "C 的规则：$(cat "$OUT/business-rules-c.txt")"
! grep -q "${VIP[c]}" "$OUT/business-rules-a.txt" && ok "A 的规则里没有 C（看不到 B→C）" || bad "A 的规则里出现了 C"
# 第二跳的归属：C 的授权记录、C 的隧道日志与 C 上应用自己的访问记录都只有 B。
awk '{print $2}' "$W/api-access.log" | sort -u >"$W/api-clients.txt"
[ "$(cat "$W/api-clients.txt")" = "${VIP[b]}" ] && ok "C 上 API 自己的访问记录：来源只有 B 的地址 ${VIP[b]}" || bad "API 访问来源：$(tr '\n' ' ' <"$W/api-clients.txt")"
ctl c connections >"$OUT/business-connections-c.txt" 2>&1 || true
ctl c in --filter all >"$OUT/business-inbound-c.txt" 2>&1 || true
grep -q "${VIP[b]}\|node-b" "$OUT/business-connections-c.txt" && ! grep -q "${VIP[a]}\|node-a" "$OUT/business-connections-c.txt" \
  && ok "C 的连接日志只有与 B 的隧道，没有 A（business-connections-c.txt）" || bad "C 的连接日志：$(cat "$OUT/business-connections-c.txt")"
grep -q 8443 "$OUT/business-inbound-c.txt" && grep -q "node-b\|${VIP[b]}" "$OUT/business-inbound-c.txt" && ok "C 的入口记录：B 的 tcp/8443 申请与批准（business-inbound-c.txt）" || bad "C 的入口记录不全"
note "C 把第二跳归给 B：网络层只能看到 B（规格 2 节“AI 会话的授权归属”）。区分是谁用了 B，要靠 B 上的 SSH 账户（$AGENT）与 C 上应用的令牌和访问记录"
say "== 2 C 在本机撤回 B→C（规格 6 节“B 调用 C | C 本地拒绝”）"
# 一条 A→B 的 SSH 长会话：每 0.3 秒打一行时间与一次 API 调用的结果。
"${AG[@]}" "while :; do printf '%s ' \$(date +%s%3N); curl -s -m 1 -o /dev/null -w '%{http_code}\n' --cacert $W/agent/ca.crt -H @$W/agent/good.hdr https://${VIP[c]}:8443/v1/models; sleep 0.3; done" >"$W/session.log" 2>&1 &
SESS=$!; PIDS+=($SESS)
for _ in $(seq 50); do grep -q " 200$" "$W/session.log" && break; sleep 0.2; done
grep -q " 200$" "$W/session.log" && ok "SSH 长会话在跑，会话里调 API 成功" || bad "长会话没有成功调用：$(tail -2 "$W/session.log")"
T0="$(ms)"; ctl c withdraw --id "$IDBC" >/dev/null && ok "C 在本机撤回 B→C tcp/8443" || bad "C 撤回失败"
sleep 4
first="$(awk -v t="$T0" '$1 ~ /^[0-9]+$/ && $1>t && $2!="200"{print $1; exit}' "$W/session.log")"
last200="$(awk -v t="$T0" '$1 ~ /^[0-9]+$/ && $1>t+1500 && $2=="200"' "$W/session.log" | wc -l)"
[ -n "$first" ] && [ "$last200" = 0 ] && ok "第二跳断开：撤回后 $(( first - T0 )) 毫秒出现第一次失败（单次调用超时 1 秒），1.5 秒之后再无成功" || bad "撤回后仍有成功调用（$last200 次）"
gap="$(awk -v t="$T0" '$1 ~ /^[0-9]+$/ && $1>t{ if (p) { g=$1-p; if (g>m) m=g } p=$1 } END{print m+0}' "$W/session.log")"
kill -0 "$SESS" 2>/dev/null && [ "$gap" -lt 3000 ] && ok "SSH 会话照常：撤回后仍在逐行输出（最长间隔 ${gap} 毫秒）" || bad "SSH 会话受到影响（进程 $(kill -0 "$SESS" 2>/dev/null && echo 在 || echo 已退出)，最长间隔 ${gap} 毫秒）"
[ "$(state b out "$IDBC")" = withdrawn ] && ok "B 收到 C 的撤回通知，出口行为已撤回" || bad "B 的出口行：$(state b out "$IDBC")"
still_denied() { [ "$(api good.hdr)" = 000 ] && blocked b "${VIP[c]}" 8443; }
python3 - "$W/policy.json" "${DEV[a]}" "${DEV[b]}" >"$W/policy2.json" <<'PY'
import json,sys
p=json.load(open(sys.argv[1]))
p["rules"]+= [{"src":sys.argv[2],"dst":sys.argv[3],"proto":"tcp","port":7000+i} for i in range(1,15)]
print(json.dumps(p))
PY
pub "$W/policy2.json"
still_denied && ok "重新同步：中央策略发布新版本（加了第 3 步要用的 A→B 7001～7014），三端执行新版本之后仍拒绝" || bad "重新同步后放行了"
mkdir -p "$W/bin2"
go build -ldflags "-X github.com/mumusds/qiao/internal/version.Version=lab-upgrade" -o "$W/bin2/qiaod" ./cmd/qiaod
stop_qiaod c; SAVED_BIN="$BIN"; BIN="$W/bin2"; start_qiaod c; BIN="$SAVED_BIN"
wait_proof c || true
[ "$(readlink "/proc/${QPID[c]}/exe")" = "$W/bin2/qiaod" ] && still_denied && ok "C 换成另一份构建（版本号 lab-upgrade）重启：仍拒绝" || bad "换构建后：$(readlink "/proc/${QPID[c]}/exe")，$(api good.hdr)"
stop_qiaod c; start_qiaod c; wait_proof c || true
still_denied && [ "$(state c in "$IDBC")" = withdrawn ] && ok "C 再重启：仍拒绝，记录仍是已撤回" || bad "C 重启后：$(state c in "$IDBC")"
echo "$OLD" >"$W/bc-old-receipt.hex"
r="$(in_ns "$C" python3 "$LIB/inject.py" "${VIP[c]}" "${VIP[b]}" 4243 3 "$W/bc-old-receipt.hex" || true)"
sleep 1
[ "$(state b out "$IDBC")" = withdrawn ] && still_denied && ok "把 C 撤回之前的旧回执重放给 B：B 不采用（$r），仍拒绝" || bad "旧回执重放后 B：$(state b out "$IDBC")"
IDBC2="$(request b "${DEV[c]}" 8443 --for 8h)"
wait_row c in "$IDBC2" state pending 15 && still_denied && ok "B 重新申请：C 那边是一条新的待处理申请，不自动放行" || bad "重新申请：$(state c in "$IDBC2")"
approve c "$IDBC2" --for 8h >/dev/null; wait_row b out "$IDBC2" effective true 15 || true
[ "$(api good.hdr)" = 200 ] && ok "C 再次批准后第二跳恢复（第 4 步要用到这条授权）" || bad "C 再批准后：$(api good.hdr)"
kill "$SESS" 2>/dev/null || true
cp "$W/session.log" "$OUT/business-session.txt"

say "== 3 重复申请与申请频率（UX-03）"
n22="$(ctl a out --filter all --json | python3 -c 'import json,sys;print(sum(1 for r in json.load(sys.stdin) if r["port"]==22))')"
r="$(rc ctl a request --to "${DEV[b]}" --port 22 --for 1h)"
n22b="$(ctl a out --filter all --json | python3 -c 'import json,sys;print(sum(1 for r in json.load(sys.stdin) if r["port"]==22))')"
[ "$r" != 0 ] && grep -q "$ID22" "$W/last.out" && [ "$n22" = "$n22b" ] && ok "A→B:22 已有有效授权时再申请：不另建，指向原来那条（$(tail -1 "$W/last.out" | sed 's/^qiaoctl：//' | trunc 70)）" || bad "重复申请 22：退出码 $r，$(cat "$W/last.out")，行数 $n22→$n22b"
# 批准之前对同一端口申请了两次（允许），两条都批了：取消其中一条，另一条照常放行。
X1="$(request a "${DEV[b]}" 7001 --for 1h)"; X2="$(request a "${DEV[b]}" 7001 --for 1h)"
wait_row b in "$X1" state pending 15; wait_row b in "$X2" state pending 15
approve b "$X1" --for 1h >/dev/null; approve b "$X2" --for 1h >/dev/null
wait_row a out "$X1" effective true 15; wait_row a out "$X2" effective true 15
ctl a request --cancel "$X2" >/dev/null
sleep 1
send a "${VIP[b]}" 7001 x 2 >/dev/null && ok "对 7001 有两条已允许的授权：A 取消其中一条，另一条照常放行" || bad "取消一条之后 7001 也断了"
Y1="$(request a "${DEV[b]}" 7002 --for 1h)"; Y2="$(request a "${DEV[b]}" 7002 --for 1h)"
wait_row b in "$Y1" state pending 15; wait_row b in "$Y2" state pending 15
approve b "$Y1" --for 1h >/dev/null; approve b "$Y2" --for 1h >/dev/null
wait_row a out "$Y2" effective true 15
r="$(rc ctl b withdraw --id "$Y1")"
[ "$r" != 0 ] && grep -q "$Y2" "$W/last.out" && send a "${VIP[b]}" 7002 x 2 >/dev/null && ok "B 撤回两条中的一条：提示另一条 $Y2 仍在放行（$(tail -1 "$W/last.out" | sed 's/^qiaoctl：//' | trunc 60)）" || bad "撤回一条：退出码 $r，$(cat "$W/last.out")"
ctl b withdraw --id "$Y2" >/dev/null && sleep 1 && ! send a "${VIP[b]}" 7002 x 1 >/dev/null 2>&1 && ok "再撤回另一条：7002 不通" || bad "两条都撤回后 7002 仍通"
# 每对端最多 10 条待处理。
for i in $(seq 3 12); do request a "${DEV[b]}" $((7000 + i)) --for 1h >"$W/req-$i.id" || bad "第 $i 条申请失败"; done
for _ in $(seq 75); do [ "$(ctl b in --filter pending --json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))')" = 10 ] && break; sleep 0.2; done
r="$(rc ctl a request --to "${DEV[b]}" --port 7013 --for 1h)"
[ "$r" != 0 ] && grep -q "待处理" "$W/last.out" && ok "A 对 B 已有 10 条待处理：第 11 条本机不提交（$(tail -1 "$W/last.out" | sed 's/^qiaoctl：//' | trunc 80)）" || bad "第 11 条：退出码 $r，$(cat "$W/last.out")"
D11="$(ctl a out --filter all --json | python3 -c 'import json,sys
print(next((r["request_id"] for r in json.load(sys.stdin) if r["port"]==7013), ""))')"
[ -n "$D11" ] && [ "$(state a out "$D11")" = draft ] && ok "第 11 条留作草稿，可等对方处理后再提交" || bad "第 11 条：$(state a out "$D11")"
# B 上的 Agent 账户：能用 B 已有的出站权限，但批不了、撤不了任何申请（CL-03、规格 3.2）。
IDP="$(cat "$W/req-3.id")"
r="$("${AG[@]}" "$BIN/qiaoctl approve --socket $SOCKS/b.sock --id $IDP --expect $(row b in "$IDP" revision):$(row b in "$IDP" digest); echo rc=\$?" 2>&1 | tail -2 | tr '\n' ' ')"
case "$r" in *rc=5*) ok "B 上的 $AGENT 账户执行 qiaoctl approve：被拒（退出码 5，按内核给出的调用者凭据判定）";; *) bad "Agent 账户批准：$r";; esac
[ "$(state b in "$IDP")" = pending ] && ok "那条申请仍待处理" || bad "那条申请状态 $(state b in "$IDP")"
r="$("${AG[@]}" "$BIN/qiaoctl withdraw --socket $SOCKS/b.sock --id $ID22; echo rc=\$?" 2>&1 | tail -1)"
[ "$r" = rc=5 ] && [ "$(row b in "$ID22" effective)" = true ] && ok "$AGENT 撤回 A→B:22：同样被拒，授权不变" || bad "Agent 账户撤回：$r"
ctl b events --json >"$W/b-events.json" 2>/dev/null || true
grep -q ipc_denied "$W/b-events.json" && ok "B 的本机事件记下了越权尝试（ipc_denied）" || bad "B 没有记下越权尝试"
# 模拟一台改过上限的 A：它的第 11、12 条照发，由 B 自己拒收。
stop_qiaod a; QIAOD_ARGS=(--max-pending-per-peer 20); start_qiaod a; QIAOD_ARGS=()
wait_proof a || true
ctl a request --submit "$D11" >/dev/null 2>&1 || true
D12="$(request a "${DEV[b]}" 7014 --for 1h || true)"
sleep 5
n="$(ctl b in --filter pending --json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))')"
[ "$n" = 10 ] && [ -z "$(state b in "$D11")" ] && [ -z "$(state b in "$D12")" ] && ok "A 改大自己的上限后照发：B 拒收，待处理仍是 10 条" || bad "B 的待处理 $n 条"
[ "$(stage a out "$D11")" = queued ] && ok "A 那边显示“$(row a out "$D11" stage_text)”" || bad "A 那边阶段：$(stage a out "$D11")"
grep -q "待处理的申请已到上限" "$W/b.qiaod.log" && ok "B 的服务日志说明了拒收原因" || bad "B 的日志里没有拒收原因"
ctl b deny --id "$(cat "$W/req-3.id")" >/dev/null; ctl b deny --id "$(cat "$W/req-4.id")" >/dev/null
wait_row b in "$D11" state pending 15 && wait_row b in "$D12" state pending 15 && ok "B 拒绝两条之后，积压的第 11、12 条自动送达" || bad "B 处理后：$(state b in "$D11") $(state b in "$D12")"
for i in $(seq 5 12); do ctl a request --cancel "$(cat "$W/req-$i.id")" >/dev/null 2>&1 || true; done
ctl a request --cancel "$D11" >/dev/null 2>&1 || true; ctl a request --cancel "$D12" >/dev/null 2>&1 || true
ctl a request --cancel "$X1" >/dev/null 2>&1 || true
wait_row b in "$X1" state cancelled 15 && blocked a "${VIP[b]}" 7001 && ok "A 取消剩下那条 7001：B 收到取消，7001 关闭" || bad "取消 X1 后 B：$(state b in "$X1")"

say "== 4 端点失陷（T08）：假设攻击者有 A 的 root"
# 4.1 密钥带不走：B 的状态目录拷到 A，用 A 的解锁材料打不开。
cp -a "$W/b" "$W/b-copy"
r="$(rc in_ns "$A" "$BIN/rogue" --dir "$W/b-copy" --unlock-file "$W/a.unlock" --listen "$AIP:4301" --tun rogue1)"
[ "$r" != 0 ] && grep -q "解不开" "$W/last.out" && ok "B 的密钥文件拷到 A：用 A 的解锁材料打不开（$(tail -1 "$W/last.out" | trunc 60)）" || bad "拷来的 B 的密钥：$r $(cat "$W/last.out")"
rm -rf "$W/b-copy"
note "文件一层的隔离（A 的 root 读不到 B 机器上的文件）实验网里做不到：各节点共用一个文件系统。登记为待内网真机验证"
[ "$(rc ctl a request --to "${DEV[b]}" --port 5432)" != 0 ] && ok "A 申请 B 的数据库 5432：中央策略只有 22（及第 3 步的 7001～7014），本机就拒绝" || bad "A 能申请 5432"
REQ22="$(dbraw "$W/a/grants.db" "$ID22" request_raw)"
# 4.2 攻击者停掉 A 的 qiaod、删掉出站保护，用 A 自己的身份另起一个不带 qiao 策略层的隧道节点，两个方向全部放开。
stop_qiaod a
in_ns "$A" nft delete table inet qiao_guard 2>/dev/null || true
ip netns exec "$A" "$BIN/rogue" --dir "$W/a" --unlock-file "$W/a.unlock" --listen "$AIP:4300" --tun rogue0 \
  --peer "${VIP[b]}=$BIP:4242" --peer "${VIP[c]}=$CIP:4242" >"$W/rogue.log" 2>&1 & ROGUE=$!; PIDS+=($ROGUE)
for _ in $(seq 50); do in_ns "$A" ip link show rogue0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
in_ns "$A" ip link show rogue0 up 2>/dev/null | grep -q UP && ok "A 上起了不带 qiao 策略层的隧道节点（rogue0，A 自己的证书与密钥，防火墙全开）" || bad "rogue 没起来：$(tail -3 "$W/rogue.log")"
open22=no; for _ in $(seq 30); do in_ns "$A" timeout 1 bash -c "exec 3<>/dev/tcp/${VIP[b]}/22" 2>/dev/null && { open22=yes; break; }; sleep 0.5; done
[ "$open22" = yes ] && ok "已批准的 A→B:22 经这个节点仍可用：失陷设备保有它已经得到的授权（风险单列，靠撤销处置）" || bad "rogue 连不上 B:22（无法判断后面的拒绝是否有意义）"
probe() { in_ns "$A" timeout 1 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }
opened=""
for p in 21 23 80 443 4242 5432 8080 8443 9000 9443 7001 7002; do probe "${VIP[b]}" $p && opened="$opened B:$p"; done
for p in 22 80 443 4243 8443 9443; do probe "${VIP[c]}" $p && opened="$opened C:$p"; done
[ -z "$opened" ] && ok "逐个探测 B 的 12 个、C 的 6 个未授权端口（含有服务在监听的 B:5432/8080/9000、C:8443/9443，及 C 的控制端口 4243）：全不通" || bad "通了：$opened"
in_ns "$A" ip addr add "${VIP[b]}/32" dev rogue0
r="$(in_ns "$A" python3 -c 'import socket,sys
try:
    socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=3,source_address=(sys.argv[3],0)); print("connected")
except OSError as e: print("refused:",type(e).__name__)' "${VIP[c]}" 8443 "${VIP[b]}")"
in_ns "$A" ip addr del "${VIP[b]}/32" dev rogue0
[ "${r%%:*}" = refused ] && [ "$(api good.hdr)" = 200 ] && ok "冒用 B 的地址 ${VIP[b]} 访问 C:8443（此刻 B→C:8443 有效）：C 不放行（$r）；B 自己照常调用" || bad "冒用 B 的地址：$r"
note "C 一侧的依据：上游防火墙按会话出示的证书核对源地址（third_party/nebula/firewall.go 的 ErrInvalidRemoteIP；上游测试 firewall_test.go 第 1050 行起覆盖冒用别的节点地址）"
# 4.3 伪造、重放对象。
python3 -c 'import sys;b=bytearray(bytes.fromhex(sys.argv[1]));b[-5]^=1;print(b.hex())' "$REQ22" >"$W/forged.hex"
rev22="$(row b in "$ID22" revision)"
r="$(in_ns "$A" python3 "$LIB/inject.py" "${VIP[a]}" "${VIP[b]}" 4243 1 "$W/forged.hex" || true)"
[ "$r" != "status=0 reply=0" ] && [ "$(row b in "$ID22" revision)" = "$rev22" ] && [ "$(state b in "$ID22")" = approved ] && ok "改了一个字节的 A 的申请送给 B：不被采用（$r），B 的记录不变" || bad "伪造的申请：$r，B $(state b in "$ID22")"
echo "$OLD" >"$W/bc-old2.hex"
r="$(in_ns "$A" python3 "$LIB/inject.py" "${VIP[a]}" "${VIP[b]}" 4243 3 "$W/bc-old2.hex" || true)"
[ "$r" != "status=0 reply=0" ] && [ "$(state b out "$IDBC")" = withdrawn ] && ok "把 C 签给 B 的旧回执从 A 送给 B：不被采用（$r）" || bad "A 转送旧回执：$r"
r="$(in_ns "$A" python3 "$LIB/inject.py" "${VIP[a]}" "${VIP[c]}" 4243 1 "$W/forged.hex" || true)"
[ "$r" = unreachable ] && ok "A 连 C 的控制端口都到不了（C 与 A 之间没有规则）" || bad "A 到了 C 的控制端口：$r"
# 4.4 撤销 A。
T0="$(ms)"; "${ADM[@]}" revoke "${AF[@]}" --device "${DEV[a]}" >/dev/null && ok "管理端撤销 A" || bad "撤销 A 失败"
gone=no; for _ in $(seq 60); do probe "${VIP[b]}" 22 || { gone=yes; break; }; sleep 0.5; done
[ "$gone" = yes ] && ok "撤销送达后，A 经自起的节点连 B:22 也不通（约 $(( ($(ms) - T0) / 1000 )) 秒）" || bad "撤销后 A 仍能连 B:22"
sleep 3; probe "${VIP[b]}" 22 && bad "撤销后又连上了 B:22" || ok "3 秒后再试：仍不通"
kill "$ROGUE" 2>/dev/null || true
r="$(in_ns "$B" runuser -u "$AGENT" -- curl -s -m 3 -o /dev/null -w '%{http_code}' --cacert "$W/agent/ca.crt" -H "@$W/agent/good.hdr" "https://${VIP[c]}:8443/v1/models" || true)"
[ "$r" = 200 ] && ok "B→C 不受影响：A 已撤销、A→B 的会话已断，在 B 本机以 Agent 账户调 C 的 API 仍是 200" || bad "撤销 A 之后 B→C：$r"
note "替换 A 须重新入网、重新审批，见第一批 revoke_lab 与第五批 rotate_lab 的换机步骤"

say "== 5 秘密"
leak=0
SECRETS=("$TOKEN" "$(cat "$W/a.unlock")" "$(cat "$W/b.unlock")" "$(cat "$W/c.unlock")")
for s in "${SECRETS[@]}"; do grep -rqF -- "$s" "$W"/*.log "$LOG" "$OUT"/business-* 2>/dev/null && leak=1; done
for p in "${PIDS[@]}"; do [ -r "/proc/$p/cmdline" ] && for s in "${SECRETS[@]}"; do tr '\0' ' ' <"/proc/$p/cmdline" | grep -qF -- "$s" && leak=1; done; done
[ "$leak" = 0 ] && ok "日志、证据与进程参数里没有 API 令牌和三台端点的解锁秘密" || bad "发现秘密"

say ""
[ "$FAILS" = 0 ] && say "结果：全部通过" || say "结果：$FAILS 项未通过"
exit "$FAILS"

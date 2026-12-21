#!/usr/bin/env bash
# M2-A 第二批：续证与改名（T19、GW-04、UX-01、ID-01；ADR 0019）。需要 root 与已启动的实验网（make lab-up）。
# S 管理端兼状态签名器，G 网关，A、B、C 端点；D 是在 C 那台机器上重新入网的新设备。全部用编译出的命令操作。
# 证书寿命缩短到分钟级：A、B 6 分钟，C 取下限 2 分钟（签发起点向前留 1 分钟，实际只剩 1 分钟，让它先过期）；
# 提醒阈值 7 分钟，续证后的新证书 30 分钟。
#
# 核对：
#   1 续证前：本机状态、qiaoctl doctor、网站设备页与总览页都提示证书将到期
#   2 批量续证：A、B 续上；已过期的 C 被拒（须重新注册）
#   3 换证：两端领到新证书并换上，对端看到新的证书指纹；编号、地址、身份指纹不变；提醒消失
#   4 连接不中断：A→B 的 SSH 长会话、B→A 的 TCP 长连接全程不断；重叠窗口结束、对端只认新证书后照常
#   4a 身份不符提醒（OPS-04）：在 S 上用 A 续证前的证书与密钥起一个隧道节点连 B：B 拆除会话，记一条“身份不符”事件
#     （同一设备同一原因只一条，不带底层地址与证书指纹）；A 以新证书连着、--alert-after（这里 10 秒）内
#     不再出现不符才标记已恢复（冒用者在线时 A 会在两次冒用之间重新连上，不能因此记成新事件）
#   5 被撤销的设备不能续证；撤销送达网关后，它的名字可以给新设备用（新编号、新地址）
#   6 改名：各端显示新名；历史与网站操作记录里查得到旧名；待批准卡片重新展示，旧的 --expect 失效；
#     不能改成别人在用的名字
#   6a 续证的两种时序（M3-A 第十九批；只记时刻与中断时长，不对时长设判定，不改等待轮数与重叠窗口）：
#     B 改用 20 秒同步间隔（A 仍 3 秒）。a1 续 A、a1b 续 B，网关的状态提示正常；a2 续 A，B 到网关的控制通路被拒绝到 A 换上之后 8 秒
#     （B 手里只有旧指纹）；b0 平常重启 A 作对照；b1 A 领到新证书后、热换之前重启；b2 同 b1 但 B 还没得知新指纹（拖 8 秒）。
#     c 是对照：A 停着，S 上用 A 两轮续证之前的证书（已出重叠窗口）连 B，数成功的连接。
#     证书不符的对端在闸门上被扣住（internal/tunnel 的 Path，M3-A 第十九批）：b2、c 里第一次核对之后（留两个路径检查周期）不得再有成功的连接；
#     a2 里 B 登记的仍是 A 的旧指纹，旧证书建的会话还在时连接照常成功，照实记录
#   7 秘密
#
# 用法：test/integration/m2a/renew_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/renew_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
source "$LIB/web.sh"
NSOF[d]="$C"

OVERLAP=40
val() { python3 -c 'import json,sys
v=json.load(sys.stdin)
if sys.argv[1]: v=next((p for p in v["peers"] if p["ip"]==sys.argv[1]), {})
else: v=v["self"]
v=v.get(sys.argv[2], "")
print(str(v).lower() if isinstance(v,bool) else v)' "$@"; }
self() { ctl "$1" peers --json | val "" "$2"; }             # 节点 字段 → 本机身份里的值（没有这一项时为空）
peer() { ctl "$1" peers --json | val "$2" "$3"; }           # 节点 对端地址 字段
gwdb() { python3 -c 'import sqlite3,sys
for r in sqlite3.connect(sys.argv[1]).execute(sys.argv[2], sys.argv[3:]): print(*r)' "$W/g/gateway.db" "$@"; }
chips() { grep -o ">$1<" "$W/page.html" | wc -l; }        # 刚取的页面里某种标记出现几次
problem() { ctl "$1" rules --json | jget proof_problem; }
wait_proof() { for _ in $(seq 150); do [ "$(ctl "$1" rules --json | jget proof_valid_until)" != 0 ] && [ -z "$(problem "$1")" ] && return 0; sleep 0.2; done; return 1; }
wait_eq() { for _ in $(seq $(( $3 * 5 ))); do [ "$(eval "$1")" = "$2" ] && return 0; sleep 0.2; done; return 1; }  # 命令 期望 最长秒
pump_conn() { cut -d' ' -f1 "$W/pump.state"; }
pump_acked() { cut -d' ' -f2 "$W/pump.state"; }

say "== 0 搭建：建网、网关、设备（A、B 证书 6 分钟，C 2 分钟）、状态签名器、网站"
lab_setup
APPROVE_ARGS=(--cert-lifetime 6m); enroll a; enroll b
APPROVE_ARGS=(--cert-lifetime 2m); enroll c; TC=$(date +%s)
QIAOD_ARGS=(--cert-overlap "${OVERLAP}s" --cert-warn-before 7m --alert-after 10s)
start_qiaod a; start_qiaod b
SIGNER_ARGS=(--interval 3s); start_signer
web_setup
python3 - "$W/g/gateway.json" <<'PY'
import json, sys
p = sys.argv[1]; c = json.load(open(p)); c["devices"] = {"cert_warn_before": "7m"}
json.dump(c, open(p, "w"), ensure_ascii=False, indent=2)
PY
stop_gw; start_gw; web_wait
[ "$(login adm admin@corp.test)" = "303 $URL/overview" ] || bad "管理员登录网站"
wait_proof a && wait_proof b || bad "A、B 没有拿到状态证明"
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"

# B 上的真实 SSH 服务，只监听组网地址；A 用密钥登录。A 上一个回显服务，供 B→A 的 TCP 长连接。
mkdir -p "$W/ssh" /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 600 "$W/ssh/authorized_keys"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no 2>>"$W/sshd.log" & PIDS+=($!)
SSH=(in_ns "$A" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3
  -o ServerAliveInterval=1 -o ServerAliveCountMax=3 -o LogLevel=ERROR "root@${VIP[b]}")
ip netns exec "$A" python3 "$LIB/flow.py" serve "${VIP[a]}" 9100 "$W/flow.log" & PIDS+=($!)
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 9000 & PIDS+=($!)

say "== 1 续证前：各处提示证书将到期"
OLD_A="$(self a cert_fingerprint)"; OLD_B="$(self b cert_fingerprint)"; IDFP_A="$(self a fingerprint)"; IDFP_B="$(self b fingerprint)"
[ "$(self a cert_warn)" = true ] && ok "A 的本机状态：证书将到期（剩余不足 7 分钟）" || bad "A 没有提示证书将到期"
ctl a doctor --cert-warn-before 7m >"$OUT/renew-doctor-before.txt" 2>&1 || true
grep -q "qiao-admin renew" "$OUT/renew-doctor-before.txt" && ok "qiaoctl doctor 提示将到期并给出续证命令" || bad "doctor 没有提示：$(grep -i 证书 "$OUT/renew-doctor-before.txt")"
page adm /devices >"$W/page.html"
[ "$(chips 即将到期)" -ge 2 ] && ok "网站设备页在 A、B 的证书到期一列标“即将到期”" || bad "设备页没有标即将到期"
page adm /overview >"$W/page.html"
grep -q "qiao-admin renew --due 7m" "$W/page.html" && ok "网站总览页出横幅并给出续证命令（qiao-admin renew --due 7m）" || bad "总览页没有续证横幅"
"${ADM[@]}" devices "${AF[@]}" >"$OUT/renew-devices-before.txt"
[ "$(awk -F'\t' -v d="${DEV[a]}" '$1==d {print $6}' "$OUT/renew-devices-before.txt")" != - ] && ok "qiao-admin devices 列出证书到期时间" || bad "devices 没有到期时间"

IDSSH="$(grant a b 22)" || bad "A→B tcp/22 授权失败"
IDF="$(grant b a 9100)" || bad "B→A tcp/9100 授权失败"
( "${SSH[@]}" 'while date +%s%3N; do sleep 0.1; done' >"$W/ssh.stream" 2>/dev/null || true ) & SSHLONG=$!; PIDS+=($SSHLONG)
ip netns exec "$B" python3 "$LIB/flow.py" pump "${VIP[a]}" 9100 0.05 "$W/pump.state" & PIDS+=($!)
for _ in $(seq 50); do [ -s "$W/ssh.stream" ] && [ -s "$W/pump.state" ] && break; sleep 0.2; done
sleep 1
[ "$(wc -l <"$W/ssh.stream")" -gt 5 ] && ok "A→B 的 SSH 长会话在持续输出" || bad "SSH 长会话没有输出"
[ "$(pump_conn)" = 1 ] && [ "$(pump_acked)" -gt 5 ] && ok "B→A 的 TCP 长连接在持续往返" || bad "TCP 长连接没有建立：$(cat "$W/pump.state" 2>/dev/null)"

say "== 2 批量续证"
cp -a "$W/a" "$W/a-old"   # 第 4a 步用：A 续证前的证书（隧道密钥续证后不变）
while [ "$(date +%s)" -le $(( TC + 62 )) ]; do sleep 1; done   # C 的证书已过期
R="$(rc "${ADM[@]}" renew "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --due 7m --cert-lifetime 30m --yes)"
cp "$W/last.out" "$OUT/renew-due.txt"
T0=$(ms)
grep -q "✓ ${DEV[a]}" "$OUT/renew-due.txt" && grep -q "✓ ${DEV[b]}" "$OUT/renew-due.txt" && ok "qiao-admin renew --due 先列出将续的设备，A、B 续证成功" || bad "A、B 没有续上：$(cat "$OUT/renew-due.txt")"
[ "$R" != 0 ] && grep "✗ ${DEV[c]}" "$OUT/renew-due.txt" | grep -q "过期" && ok "已过期的 C 被拒：$(grep "✗ ${DEV[c]}" "$OUT/renew-due.txt" | sed 's/^✗ [^：]*：//')" || bad "过期的 C 没有被拒（退出码 $R）"

say "== 3 换证"
for _ in $(seq 300); do [ "$(self a cert_fingerprint)" != "$OLD_A" ] && [ "$(self b cert_fingerprint)" != "$OLD_B" ] && break; sleep 0.2; done
NEW_A="$(self a cert_fingerprint)"; NEW_B="$(self b cert_fingerprint)"
[ "$NEW_A" != "$OLD_A" ] && [ "$NEW_B" != "$OLD_B" ] && ok "A、B 领到新证书并换上（续证后 $(( ($(ms) - T0) / 1000 )) 秒内）" || bad "没有换上新证书：A $NEW_A B $NEW_B"
[ "$NEW_A" != "$OLD_A" ] && wait_eq "peer b ${VIP[a]} cert_fingerprint" "$NEW_A" 30 && wait_eq "peer a ${VIP[b]} cert_fingerprint" "$NEW_B" 30 && ok "对端看到新的证书指纹（B 看 A：${NEW_A:0:16}…，A 看 B：${NEW_B:0:16}…）" || bad "对端看到的证书指纹没有更新"
[ "$(self a fingerprint)" = "$IDFP_A" ] && [ "$(peer b "${VIP[a]}" fingerprint)" = "$IDFP_A" ] && [ "$(self b fingerprint)" = "$IDFP_B" ] && ok "身份指纹不变（A ${IDFP_A:0:16}…）" || bad "身份指纹变了"
[ "$(self a device_id)" = "${DEV[a]}" ] && [ "$(self a ip)" = "${VIP[a]}" ] && ok "设备编号与组网地址不变" || bad "编号或地址变了"
[ "$(self a cert_warn)" != true ] && ok "A 的到期提示消失（新证书 30 分钟，阈值 7 分钟）" || bad "A 仍提示将到期"
"${ADM[@]}" devices "${AF[@]}" --history "${DEV[a]}" >"$OUT/renew-history-a.txt"
grep -q "续证之前" "$OUT/renew-history-a.txt" && ok "qiao-admin devices --history 记下续证前的一版" || bad "历史里没有续证"
page adm /devices >"$W/page.html"
[ "$(chips 即将到期)" = 0 ] && ! grep -q "${DEV[c]}" "$W/page.html" && ok "网站设备页：A、B 不再标“即将到期”；证书已过期的 C 网关不再列出" || bad "设备页标记不对：即将到期 $(chips 即将到期)"
page adm /overview >"$W/page.html"
! grep -q "renew --due" "$W/page.html" && ok "网站总览页的续证横幅消失" || bad "总览页仍有续证横幅"
page adm /audit >"$W/page.html"
[ "$(chips 续证)" -ge 2 ] && ok "网站操作记录有两条续证，操作者为签发端（qiao-admin）" || bad "操作记录里没有续证"

say "== 4 连接不中断"
sleep 3
[ "$(pump_conn)" = 1 ] && ok "B→A 的 TCP 长连接从未重连（单次往返超时 0.5 秒；已往返 $(pump_acked) 次）" || bad "TCP 长连接断过：$(cat "$W/pump.state")"
GAP="$(python3 -c 'import sys
t=[int(l) for l in open(sys.argv[1]) if l.strip().isdigit()]
print(max(b-a for a,b in zip(t,t[1:])))' "$W/ssh.stream")"
kill -0 $SSHLONG 2>/dev/null && [ "$GAP" -lt 2000 ] && ok "SSH 长会话一直在线，输出最长间隔 ${GAP} 毫秒（保活每秒一次，3 次无应答即断）" || bad "SSH 长会话断了或停顿过久（最长间隔 ${GAP} 毫秒）"
note "等对端的重叠窗口（--cert-overlap ${OVERLAP}s）结束，之后只认新证书"
sleep $(( OVERLAP + 5 ))
N1="$(wc -l <"$W/ssh.stream")"; A1="$(pump_acked)"; sleep 2
[ "$(wc -l <"$W/ssh.stream")" -gt "$N1" ] && kill -0 $SSHLONG 2>/dev/null && ok "重叠窗口结束后 SSH 长会话照常输出（会话用的是新证书）" || bad "重叠窗口结束后 SSH 长会话停了"
[ "$(pump_conn)" = 1 ] && [ "$(pump_acked)" -gt "$A1" ] && ok "重叠窗口结束后 TCP 长连接照常往返，仍是同一条连接" || bad "重叠窗口结束后 TCP 长连接断了：$(cat "$W/pump.state")"
out="$("${SSH[@]}" 'echo qiao-ssh-ok' 2>&1 || true)"
[ "$out" = qiao-ssh-ok ] && ok "新建 SSH 连接成功" || bad "新建 SSH 失败：$out"
kill $SSHLONG 2>/dev/null || true; pkill -f "ssh -i $W/ssh/id" 2>/dev/null || true
cp "$W/a.qiaod.log" "$OUT/renew-qiaod-a.log"

say "== 4a 旧证书冒用 A（OPS-04 身份不符提醒）"
idev() { ctl b events --json | python3 -c 'import json,sys
ev=[e for e in json.load(sys.stdin) if e["kind"]=="identity_mismatch"]
print(len(ev), sum(1 for e in ev if not e.get("resolved")), ev[-1]["detail"] if ev else "")'; }
[ "$(idev | cut -d' ' -f1)" = 0 ] && ok "续证与重叠窗口全程，B 没有记身份不符事件" || bad "续证期间出现身份不符事件：$(idev)"
go build -o "$BIN/rogue" ./test/tools/rogue
ip netns exec "$S" "$BIN/rogue" --dir "$W/a-old" --unlock-file "${UNLOCKOF[a]:-$W/unlock}" --listen "$(lab_ip s):4301" --tun rogue1 \
  --peer "${VIP[b]}=$BIP:4242" >"$W/rogue.log" 2>&1 & ROGUE=$!; PIDS+=($ROGUE)
for _ in $(seq 50); do in_ns "$S" ip link show rogue1 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
for _ in $(seq 40); do in_ns "$S" ping -c 1 -W 1 -I rogue1 "${VIP[b]}" >/dev/null 2>&1 || true; [ "$(idev | cut -d' ' -f2)" != 0 ] && break; done
# 不符的那张证书随即进了 B 的握手阻断名单：冒用者之后的尝试在握手阶段就被拒绝，不再形成会话，也就不再刷新“最近一次不符”。
# 所以恢复的时间从第一次不符算起（--alert-after 10s）。
T0=$(ms)
read -r n open detail <<<"$(idev)"
[ "$open" = 1 ] && [[ "$detail" == *"${VIP[a]}"*"不是登记的那张"* ]] && ok "S 上的节点出示 A 续证前的证书连 B：B 拆除会话，记一条身份不符事件（$detail）" || bad "身份不符事件：$(idev)；$(tail -3 "$W/rogue.log")"
[[ "$detail" != *"$(lab_ip s)"* ]] && [[ "$detail" != *"${OLD_A:0:16}"* ]] && ok "事件里没有冒用者的底层地址与证书指纹" || bad "事件里有底层地址或指纹：$detail"
for _ in $(seq 6); do in_ns "$S" ping -c 1 -W 1 -I rogue1 "${VIP[b]}" >/dev/null 2>&1 || true; done
[ "$(idev | cut -d' ' -f1)" = 1 ] && ok "再试 6 次：同一设备、同一原因仍是一条" || bad "没有合并：$(idev)"
ctl b events >"$OUT/renew-events-b.txt" 2>&1 || true
grep -q "身份不符" "$OUT/renew-events-b.txt" && ok "qiaoctl events 显示“身份不符”（renew-events-b.txt）" || bad "qiaoctl events 没有显示身份不符"
kill "$ROGUE" 2>/dev/null || true; wait "$ROGUE" 2>/dev/null || true
for _ in $(seq 300); do [ "$(idev | cut -d' ' -f2)" = 0 ] && break; sleep 0.2; done
RT=$(( ($(ms) - T0) / 1000 ))
[ "$(idev | cut -d' ' -f2)" = 0 ] && [ "$(idev | cut -d' ' -f1)" = 1 ] && [ "$RT" -ge 8 ] && [ "$(peer b "${VIP[a]}" cert_fingerprint)" = "$NEW_A" ] && ok "冒用者停下后 A 以登记的新证书连着，自第一次不符起 ${RT} 秒后事件标记为已恢复（--alert-after 10s 内不再出现不符），全程仍是一条" || bad "事件没有按时恢复（${RT} 秒）：$(idev)，B 看 A 的证书 $(peer b "${VIP[a]}" cert_fingerprint)"
out="$("${SSH[@]}" 'echo qiao-ssh-ok' 2>&1 || true)"
[ "$out" = qiao-ssh-ok ] && ok "之后 A→B 新建 SSH 连接成功" || bad "之后 SSH 失败：$out"

say "== 5 撤销与名称回收"
"${ADM[@]}" revoke "${AF[@]}" --device "${DEV[c]}" >/dev/null && ok "管理端撤销 C" || bad "撤销 C 失败"
R="$(rc "${ADM[@]}" renew "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --device "${DEV[c]}" --yes)"
cp "$W/last.out" "$OUT/renew-revoked.txt"
[ "$R" != 0 ] && grep -q "撤销" "$OUT/renew-revoked.txt" && ok "被撤销的设备不能续证：$(grep "✗" "$OUT/renew-revoked.txt" | sed 's/^✗ [^：]*：//')" || bad "被撤销的 C 续证了（退出码 $R）"
wait_eq "gwdb \"select state from enrollments where name = 'node-c'\"" revoked 30 && ok "签名器推送撤销后，网关把 C 的登记标为 revoked" || bad "网关没有标记撤销：$(gwdb "select state from enrollments where name = 'node-c'")"
enroll d node-c
[ -n "${DEV[d]:-}" ] && [ "$(ctl d status --json | jget name)" = node-c ] && ok "撤销送达网关后，名字 node-c 可以给新设备用" || bad "新设备不能使用被撤销设备的名字"
[ "${DEV[d]}" != "${DEV[c]}" ] && [ "${VIP[d]}" != "${VIP[c]}" ] && ok "新设备是新的编号与地址（${VIP[d]}，旧 ${VIP[c]}；地址不回收）" || bad "新设备沿用了旧编号或旧地址"

say "== 6 改名"
IDP="$(request a "${DEV[b]}" 9000)"
wait_row b in "$IDP" state pending 15 || bad "B 没有收到 A 的申请"
OLDEXP="$(row b in "$IDP" revision):$(row b in "$IDP" digest)"
[ "$(row b in "$IDP" peer_name)" = node-a ] && ok "B 的待批准卡片：来自 node-a" || bad "卡片上的名称是 $(row b in "$IDP" peer_name)"
R="$(rc "${ADM[@]}" rename "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --device "${DEV[a]}" --name node-b)"
[ "$R" != 0 ] && ok "不能改成别人在用的名字：$(tail -1 "$W/last.out")" || bad "改成了 node-b"
NEWNAME="研发-笔记本"
"${ADM[@]}" rename "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --device "${DEV[a]}" --name "$NEWNAME" >"$OUT/rename.txt" && ok "qiao-admin rename：A 改名为 $NEWNAME" || bad "改名失败：$(cat "$OUT/rename.txt")"
wait_eq "self a name" "$NEWNAME" 30 && wait_eq "peer b ${VIP[a]} name" "$NEWNAME" 30 && ok "A 本机与 B 都显示新名" || bad "新名没有到达：A $(self a name)，B $(peer b "${VIP[a]}" name)"
wait_eq "row b in $IDP peer_name" "$NEWNAME" 15 && ok "待批准卡片重新展示为来自 $NEWNAME" || bad "卡片名称没有更新：$(row b in "$IDP" peer_name)"
R="$(rc ctl b approve --id "$IDP" --expect "$OLDEXP")"
[ "$R" != 0 ] && [ "$(row b in "$IDP" state)" = pending ] && ok "按旧卡片给出的 --expect 批准被拒：$(tail -1 "$W/last.out")" || bad "旧的 --expect 仍能批准"
approve b "$IDP" >/dev/null && wait_row a out "$IDP" effective true 15 && ok "按新卡片重新确认后批准生效" || bad "按新卡片批准失败"
"${ADM[@]}" devices "${AF[@]}" --history "${DEV[a]}" >"$OUT/rename-history-a.txt"
grep "改名之前" "$OUT/rename-history-a.txt" | grep -q "node-a" && ok "qiao-admin devices --history 记下旧名 node-a" || bad "历史里没有旧名"
page adm /audit >"$W/page.html"
grep -q "node-a → $NEWNAME" "$W/page.html" && ok "网站操作记录：设备改名 node-a → $NEWNAME" || bad "操作记录里没有旧名"
page adm /devices >"$W/page.html"
grep -q "$NEWNAME" "$W/page.html" && ok "网站设备页显示新名" || bad "设备页没有新名"

say "== 6a 续证的两种时序：两端同步间隔明显不同；领到新证书后、热换之前重启"
# 只记观察到的时刻与中断时长，不对时长设判定；判定放在“最后换上了、对端认了、业务自己恢复了”上。
# 产品的等待轮数（2 轮）、重叠窗口（本脚本 40 秒）与证书寿命都不动。
SLOW=20
swaps() { grep -c "隧道证书已换成续证后的新证书" "$W/$1.qiaod.log" || true; }   # 节点 → 日志里“已热换”的次数
gots() { grep -c "已领到续证后的新证书" "$W/$1.qiaod.log" || true; }            # 节点 → 日志里“已领到、等着换”的次数
logms() { python3 -c 'import sys, datetime
t = 0
for l in open(sys.argv[1], errors="replace"):
    if l.startswith("time=") and sys.argv[2] in l:
        t = int(datetime.datetime.fromisoformat(l[5:l.index(" ")].replace("Z", "+00:00")).timestamp() * 1000)
print(t)' "$1" "$2"; }                                                          # 日志文件 关键字 → 最后一条匹配的时刻（毫秒；没有则 0）
cgap() { python3 "$LIB/connwatch.py" gap "$1" "$2" "$3"; }                       # 记录 起 止 → “最长中断毫秒 失败次数 重连次数”
learned() { awk -v fp="$1" -v t="$2" '$1 >= t && $2 == fp { print $1; exit }' "$W/fp-b.log"; }   # 指纹 起 → B 第一次看到 A 是这个证书指纹的时刻
okfail() { awk -v a="$1" -v b="$2" '$1 >= a && $1 <= b { n[$2]++ } END { print n["ok"] + 0, n["fail"] + 0 }' "$W/cw-new.log"; }   # 起 止 → 这段时间新建连接“成功次数 失败次数”
first_ok() { awk -v t="$1" '$1 > t && $2 == "ok" { print $1; exit }' "$W/cw-new.log"; }           # 时刻 → 之后第一次新建连接成功的时刻
wait_ok() { for _ in $(seq $(( $2 * 10 ))); do [ -n "$(first_ok "$1")" ] && return 0; sleep 0.1; done; return 1; }   # 时刻 最长秒
renew_dev() { "${ADM[@]}" renew "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --device "${DEV[$1]}" --cert-lifetime 30m --yes >>"$OUT/renew-timing-renew.txt" 2>&1; }
late() { if [ "$1" -lt 0 ]; then echo "早 $(( -$1 )) 毫秒"; else echo "晚 $1 毫秒"; fi; }
block_b() { in_ns "$B" nft -f - <<NFT
table inet lab_block {
  chain out { type filter hook output priority -10; ip daddr $GIP tcp dport 8443 reject with tcp reset; }
  chain in { type filter hook input priority -10; ip saddr $GIP tcp sport 8443 drop; }
}
NFT
}
unblock_b() { in_ns "$B" nft delete table inet lab_block 2>/dev/null || true; }
events_b() { read -r EVN EVOPEN EVDETAIL <<<"$(idev)"; }   # B 上身份不符事件：条数、未恢复条数、最近一条的说明
: >"$OUT/renew-timing-renew.txt"

stop_qiaod b; SYNC_INTERVAL="${SLOW}s"; start_qiaod b; SYNC_INTERVAL=3s
wait_proof b || bad "B 换成 ${SLOW} 秒同步间隔后没有拿到状态证明"
ip netns exec "$B" python3 "$LIB/flow.py" serve "${VIP[b]}" 9200 "$W/flow-9200.log" & PIDS+=($!)
IDT="$(grant a b 9200)" || bad "A→B tcp/9200 授权失败"
: >"$W/cw-new.log"; : >"$W/cw-stream.log"; : >"$W/fp-b.log"
ip netns exec "$A" python3 "$LIB/connwatch.py" new "${VIP[b]}" 9200 0.1 0.4 "$W/cw-new.log" & CWN=$!; PIDS+=($CWN)
ip netns exec "$A" python3 "$LIB/connwatch.py" stream "${VIP[b]}" 9200 0.05 60 "$W/cw-stream.log" & CWS=$!; PIDS+=($CWS)
( while :; do echo "$(ms) $(peer b "${VIP[a]}" cert_fingerprint 2>/dev/null || true)"; sleep 0.2; done >>"$W/fp-b.log" ) & FPW=$!; PIDS+=($FPW)
sleep 5; T1=$(ms)
read -r GN FN _ <<<"$(cgap "$W/cw-new.log" $(( T1 - 4000 )) "$T1")"; read -r GS FS RS <<<"$(cgap "$W/cw-stream.log" $(( T1 - 4000 )) "$T1")"
[ "$FN" = 0 ] && [ "$FS" = 0 ] && ok "准备：B 改用 ${SLOW} 秒的同步间隔（A 仍是 3 秒）。A→B tcp/9200：每 0.1 秒新建一条连接（超时 0.4 秒），另有一条长连接每 50 毫秒往返一次；平时 4 秒内没有失败，相邻两次成功最长相隔 ${GN} / ${GS} 毫秒" || bad "准备阶段就有失败：新建 ${FN} 次，长连接 ${FS} 次"
events_b; EV0="$EVN"

say "  -- (a1) 同步间隔 3 秒 / ${SLOW} 秒，网关的状态提示正常：续 A（间隔短的一端）"
CUR="$(self a cert_fingerprint)"; S0="$(swaps a)"; T0=$(ms)
renew_dev a || bad "续证 A 失败：$(tail -2 "$OUT/renew-timing-renew.txt")"
for _ in $(seq 600); do [ "$(swaps a)" -gt "$S0" ] && break; sleep 0.1; done
NEW="$(self a cert_fingerprint)"; TGOT="$(logms "$W/a.qiaod.log" "已领到续证后的新证书")"; TSW="$(logms "$W/a.qiaod.log" "隧道证书已换成续证后的新证书")"
[ "$(swaps a)" -gt "$S0" ] && [ "$NEW" != "$CUR" ] && wait_eq "peer b ${VIP[a]} cert_fingerprint" "$NEW" 60 && ok "A 领到新证书并热换，B 认新指纹：发出续证后 $(( TGOT - T0 )) 毫秒领到，再过 $(( TSW - TGOT )) 毫秒换上" || bad "A 没有换上新证书，或 B 没有看到新指纹"
sleep 4; T1=$(ms); TB="$(learned "$NEW" "$T0")"
read -r GN FN _ <<<"$(cgap "$W/cw-new.log" "$T0" "$T1")"; read -r GS FS RS <<<"$(cgap "$W/cw-stream.log" "$T0" "$T1")"
note "B（${SLOW} 秒间隔）看到新指纹的时刻比 A 换上$(late $(( ${TB:-$T1} - TSW )))（每 0.2 秒看一次，另加每次查询的耗时）：有状态提示时 B 不等自己的同步周期"
note "中断：新建连接最长 ${GN} 毫秒（失败 ${FN} 次）；长连接最长停顿 ${GS} 毫秒（失败 ${FS} 次、重连 ${RS} 次）"
events_b; [ "$EVN" = "$EV0" ] && ok "B 没有因此记身份不符事件" || note "B 记了身份不符事件：共 ${EVN} 条（之前 ${EV0} 条），未恢复 ${EVOPEN} 条：${EVDETAIL}"
A1="提示正常、续 A：新建连接最长中断 ${GN} 毫秒，长连接最长停顿 ${GS} 毫秒"

say "  -- (a1b) 同上：续 B（间隔长的一端）"
CUR="$(self b cert_fingerprint)"; S0="$(swaps b)"; T0=$(ms)
renew_dev b || bad "续证 B 失败：$(tail -2 "$OUT/renew-timing-renew.txt")"
for _ in $(seq 1500); do [ "$(swaps b)" -gt "$S0" ] && break; sleep 0.1; done
NEW="$(self b cert_fingerprint)"; TGOT="$(logms "$W/b.qiaod.log" "已领到续证后的新证书")"; TSW="$(logms "$W/b.qiaod.log" "隧道证书已换成续证后的新证书")"
[ "$(swaps b)" -gt "$S0" ] && [ "$NEW" != "$CUR" ] && wait_eq "peer a ${VIP[b]} cert_fingerprint" "$NEW" 60 && ok "B 领到新证书并热换，A 认新指纹：发出续证后 $(( TGOT - T0 )) 毫秒领到，再过 $(( TSW - TGOT )) 毫秒换上（等的是 B 自己的 2 轮同步）" || bad "B 没有换上新证书，或 A 没有看到新指纹"
sleep 4; T1=$(ms)
read -r GN FN _ <<<"$(cgap "$W/cw-new.log" "$T0" "$T1")"; read -r GS FS RS <<<"$(cgap "$W/cw-stream.log" "$T0" "$T1")"
note "中断：新建连接最长 ${GN} 毫秒（失败 ${FN} 次）；长连接最长停顿 ${GS} 毫秒（失败 ${FS} 次、重连 ${RS} 次）"
A1B="提示正常、续 B：新建连接最长中断 ${GN} 毫秒，长连接最长停顿 ${GS} 毫秒"

HOLD=8
say "  -- (a2) B 收不到提示也同步不上（B 到网关控制端口的连接被本机拒绝），A 换上新证书之后再拖 ${HOLD} 秒才放开：这段时间 B 手里只有 A 的旧指纹"
events_b; EV0="$EVN"
block_b; sleep 1
CUR="$(self a cert_fingerprint)"; S0="$(swaps a)"; T0=$(ms)
renew_dev a || bad "续证 A 失败：$(tail -2 "$OUT/renew-timing-renew.txt")"
for _ in $(seq 600); do [ "$(swaps a)" -gt "$S0" ] && break; sleep 0.05; done
NEW="$(self a cert_fingerprint)"; TGOT="$(logms "$W/a.qiaod.log" "已领到续证后的新证书")"; TSW="$(logms "$W/a.qiaod.log" "隧道证书已换成续证后的新证书")"
[ "$(swaps a)" -gt "$S0" ] && [ "$NEW" != "$CUR" ] && ok "A 照常领到新证书并热换（发出续证后 $(( TGOT - T0 )) 毫秒领到，再过 $(( TSW - TGOT )) 毫秒换上）：A 只数自己的同步轮数，不知道 B 有没有跟上" || bad "A 没有换上新证书"
sleep "$HOLD"
[ "$(peer b "${VIP[a]}" cert_fingerprint)" != "$NEW" ] && ok "A 换上后的 ${HOLD} 秒里 B 手里一直是 A 的旧指纹" || note "B 已经看到新指纹（没有造出“对端落后”的情形）"
unblock_b; TUNB=$(ms)
read -r OKH FAILH <<<"$(okfail $(( TSW + 500 )) "$TUNB")"
events_b
note "A 换证后 0.5 秒起到放开为止（$(( (TUNB - TSW - 500) / 1000 )) 秒，B 不认 A 现在出示的证书）：新建连接成功 ${OKH} 次、失败 ${FAILH} 次；B 的身份不符事件 ${EVN} 条（之前 ${EV0} 条），未恢复 ${EVOPEN} 条"
[ "$EVN" -gt "$EV0" ] && [ "$OKH" -gt 0 ] && note "这段时间 B 登记的仍是 A 的旧指纹：B 对出示新证书的会话记了“${EVDETAIL}”并扣住，核对到出示旧证书（B 认的那张）的会话时放开，所以连接多数成功（推断：换证后两端可能各留一条会话，见 internal/tunnel 的测试；没有逐包核对是哪条会话交付的）"
wait_eq "peer b ${VIP[a]} cert_fingerprint" "$NEW" 90 || bad "放开后 B 一直没有同步到 A 的新指纹"
TB="$(learned "$NEW" "$T0")"; TB="${TB:-$(ms)}"
wait_ok "$TB" 60 || bad "B 同步到新指纹后 A→B 没有恢复"
sleep 4; T1=$(ms); TOK="$(first_ok "$TSW")"
read -r GN FN _ <<<"$(cgap "$W/cw-new.log" "$T0" "$T1")"; read -r GS FS RS <<<"$(cgap "$W/cw-stream.log" "$T0" "$T1")"
note "B 在 A 换证后 $(( TB - TSW )) 毫秒才看到新指纹（放开之后等了 $(( TB - TUNB )) 毫秒：同步失败后的重试，没有等满 ${SLOW} 秒的周期）"
note "中断：新建连接最长 ${GN} 毫秒（失败 ${FN} 次）；长连接最长停顿 ${GS} 毫秒（失败 ${FS} 次、重连 ${RS} 次）"
read -r _ FTAIL _ <<<"$(cgap "$W/cw-new.log" $(( T1 - 3000 )) "$T1")"
[ "$FTAIL" = 0 ] && ok "B 同步之后业务自己恢复：最近 3 秒新建连接没有失败，不用任何人工操作" || bad "B 同步之后 A→B 仍有失败（最近 3 秒 ${FTAIL} 次）"
A2="对端落后 $(( (TB - TSW) / 1000 )) 秒、续 A：新建连接最长中断 ${GN} 毫秒（落后期间成功 ${OKH} 次、失败 ${FAILH} 次），长连接最长停顿 ${GS} 毫秒、重连 ${RS} 次"
kill_tree "$CWS"   # 下面要重启 A，长连接必断，不再看它

say "  -- (b0) 对照：不在换证窗口里，重启一次 A 的 qiaod"
sleep 3; T0=$(ms); stop_qiaod a; start_qiaod a
wait_ok "$(ms)" 60 || bad "A 重启后 A→B 没有恢复"
sleep 4; T1=$(ms)
read -r GB0 FN _ <<<"$(cgap "$W/cw-new.log" "$T0" "$T1")"
note "平常的一次重启：新建连接最长中断 ${GB0} 毫秒（失败 ${FN} 次）"

say "  -- (b1) A 领到新证书后、热换之前重启（状态提示正常）"
rm -rf "$W/a-prev"; cp -a "$W/a" "$W/a-prev"; PREVFP="$(self a cert_fingerprint)"   # (c) 用：A 此刻的证书，两轮续证之后它已不在任何重叠窗口里
CUR="$(self a cert_fingerprint)"; S0="$(swaps a)"; G0="$(gots a)"; T0=$(ms)
renew_dev a || bad "续证 A 失败：$(tail -2 "$OUT/renew-timing-renew.txt")"
for _ in $(seq 1200); do [ "$(gots a)" -gt "$G0" ] && break; sleep 0.05; done
TR=$(ms); stop_qiaod a
TGOT="$(logms "$W/a.qiaod.log" "已领到续证后的新证书")"
[ "$(gots a)" -gt "$G0" ] && [ "$(swaps a)" = "$S0" ] && ok "A 领到新证书（发出续证后 $(( TGOT - T0 )) 毫秒）、还没热换时被停掉（领到后 $(( TR - TGOT )) 毫秒；日志里没有“已换成”）" || bad "没有卡在窗口里：领到 $(gots a)/${G0}，热换 $(swaps a)/${S0}"
start_qiaod a
for _ in $(seq 100); do NEW="$(self a cert_fingerprint 2>/dev/null || true)"; [ -n "$NEW" ] && break; sleep 0.1; done
[ -n "$NEW" ] && [ "$NEW" != "$CUR" ] && [ "$(swaps a)" = "$S0" ] && ok "重启后直接用新证书（磁盘上已是新的一对），不再等 2 轮，日志里也没有热换那一行" || bad "重启后的证书指纹：${NEW:-读不到}（之前 $CUR）"
wait_ok "$(ms)" 60 || bad "A 重启后 A→B 没有恢复"
sleep 4; T1=$(ms); TB="$(learned "$NEW" "$T0")"
read -r GN FN _ <<<"$(cgap "$W/cw-new.log" "$TR" "$T1")"
[ -n "$TB" ] && note "B 看到新指纹的时刻比 A 被停掉$(late $(( TB - TR )))" || bad "B 没有看到 A 的新指纹"
note "中断：新建连接最长 ${GN} 毫秒（失败 ${FN} 次）；对照（b0，平常的重启）${GB0} 毫秒"
B1="窗口内重启、提示正常：新建连接最长中断 ${GN} 毫秒（平常的重启 ${GB0} 毫秒）"

say "  -- (b2) 同上，但 B 还没得知新指纹（B 的控制通路被拒绝，A 重启完才放开）"
events_b; EV0="$EVN"
block_b; sleep 1
CUR="$(self a cert_fingerprint)"; S0="$(swaps a)"; G0="$(gots a)"; T0=$(ms)
renew_dev a || bad "续证 A 失败：$(tail -2 "$OUT/renew-timing-renew.txt")"
for _ in $(seq 1200); do [ "$(gots a)" -gt "$G0" ] && break; sleep 0.05; done
TR=$(ms); stop_qiaod a
[ "$(gots a)" -gt "$G0" ] && [ "$(swaps a)" = "$S0" ] && ok "A 领到新证书、还没热换时被停掉" || bad "没有卡在窗口里：领到 $(gots a)/${G0}，热换 $(swaps a)/${S0}"
start_qiaod a; TUP=$(ms)
for _ in $(seq 100); do NEW="$(self a cert_fingerprint 2>/dev/null || true)"; [ -n "$NEW" ] && break; sleep 0.1; done
[ -n "$NEW" ] && [ "$NEW" != "$CUR" ] && [ "$(peer b "${VIP[a]}" cert_fingerprint)" != "$NEW" ] && ok "A 重启后出示新证书，B 手里还是旧指纹" || note "没有造出“对端落后”的情形：A ${NEW:-读不到}，B 看到 $(peer b "${VIP[a]}" cert_fingerprint)"
sleep "$HOLD"   # 让“B 不认新证书”的情形持续 ${HOLD} 秒
unblock_b; TUNB=$(ms)
read -r OKH FAILH <<<"$(okfail $(( TUP + 1000 )) "$TUNB")"
events_b
note "A 重启完 1 秒起到放开为止（$(( (TUNB - TUP - 1000) / 1000 )) 秒，B 不认 A 现在出示的证书）：新建连接成功 ${OKH} 次、失败 ${FAILH} 次；B 的身份不符事件 ${EVN} 条（之前 ${EV0} 条），未恢复 ${EVOPEN} 条"
read -r OKL _ <<<"$(okfail $(( TUP + 2000 )) "$TUNB")"
[ "$EVOPEN" -gt 0 ] && [ "$OKL" = 0 ] && ok "B 不认 A 出示的证书期间，头两个路径检查周期之后 A→B 的新连接一次也没有成功（扣住；头 2 秒内成功 $(( OKH - OKL )) 次）" || bad "B 记了身份不符却仍交付：重启完 2 秒之后成功 ${OKL} 次，未恢复事件 ${EVOPEN} 条"
wait_eq "peer b ${VIP[a]} cert_fingerprint" "$NEW" 90 || bad "放开后 B 一直没有同步到 A 的新指纹"
TB="$(learned "$NEW" "$T0")"; TB="${TB:-$(ms)}"
wait_ok "$TB" 60 || bad "B 同步到新指纹后 A→B 没有恢复"
sleep 4; T1=$(ms)
read -r GN FN _ <<<"$(cgap "$W/cw-new.log" "$TR" "$T1")"
note "B 在 A 重启完 $(( TB - TUP )) 毫秒后才看到新指纹（放开之后等了 $(( TB - TUNB )) 毫秒）"
note "中断：新建连接最长 ${GN} 毫秒（失败 ${FN} 次）；对照（b0）${GB0} 毫秒"
read -r _ FTAIL _ <<<"$(cgap "$W/cw-new.log" $(( T1 - 3000 )) "$T1")"
[ "$FTAIL" = 0 ] && ok "B 同步之后业务自己恢复：最近 3 秒新建连接没有失败" || bad "B 同步之后 A→B 仍有失败（最近 3 秒 ${FTAIL} 次）"
B2="窗口内重启、对端落后 $(( (TB - TUP) / 1000 )) 秒：新建连接最长中断 ${GN} 毫秒（平常的重启 ${GB0} 毫秒；落后期间成功 ${OKH} 次、失败 ${FAILH} 次）"

kill_tree "$CWN"

say "  -- (c) 已出重叠窗口的旧证书：A 停着，另一台机器（S）拿 A 两轮续证之前的证书与同一把隧道密钥连 B"
for _ in $(seq 200); do events_b; [ "$EVOPEN" = 0 ] && break; sleep 0.2; done   # 先等 a2、b2 留下的事件标记为已恢复（--alert-after 10s），这样下面新出现的才算数
[ "$EVOPEN" = 0 ] && ok "A 以登记的证书连着超过 10 秒后，B 上此前的身份不符事件都已标记为已恢复" || bad "此前的身份不符事件一直没有恢复：未恢复 ${EVOPEN} 条"
EV0="$EVN"
stop_qiaod a
ip netns exec "$S" "$BIN/rogue" --dir "$W/a-prev" --unlock-file "${UNLOCKOF[a]:-$W/unlock}" --listen "$(lab_ip s):4302" --tun rogue2 \
  --peer "${VIP[b]}=$BIP:4242" >"$W/rogue2.log" 2>&1 & ROGUE2=$!; PIDS+=($ROGUE2)
for _ in $(seq 50); do in_ns "$S" ip link show rogue2 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
[ "$(peer b "${VIP[a]}" cert_fingerprint)" != "$PREVFP" ] && ok "B 登记的 A 的证书指纹不是这张旧的（${PREVFP:0:16}…）；B 的重叠窗口里留的是上一张，也不是它" || bad "B 登记的还是这张旧证书，情形没有造出来"
: >"$W/cw-rogue.log"; TC0=$(ms)
ip netns exec "$S" python3 "$LIB/connwatch.py" new "${VIP[b]}" 9200 0.1 0.4 "$W/cw-rogue.log" & CWR=$!; PIDS+=($CWR)
sleep 10
kill_tree "$CWR"
read -r OKR FAILR <<<"$(awk '{ n[$2]++ } END { print n["ok"] + 0, n["fail"] + 0 }' "$W/cw-rogue.log")"
events_b
note "S 上的节点出示旧证书，10 秒里每 0.1 秒向 B 的 tcp/9200 新建一条连接：成功 ${OKR} 次、失败 ${FAILR} 次；B 的身份不符事件 ${EVN} 条（之前 ${EV0} 条），未恢复 ${EVOPEN} 条"
OKLATE="$(awk -v t="$(( TC0 + 2000 ))" '$1 > t && $2 == "ok" { n++ } END { print n + 0 }' "$W/cw-rogue.log")"
if [ "$EVOPEN" -gt 0 ] && [ "$OKLATE" = 0 ]; then
  ok "重叠窗口（${OVERLAP} 秒）之外的旧证书：B 记下身份不符并扣住，头两个路径检查周期之后连接一次也没有成功（头 2 秒内成功 ${OKR} 次：第一次核对之前的窗口，ADR 0011 局限）"
elif [ "$OKR" = 0 ] && grep -q "Handshake timed out" "$W/rogue2.log" && ! grep -q "Handshake message received" "$W/rogue2.log"; then
  # 主线的隧道（握手阻断名单，internal/tunnel 的 noteBadCert 与撤销名单）：这张证书的握手 B 根本不应答，建不起会话，
  # 所以没有会话可拆、也不新记身份不符事件；比“先建起再扣住”更早，头 2 秒的窗口也没有。
  ok "重叠窗口（${OVERLAP} 秒）之外的旧证书：B 不应答它的握手（握手阻断名单），10 秒里连接一次也没有成功，连头 2 秒也没有；没有建起会话，所以不新记身份不符事件"
else
  bad "旧证书仍被交付或情形没有造出来：2 秒之后成功 ${OKLATE} 次（共 ${OKR} 次），B 的未恢复事件 ${EVOPEN} 条；$(tail -2 "$W/rogue2.log" | tr '\n' ' ' | trunc 200)"
fi
cp "$W/cw-rogue.log" "$OUT/renew-timing-oldcert.txt"
kill "$ROGUE2" 2>/dev/null || true; wait "$ROGUE2" 2>/dev/null || true
start_qiaod a
wait_send a "${VIP[b]}" 9000 60 >/dev/null && ok "停掉那个节点、A 起来后，A→B 恢复" || bad "A 起来后 A→B 没有恢复"

kill_tree "$FPW"
cp "$W/cw-new.log" "$OUT/renew-timing-new.txt"; cp "$W/cw-stream.log" "$OUT/renew-timing-stream.txt"; cp "$W/fp-b.log" "$OUT/renew-timing-fp-b.txt"
{ grep "证书" "$W/a.qiaod.log" || true; } >"$OUT/renew-timing-qiaod-a.log"; { grep "证书" "$W/b.qiaod.log" || true; } >"$OUT/renew-timing-qiaod-b.log"
ctl b events >"$OUT/renew-timing-events-b.txt" 2>&1 || true
{ echo "续证时序（renew_lab.sh 第 6a 步；A 同步间隔 3 秒，B ${SLOW} 秒；等待轮数 2、重叠窗口 ${OVERLAP} 秒，均未改动）"
  echo "a1  $A1"; echo "a1b $A1B"; echo "a2  $A2"; echo "b0  平常的重启：新建连接最长中断 ${GB0} 毫秒"; echo "b1  $B1"; echo "b2  $B2"
  echo "c   已出重叠窗口的旧证书（A 停着，S 上出示）：10 秒里新建连接成功 ${OKR} 次、失败 ${FAILR} 次；B 的身份不符事件未恢复 ${EVOPEN} 条"; } >"$OUT/renew-timing-summary.txt"
note "小结（renew-timing-summary.txt）：a1 ${A1}；a1b ${A1B}；a2 ${A2}；b1 ${B1}；b2 ${B2}"
[ "$(self a cert_fingerprint)" = "$(peer b "${VIP[a]}" cert_fingerprint)" ] && [ "$(self b cert_fingerprint)" = "$(peer a "${VIP[b]}" cert_fingerprint)" ] && send a "${VIP[b]}" 9000 x >/dev/null && [ "$(self a device_id)" = "${DEV[a]}" ] \
  && ok "各轮之后：两端互认对方现在的证书指纹，A→B tcp/9000 连通，设备编号不变" || bad "各轮之后两端看到的证书指纹不一致，或业务不通"

say "== 7 秘密"
UNLOCK="$(cat "$W/unlock")"
grep -qF "$UNLOCK" "$W"/*.log "$OUT"/renew* "$OUT"/rename* 2>/dev/null && bad "发现秘密外泄" || ok "服务日志与输出里没有解锁秘密"
grep -qiE "PRIVATE KEY" "$W"/*.log "$OUT"/renew* "$OUT"/rename* 2>/dev/null && bad "日志或输出里有私钥" || ok "日志与输出里没有私钥"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

#!/usr/bin/env bash
# M2-A 第五批：换机与信任世代轮换（T08、ID-01、GW-04；ADR 0022）。需要 root 与已启动的实验网（make lab-up）。
# S 管理端兼状态签名器，G 网关（含后台网站），A、B、C 端点；A2、C2 是在 A、C 那两台机器上换上的新机。
# 本脚本里 qiaod 用默认位置的本机接口（状态目录内的 qiaod.sock），以便安装器能据此判断 qiaod 是否在运行。
#
# 核对：
#   1 换机前：A→B tcp/22 已批准，A 经真实 SSH 登录 B，一条长会话在持续输出
#   2 qiao-admin replace：并排显示新旧两台；非交互不加 --yes 拒绝；指纹不符拒绝；两次拒绝都不改动
#   3 执行换机：旧 A 撤销、SSH 长会话断开；新机是新编号、新地址，改回旧名字 node-a；登记簿记“替换自”
#   4 授权不继承：A2→B tcp/22 不通，重新申请、B 重新批准后 SSH 成功；证据记新旧指纹
#   5 签名器停着时换机：名字改不过去，提示用 qiao-admin redeliver 补交，签名器恢复后补交成功
#   6 轮换到第 2 世代：停旧签名器后各端在证明到期时停止业务；init --next-generation；网关 --rotate
#     （运行时拒绝、不加 --rotate 时提示；网页账号迁入、旧会话失效、操作记录可查）；新签名器
#   7 各端 --rejoin（不加时提示；qiaod 运行时拒绝；名称沿用；新密钥）；重新批准、重新申请后业务恢复
#   8 旧世代的材料一律不认：没轮换的 C2 同步不上、谁也连不到；第 1 世代的引导文件装不上；
#     第 1 世代签发端签的状态包与管理请求，新网关一律拒收
#   8a 管理端主机失陷（M3-A 第十九批）：第 2 世代的管理端主机不再可信。在另一台干净主机（节点 C，另一份解锁秘密）上
#     建第 3 世代，--from 目录里只有拷来的 trust.json 与 default-policy；网关 --rotate、新主机起签名器、
#     各端 --rejoin、重新批准后业务恢复。失陷主机手里的第 2 世代密钥、它自己另建的“第 3 世代”，新网关与设备都不认
#   9 秘密
#
# 用法：test/integration/m2a/rotate_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/rotate_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
source "$LIB/web.sh"
NSOF[a2]="$A"; NSOF[c2]="$C"; NSOF[x]="$C"
declare -A HOST=([a]=a [b]=b [c]=c [a2]=a [c2]=c)

# qiaod 与 qiaoctl 都用状态目录里的默认套接字。
ctl() { local n="$1"; shift; local cmd="$1"; shift; in_ns "${NSOF[$n]}" "$BIN/qiaoctl" "$cmd" --dir "$W/$n" "$@"; }
start_on() { # 节点
  local n="$1" ns="${NSOF[$1]}"
  ip netns exec "$ns" "$BIN/qiaod" --dir "$W/$n" --unlock-file "$W/unlock" --listen "$(lab_ip "${HOST[$n]}"):4242" --sync-interval "$SYNC_INTERVAL" --probe-interval 1s 2>>"$W/$n.qiaod.log" >/dev/null &
  QPID[$n]=$!; PIDS+=(${QPID[$n]})
  for _ in $(seq 50); do in_ns "$ns" ip link show qiao0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
}
stop_on() { stop_qiaod "$1"; for _ in $(seq 50); do in_ns "${NSOF[$1]}" ip link show qiao0 >/dev/null 2>&1 || break; sleep 0.1; done; }
val() { python3 -c 'import json,sys
v=json.load(sys.stdin)
if sys.argv[1]: v=next((p for p in v["peers"] if p[sys.argv[1].split("=")[0]]==sys.argv[1].split("=")[1]), {})
else: v=v["self"]
v=v.get(sys.argv[2], "")
print(str(v).lower() if isinstance(v,bool) else v)' "$@"; }
self() { ctl "$1" peers --json 2>/dev/null | val "" "$2" || true; }          # 节点 字段 → 本机身份里的值
peerof() { ctl "$1" peers --json 2>/dev/null | val "$2" "$3" || true; }      # 节点 键=值 字段 → 对端的值
problem() { ctl "$1" rules --json 2>/dev/null | jget proof_problem || echo "读不到"; }
wait_proof() { for _ in $(seq 150); do [ "$(ctl "$1" rules --json 2>/dev/null | jget proof_valid_until 2>/dev/null)" != 0 ] && [ -z "$(problem "$1")" ] && return 0; sleep 0.2; done; return 1; }
newinvite() { rm -f "$W/$1.invite"; in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/$1.invite" >/dev/null; }   # 节点（旧邀请先删：不覆盖已有文件）
qinstall() { local n="$1"; shift; rc in_ns "${NSOF[$n]}" "$BIN/qiao-install" client --dir "$W/$n" --unlock-file "$W/unlock" "$@"; }  # 节点 参数…
submit() { # 节点 名称 → 提交入网申请（第 1 世代），返回退出码
  newinvite "$1"
  qinstall "$1" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$W/$1.invite" --name "$2"
}
learn() { local st; st="$(ctl "$1" status --json)"; DEV[$1]="$(echo "$st" | jget device_id)"; VIP[$1]="$(echo "$st" | jget virtual_ip)"; }
devcol() { "${ADM[@]}" devices "${AF[@]}" | awk -F'\t' -v d="$1" -v c="$2" '$1==d {print $c}'; }   # 设备编号 列号

# B 上的真实 SSH 服务，只监听 B 的组网地址；设备用密钥登录。
mkdir -p "$W/ssh" /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 600 "$W/ssh/authorized_keys"
start_sshd() {
  ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
    -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no 2>>"$W/sshd.log" & SSHD=$!; PIDS+=($SSHD)
  for _ in $(seq 50); do in_ns "$B" ss -ltn "sport = :22" | grep -q LISTEN && break; sleep 0.1; done
}
stop_sshd() { kill "$SSHD" 2>/dev/null || true; wait "$SSHD" 2>/dev/null || true; }
ssh_from() { local n="$1"; shift; in_ns "${NSOF[$n]}" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes \
  -o ConnectTimeout=3 -o ServerAliveInterval=1 -o ServerAliveCountMax=3 -o LogLevel=ERROR "root@${VIP[b]}" "$@"; }
ssh_ok() { [ "$(ssh_from "$1" echo qiao-ssh-ok 2>/dev/null || true)" = qiao-ssh-ok ]; }
wait_ssh() { for _ in $(seq $(( $2 ))); do ssh_ok "$1" && return 0; sleep 1; done; return 1; }   # 节点 最长秒

say "== 0 搭建：建网、网关（含后台网站）、A、B、C、状态签名器（证明寿命 20 秒）；默认规则"
lab_setup
web_setup; stop_gw; start_gw; web_wait
enroll a; enroll b; enroll c
start_on a; start_on b; start_on c
SIGNER_ARGS=(--lifetime 20s --interval 5s); start_signer
wait_proof a && wait_proof b && wait_proof c || bad "三台设备没有都拿到状态证明"
[ "$(login adm0 admin@corp.test)" = "303 $URL/overview" ] || bad "管理员登录网站"
start_sshd
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"

say "== 1 换机前：A→B tcp/22"
IDA="$(grant a b 22)" && ssh_ok a && ok "A→B tcp/22 已批准，A 经 SSH 登录 B" || bad "A→B SSH 不通"
( ssh_from a 'while date +%s%3N; do sleep 0.1; done' >"$W/ssh.stream" 2>/dev/null || true ) & SSHLONG=$!; PIDS+=($SSHLONG)
for _ in $(seq 50); do [ "$(wc -l <"$W/ssh.stream" 2>/dev/null || echo 0)" -gt 5 ] && break; sleep 0.2; done
[ "$(wc -l <"$W/ssh.stream")" -gt 5 ] && ok "A→B 的 SSH 长会话在持续输出" || bad "SSH 长会话没有输出"
FPA="$(self a fingerprint)"

say "== 2 换机：新机提交申请，管理员核对新旧两台"
[ "$(submit a2 node-a-new)" = 3 ] && ok "新机以 node-a-new 提交入网申请（旧 A 仍占着 node-a）" || { bad "新机提交申请"; cat "$W/last.out"; }
ST="$(ctl a2 status --json || true)"; ENR="$(echo "$ST" | jget enrollment_id)"; FPN="$(echo "$ST" | jget fingerprint)"
REP=("${ADM[@]}" replace "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --old "${DEV[a]}" --id "$ENR")
[ "$(rc "${REP[@]}" --fingerprint "$FPN" </dev/null)" != 0 ] && grep -q "须加 --yes" "$W/last.out" && ok "非交互运行不加 --yes：拒绝" || bad "没有 --yes 也执行了：$(cat "$W/last.out")"
cp "$W/last.out" "$OUT/replace-preview.txt"
grep -q "旧设备  node-a" "$OUT/replace-preview.txt" && grep -q "$FPA" "$OUT/replace-preview.txt" && grep -q "新设备  node-a-new" "$OUT/replace-preview.txt" && grep -q "$FPN" "$OUT/replace-preview.txt" \
  && ok "执行前并排显示新旧两台的名称、地址、编号与完整指纹，并说明授权不继承" || bad "预览不全：$(cat "$OUT/replace-preview.txt")"
WRONG="${FPN%?}$([ "${FPN: -1}" = 0 ] && echo 1 || echo 0)"
[ "$(rc "${REP[@]}" --fingerprint "$WRONG" --yes)" != 0 ] && grep -q "指纹" "$W/last.out" && ok "指纹差一位：拒绝（$(tail -1 "$W/last.out" | sed 's/^qiao-admin：//')）" || bad "指纹不符也执行了"
[ "$(devcol "${DEV[a]}" 3)" = active ] && kill -0 $SSHLONG 2>/dev/null && ok "两次拒绝都没有改动：旧 A 仍是活跃，SSH 长会话仍在" || bad "拒绝后旧 A 的状态 $(devcol "${DEV[a]}" 3)"

say "== 3 执行换机"
T0=$(ms)
[ "$(rc "${REP[@]}" --fingerprint "$FPN" --yes)" = 0 ] && ok "qiao-admin replace 执行成功" || bad "replace 失败：$(cat "$W/last.out")"
cp "$W/last.out" "$OUT/replace-run.txt"
grep -q "已改名为 node-a" "$OUT/replace-run.txt" && ok "撤销送达网关、旧名字释放后，新设备改名为 node-a（命令内等待，$(( ($(ms) - T0) / 1000 )) 秒）" || bad "没有改回旧名字：$(cat "$OUT/replace-run.txt")"
[ "$(qinstall a2)" = 0 ] && ok "新机领取身份" || { bad "新机领取身份"; cat "$W/last.out"; }
learn a2
[ "${DEV[a2]}" != "${DEV[a]}" ] && [ "${VIP[a2]}" != "${VIP[a]}" ] && ok "新机是新编号 ${DEV[a2]}、新地址 ${VIP[a2]}（旧 ${DEV[a]}、${VIP[a]}）" || bad "新机沿用了旧编号或旧地址"
"${ADM[@]}" devices "${AF[@]}" >"$OUT/replace-devices.txt"
[ "$(devcol "${DEV[a]}" 3)" = revoked ] && ok "登记簿：旧 A 已撤销" || bad "旧 A 的状态 $(devcol "${DEV[a]}" 3)"
[ "$(devcol "${DEV[a2]}" 7)" = "替换自 node-a（${DEV[a]}）" ] && [ "$(devcol "${DEV[a2]}" 4)" = node-a ] && ok "登记簿：新机名为 node-a，第 7 列“替换自 node-a（${DEV[a]}）”" || bad "登记簿：$(grep "${DEV[a2]}" "$OUT/replace-devices.txt")"
for _ in $(seq 80); do kill -0 $SSHLONG 2>/dev/null || break; sleep 0.5; done
! kill -0 $SSHLONG 2>/dev/null && ok "旧 A 的 SSH 长会话断开（换机后 $(( ($(ms) - T0) / 1000 )) 秒内；签名器发现登记簿变了即签发推送）" || bad "旧 A 的 SSH 长会话还在"
! ssh_ok a && ok "旧 A 不能再新建 SSH 连接" || bad "旧 A 仍能登录 B"

say "== 4 新机：授权不继承"
stop_on a; start_on a2
wait_proof a2 || bad "新机没有拿到状态证明"
for _ in $(seq 50); do [ "$(self a2 name)" = node-a ] && break; sleep 0.2; done
[ "$(self a2 name)" = node-a ] && ok "新机本机显示名称 node-a（签发端签的名称对象）" || bad "新机名称 $(self a2 name)"
! ssh_ok a2 && ok "A2→B tcp/22 不通：旧 A 的授权不继承" || bad "新机没有申请就能登录 B"
[ "$(row b in "$IDA" effective)" != true ] && ok "B 上原先给旧 A 的授权不再生效" || bad "B 上给旧 A 的授权仍显示生效"
IDA2="$(grant a2 b 22)" && [ "$IDA2" != "$IDA" ] && wait_ssh a2 10 && ok "A2 重新申请、B 重新批准后经 SSH 登录 B" || bad "重新申请后仍不通"
SEEN="$(peerof b "device_id=${DEV[a2]}" fingerprint)"
[ "$SEEN" = "$FPN" ] && [ "$SEEN" != "$FPA" ] && ok "B 看到的新机指纹与新机屏幕上的一致，与旧 A 不同" || bad "B 看到的新机指纹 $SEEN"
{ echo "旧设备：${DEV[a]}  ${VIP[a]}  node-a  $FPA"; echo "新设备：${DEV[a2]}  ${VIP[a2]}  node-a  $FPN"; echo "B 看到的新设备指纹：$SEEN"
  echo "旧授权 $IDA（A→B tcp/22）在 B 上生效：$(row b in "$IDA" effective)"; echo "新授权 $IDA2（A2→B tcp/22）在 B 上生效：$(row b in "$IDA2" effective)"; } >"$OUT/replace-fingerprints.txt"

say "== 5 签名器停着时换机：名字改不过去，按提示补交"
stop_signer
[ "$(submit c2 node-c-new)" = 3 ] || { bad "C2 提交申请"; cat "$W/last.out"; }
ST="$(ctl c2 status --json || true)"
[ "$(rc "${ADM[@]}" replace "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --old "${DEV[c]}" --id "$(echo "$ST" | jget enrollment_id)" --fingerprint "$(echo "$ST" | jget fingerprint)" --yes --wait 4s)" = 0 ] \
  && grep -q "qiao-admin redeliver" "$W/last.out" && ok "等 4 秒网关仍未释放 node-c：命令成功，新机暂用 node-c-new，提示签名器运行后用 qiao-admin redeliver 补交" || bad "等待超时的处理：$(cat "$W/last.out")"
cp "$W/last.out" "$OUT/replace-wait.txt"
start_signer
for _ in $(seq 30); do [ "$(rc "${ADM[@]}" redeliver "${AF[@]}" --bootstrap "$W/g/bootstrap.json")" = 0 ] && break; sleep 1; done
cp "$W/last.out" "$OUT/replace-redeliver.txt"
grep -q "换上新名称" "$OUT/replace-redeliver.txt" && ok "签名器发布撤销后，qiao-admin redeliver 把新名称交给网关" || bad "补交：$(cat "$OUT/replace-redeliver.txt")"
[ "$(rc "${ADM[@]}" redeliver "${AF[@]}" --bootstrap "$W/g/bootstrap.json")" = 0 ] && grep -q "一致" "$W/last.out" && ok "再运行一次：网关与签发端一致" || bad "再次补交：$(cat "$W/last.out")"
[ "$(qinstall c2)" = 0 ] || { bad "C2 领取身份"; cat "$W/last.out"; }
learn c2; stop_on c; start_on c2
wait_proof c2 || bad "C2 没有拿到状态证明"
for _ in $(seq 50); do [ "$(self c2 name)" = node-c ] && break; sleep 0.2; done
[ "$(self c2 name)" = node-c ] && ok "C2 显示名称 node-c" || bad "C2 名称 $(self c2 name)"

say "== 6 轮换到第 2 世代"
cp "$W/g/bootstrap.json" "$W/g1-bootstrap.json"; FP1="$FP"; PIN1="$(jget gateway_tls_pin <"$W/g1-bootstrap.json")"
FPB1="$(self b fingerprint)"
stop_signer; T0=$(ms)
for _ in $(seq 60); do ssh_ok a2 || break; sleep 1; done
! ssh_ok a2 && ok "停掉旧签名器后，各端在最近一份证明到期时停止业务：A2→B SSH 不通（停后 $(( ($(ms) - T0) / 1000 )) 秒；证明寿命 20 秒）" || bad "旧证明到期后 A2→B 仍通"
note "B 此时的状态：$(problem b)"
"${ADM[@]}" init --next-generation --from "$W/s" --dir "$W/s2" --unlock-file "$W/unlock" >"$OUT/rotate-init.txt"
FP2="$(sed -n 's/^新信任根指纹：//p' "$OUT/rotate-init.txt")"
grep -q "第 1 世代 → 第 2 世代" "$OUT/rotate-init.txt" && [ -n "$FP2" ] && [ "$FP2" != "$FP1" ] && ok "qiao-admin init --next-generation：同一网络第 2 世代，新信任根指纹 ${FP2:0:24}…" || bad "建第 2 世代：$(cat "$OUT/rotate-init.txt")"
GWI2=(in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g" --unlock-file "$W/unlock")
[ "$(rc "${GWI2[@]}" --rotate --trust "$W/s2/trust.json" --trust-fingerprint "$FP2")" != 0 ] && grep -q "还在运行" "$W/last.out" && [ ! -d "$W/g/archive" ] \
  && ok "网关运行时 --rotate 拒绝，没有改动" || bad "网关运行时 --rotate：$(cat "$W/last.out")"
[ "$(rc "${GWI2[@]}" --trust "$W/s2/trust.json" --trust-fingerprint "$FP2")" != 0 ] && grep -q -- "--rotate" "$W/last.out" && ok "不加 --rotate：提示这是本网络的第 2 世代" || bad "不加 --rotate：$(cat "$W/last.out")"
stop_gw
[ "$(rc "${GWI2[@]}" --rotate --trust "$W/s2/trust.json" --trust-fingerprint "$FP2")" = 0 ] && ok "网关换到第 2 世代" || bad "网关 --rotate：$(cat "$W/last.out")"
cp "$W/last.out" "$OUT/rotate-gateway.txt"
ARCH="$(ls -d "$W"/g/archive/gen-1-* 2>/dev/null | head -1)"
[ -n "$ARCH" ] && [ -f "$ARCH/gateway.db" ] && [ -f "$ARCH/tunnel.key" ] && [ -f "$ARCH/control-tls.key" ] && [ -f "$W/g/web.key" ] && [ -f "$W/g/smtp.cred" ] \
  && ok "旧库、信任根、引导文件、控制通路 TLS 与隧道密钥移进 archive/$(basename "$ARCH")；web.key、smtp.cred、gateway.json 留下" || bad "归档：$(ls "$W/g" "$ARCH" 2>&1 | tr '\n' ' ')"
( cd "$W/g" && echo "网关状态目录：" && ls && echo && echo "archive/$(basename "$ARCH")：" && ls "$ARCH" ) >"$OUT/rotate-archive.txt"
"${ADM[@]}" gateway-cert --dir "$W/s2" --unlock-file "$W/unlock" --pub "$W/g/gateway-tunnel.pub" --out "$W/gw2.crt" >/dev/null
[ "$(rc "${GWI2[@]}" --tunnel-cert "$W/gw2.crt")" = 0 ] && grep -q "隧道身份：已就绪" "$W/last.out" && ok "第 2 世代管理端为网关的新隧道密钥签证书并装上" || bad "网关证书：$(cat "$W/last.out")"
start_gw; web_wait
[ "$(jget trust.generation <"$W/g/bootstrap.json")" = 2 ] && [ "$(jget gateway_tls_pin <"$W/g/bootstrap.json")" != "$PIN1" ] && ok "新引导文件：第 2 世代，网关 TLS 指纹已更换" || bad "新引导文件不对"
AF=(--dir "$W/s2" --unlock-file "$W/unlock"); FP="$FP2"
start_signer
"${GW[@]}" account list "${GD[@]}" >"$W/accounts.txt"
grep -q "admin@corp.test" "$W/accounts.txt" && ok "网页账号迁入新库（admin@corp.test）" || bad "账号：$(cat "$W/accounts.txt")"
[ "$(where adm0 /overview)" = "303 $URL/login" ] && ok "轮换前登录的网页会话失效，回到登录页" || bad "旧会话：$(where adm0 /overview)"
[ "$(login adm admin@corp.test)" = "303 $URL/overview" ] && ok "同一账号重新登录（邮件验证码；web.key 与 SMTP 口令沿用）" || bad "轮换后不能登录"
page adm /audit >"$W/page.html"
grep -q "信任世代轮换" "$W/page.html" && grep -q "第 1 世代 → 第 2 世代" "$W/page.html" && ok "网站操作记录：信任世代轮换 第 1 世代 → 第 2 世代" || bad "操作记录里没有轮换"

say "== 7 各端重新入网"
rejoin() { newinvite "$1"; qinstall "$1" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP2" --invite-file "$W/$1.invite" "${@:2}"; }   # 节点 [参数]
[ "$(rejoin b)" != 0 ] && grep -q -- "--rejoin" "$W/last.out" && ok "不加 --rejoin：提示这是本网络的第 2 世代" || bad "不加 --rejoin：$(cat "$W/last.out")"
[ "$(rejoin b --rejoin)" != 0 ] && grep -q "还在运行" "$W/last.out" && [ ! -d "$W/b/archive" ] && ok "qiaod 运行时 --rejoin 拒绝，没有改动" || bad "qiaod 运行时 --rejoin：$(cat "$W/last.out")"
stop_on b
printf 'not-an-invite\n' >"$W/bad.invite"; chmod 600 "$W/bad.invite"
[ "$(qinstall b --rejoin --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP2" --invite-file "$W/bad.invite")" != 0 ] && grep -q "已移到" "$W/last.out" && grep -q "邀请码无效" "$W/last.out" \
  && ok "B 第一次 --rejoin 用了无效的邀请：旧状态已归档，入网失败" || bad "无效邀请：$(cat "$W/last.out")"
cp "$W/last.out" "$OUT/rejoin-b-bad-invite.txt"
stop_on a2
for n in b a2; do
  [ "$(rejoin "$n" --rejoin)" = 3 ] || { bad "$n --rejoin"; cat "$W/last.out"; }
  cp "$W/last.out" "$OUT/rejoin-$n.txt"
  ST="$(ctl "$n" status --json || true)"
  "${ADM[@]}" approve "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id "$(echo "$ST" | jget enrollment_id)" --fingerprint "$(echo "$ST" | jget fingerprint)" >/dev/null
  [ "$(qinstall "$n")" = 0 ] || { bad "$n 领取第 2 世代身份"; cat "$W/last.out"; }
  learn "$n"; start_on "$n"
done
! grep -q "已移到" "$OUT/rejoin-b.txt" && grep -q "已移到" "$OUT/rejoin-a2.txt" && ok "B 换一份邀请重跑：不再归档，接着入网；A2 一次完成" || bad "重跑时的归档：$(grep 已移到 "$OUT/rejoin-b.txt")"
[ "$(ctl b status --json | jget name)" = node-b ] && [ "$(ctl a2 status --json | jget name)" = node-a ] && ok "B、A2 用新密钥重新入网，名称沿用 node-b（取自归档）、node-a（换机后改回的名字）" || bad "名称：$(ctl b status --json | jget name) $(ctl a2 status --json | jget name)"
NFB="$(ctl b status --json | jget fingerprint)"; NFA="$(ctl a2 status --json | jget fingerprint)"
[ -n "$NFB" ] && [ -n "$NFA" ] && [ "$NFB" != "$FPB1" ] && [ "$NFA" != "$FPN" ] && ok "两台都是新密钥（B 的指纹 ${FPB1:7:19}… → ${NFB:7:19}…）" || bad "沿用了旧密钥：B $NFB A2 $NFA"
wait_proof b && wait_proof a2 || bad "第 2 世代的状态证明没有到"
stop_sshd; start_sshd
! ssh_ok a2 && ok "第 2 世代里没有沿用任何授权：A2→B tcp/22 不通" || bad "第 2 世代没申请就能登录"
grant a2 b 22 >/dev/null && wait_ssh a2 10 && ok "重新申请、B 重新批准后 A2 经 SSH 登录 B：业务恢复" || bad "第 2 世代业务没有恢复"
"${ADM[@]}" devices "${AF[@]}" >"$OUT/rotate-devices.txt"

say "== 8 旧世代的材料一律不认"
sleep 6
[ -n "$(problem c2)" ] && ok "没轮换的 C2（第 1 世代）拿不到新证明：$(problem c2)" || bad "C2 仍有有效证明"
[ -z "$(peerof b "device_id=${DEV[c2]}" device_id)" ] && [ -z "$(peerof a2 "device_id=${DEV[c2]}" device_id)" ] && ok "第 2 世代的 B、A2 都看不到 C2" || bad "第 2 世代里看得到 C2"
[ "$(rc in_ns "$C" python3 "$LIB/tcp.py" send "${VIP[b]}" 22 probe 2)" != 0 ] && ok "C2 连不到 B" || bad "C2 连到了 B"
note "C2 与网关的隧道建不起来：第 2 世代网关的证书出自新根证书（上游的握手超时是 Info 级，不进服务日志；见下面的 doctor）"
ctl c2 doctor >"$OUT/rotate-old-device-doctor.txt" 2>&1 || true
note "C2 的 qiaoctl doctor（全文见 rotate-old-device-doctor.txt）：$(grep -m2 -E "网关|证明" "$OUT/rotate-old-device-doctor.txt" | tr '\n' ' ' | trunc 200)"
newinvite x
[ "$(qinstall x --bootstrap "$W/g1-bootstrap.json" --trust-fingerprint "$FP1" --invite-file "$W/x.invite" --name node-x)" != 0 ] && ok "拿第 1 世代的引导文件（指纹也对得上）装新设备：失败（$(tail -1 "$W/last.out" | sed 's/^qiao-install：//' | trunc 120)）" || bad "第 1 世代的引导文件装上了"
rm -rf "${W:?}/x"
[ "$(qinstall x --bootstrap "$W/g1-bootstrap.json" --trust-fingerprint "$FP2" --invite-file "$W/x.invite" --name node-x)" != 0 ] && grep -q "指纹" "$W/last.out" && ok "第 1 世代的引导文件配第 2 世代的指纹：拒绝" || bad "引导文件与指纹不符也装了"
rm -rf "${W:?}/x"
python3 - "$W/g1-bootstrap.json" "$W/g/bootstrap.json" "$W/hybrid.json" <<'PY'
import json, sys
old, new = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
new["trust"] = old["trust"]   # 第 1 世代的信任根，第 2 世代网关的地址与 TLS 指纹
json.dump(new, open(sys.argv[3], "w"), indent=2)
PY
OLDADM=("${ADM[@]}")
[ "$(rc "${OLDADM[@]}" signer --dir "$W/s" --unlock-file "$W/unlock" --bootstrap "$W/hybrid.json" --once --checkpoint-dir "$W/old-cp")" != 0 ] && grep -q "交给网关失败" "$W/last.out" \
  && ok "第 1 世代签发端签的状态包推给第 2 世代网关：拒收（$(tail -1 "$W/last.out" | sed 's/^.*交给网关失败：//' | trunc 100)）" || bad "第 1 世代的状态包：$(cat "$W/last.out")"
[ "$(rc "${OLDADM[@]}" pending --dir "$W/s" --unlock-file "$W/unlock" --bootstrap "$W/hybrid.json")" != 0 ] && ok "第 1 世代签发端的管理请求：拒绝（$(tail -1 "$W/last.out" | sed 's/^qiao-admin：//' | trunc 100)）" || bad "第 1 世代签发端还能拉申请"
wait_ssh a2 5 && ok "以上尝试之后第 2 世代业务照常" || bad "第 2 世代业务受了影响"

say "== 8a 管理端主机失陷：在另一台干净主机上建第 3 世代（--from 只带 trust.json 与 default-policy）"
# 失陷的是 S 上的第 2 世代管理端（$W/s2）。干净主机用节点 C：先停掉上面没轮换的 C2，新目录 $W/s3，解锁秘密另起一份。
stop_on c2
cp "$W/g/bootstrap.json" "$W/g2-bootstrap.json"; PIN2="$(jget gateway_tls_pin <"$W/g2-bootstrap.json")"
FPB2="$(ctl b status --json | jget fingerprint)"
stop_signer; T0=$(ms)
for _ in $(seq 60); do ssh_ok a2 || break; sleep 1; done
! ssh_ok a2 && ok "停掉失陷主机上的签名器后，各端在证明到期时停止业务：A2→B SSH 不通（停后 $(( ($(ms) - T0) / 1000 )) 秒）" || bad "旧证明到期后 A2→B 仍通"
mkdir -m 700 "$W/from3"
cp "$W/s2/trust.json" "$W/s2/default-policy" "$W/from3/"
sums() { (cd "$1" && sha256sum ./* | sort); }
FROMH="$(sums "$W/from3")"
[ "$(ls -A "$W/from3" | tr '\n' ' ')" = "default-policy trust.json " ] && ok "拷到干净主机的只有两个文件：$(ls -A "$W/from3" | tr '\n' ' ')（都不是秘密；没有 admin.db，没有任何角色密钥）" || bad "--from 目录里有别的东西：$(ls -A "$W/from3" | tr '\n' ' ')"
printf 'unlock3-%s' "$(head -c 12 /dev/urandom | base64)" >"$W/unlock3"; chmod 600 "$W/unlock3"
ADM3=(in_ns "$C" "$BIN/qiao-admin"); AF3=(--dir "$W/s3" --unlock-file "$W/unlock3")
[ "$(rc "${ADM3[@]}" init --next-generation --from "$W/from3" "${AF3[@]}")" = 0 ] && ok "干净主机上 qiao-admin init --next-generation --from（只有那两个文件的目录）成功" || bad "建第 3 世代失败：$(cat "$W/last.out")"
cp "$W/last.out" "$OUT/rotate-clean-init.txt"
FP3="$(sed -n 's/^新信任根指纹：//p' "$OUT/rotate-clean-init.txt")"
grep -q "第 2 世代 → 第 3 世代" "$OUT/rotate-clean-init.txt" && [ -n "$FP3" ] && [ "$FP3" != "$FP2" ] && [ "$FP3" != "$FP1" ] && ok "同一网络第 3 世代，新信任根指纹 ${FP3:0:24}…（与前两个世代都不同）" || bad "建第 3 世代的输出：$(cat "$OUT/rotate-clean-init.txt")"
[ "$FROMH" = "$(sums "$W/from3")" ] && cmp -s "$W/s2/default-policy" "$W/s3/default-policy" && ok "--from 目录没有被改动；默认策略带到了新目录（$(cat "$W/s3/default-policy")）" || bad "--from 目录被改动，或默认策略没有带过去"
python3 "$LIB/trustdiff.py" "$W/s2/trust.json" "$W/s3/trust.json" 3 && ok "新信任根：网络编号与网段不变，世代为 3，里面的公钥没有一把与第 2 世代相同" || bad "新信任根沿用了第 2 世代的公钥，或网络编号、网段变了"
[ "$(rc "${ADM3[@]}" devices "${AF3[@]}")" = 0 ] && ! grep -q "dev-" "$W/last.out" && ok "新登记簿是空的：第 2 世代的设备、授权、状态一样也没带过来" || bad "新登记簿里有旧设备：$(cat "$W/last.out")"
# 网关主机没有失陷，沿用它自己的解锁秘密。
stop_gw
[ "$(rc "${GWI2[@]}" --rotate --trust "$W/s3/trust.json" --trust-fingerprint "$FP3")" = 0 ] && ok "网关换到第 3 世代（qiao-install gateway --rotate，核对干净主机报来的新指纹）" || bad "网关 --rotate：$(cat "$W/last.out")"
cp "$W/last.out" "$OUT/rotate-clean-gateway.txt"
"${ADM3[@]}" gateway-cert "${AF3[@]}" --pub "$W/g/gateway-tunnel.pub" --out "$W/gw3.crt" >/dev/null
[ "$(rc "${GWI2[@]}" --tunnel-cert "$W/gw3.crt")" = 0 ] && grep -q "隧道身份：已就绪" "$W/last.out" && ok "干净主机为网关的新隧道密钥签证书并装上" || bad "网关证书：$(cat "$W/last.out")"
start_gw; web_wait
[ "$(jget trust.generation <"$W/g/bootstrap.json")" = 3 ] && [ "$(jget gateway_tls_pin <"$W/g/bootstrap.json")" != "$PIN2" ] && ok "新引导文件：第 3 世代，网关 TLS 指纹又换了一次" || bad "新引导文件不对"
# 新签名器起在干净主机上；检查点目录也换新的（手册第 4 步）。
S2ADM=("${ADM[@]}")   # 失陷主机上的 qiao-admin（节点 S），下面用它做反面核对
S="$C"; ADM=("${ADM3[@]}"); AF=("${AF3[@]}"); FP="$FP3"
SIGNER_ARGS+=(--checkpoint-dir "$W/cp3"); start_signer
sleep 2
kill -0 "$SIGPID" 2>/dev/null && ok "干净主机上的状态签名器在运行（解锁秘密是新的一份）" || bad "新签名器没有起来：$(tail -2 "$W/signer.log")"
"${GW[@]}" account list "${GD[@]}" >"$W/accounts3.txt"
grep -q "admin@corp.test" "$W/accounts3.txt" && [ "$(login adm3 admin@corp.test)" = "303 $URL/overview" ] && ok "网页账号迁入新库，同一账号重新登录" || bad "轮换后不能登录"
page adm3 /audit >"$W/page.html"
grep -q "第 2 世代 → 第 3 世代" "$W/page.html" && ok "网站操作记录：信任世代轮换 第 2 世代 → 第 3 世代" || bad "操作记录里没有这次轮换"
stop_on b; stop_on a2
for n in b a2; do
  newinvite "$n"
  [ "$(qinstall "$n" --rejoin --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP3" --invite-file "$W/$n.invite")" = 3 ] || { bad "$n --rejoin 到第 3 世代"; cat "$W/last.out"; }
  cp "$W/last.out" "$OUT/rotate-clean-rejoin-$n.txt"
  ST="$(ctl "$n" status --json || true)"
  "${ADM[@]}" approve "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id "$(echo "$ST" | jget enrollment_id)" --fingerprint "$(echo "$ST" | jget fingerprint)" >/dev/null || bad "干净主机批准 $n 失败"
  [ "$(qinstall "$n")" = 0 ] || { bad "$n 领取第 3 世代身份"; cat "$W/last.out"; }
  learn "$n"; start_on "$n"
done
NFB3="$(ctl b status --json | jget fingerprint)"
[ "$(ctl b status --json | jget name)" = node-b ] && [ "$(ctl a2 status --json | jget name)" = node-a ] && [ -n "$NFB3" ] && [ "$NFB3" != "$FPB2" ] && [ "$NFB3" != "$FPB1" ] \
  && ok "B、A2 用新密钥重新入网，由干净主机批准；名称沿用，指纹又换了（B ${FPB2:7:19}… → ${NFB3:7:19}…）" || bad "重新入网后的名称或指纹不对"
wait_proof b && wait_proof a2 && ok "两台都拿到干净主机签发的第 3 世代状态证明" || bad "第 3 世代的状态证明没有到：$(problem b)"
stop_sshd; start_sshd
! ssh_ok a2 && ok "第 3 世代里没有沿用任何授权：A2→B tcp/22 不通" || bad "第 3 世代没申请就能登录"
grant a2 b 22 >/dev/null && wait_ssh a2 10 && ok "重新申请、B 重新批准后 A2 经 SSH 登录 B：业务恢复" || bad "第 3 世代业务没有恢复"
"${ADM[@]}" devices "${AF[@]}" >"$OUT/rotate-clean-devices.txt"
[ "$(grep -c "dev-" "$OUT/rotate-clean-devices.txt")" = 2 ] && ok "干净主机的登记簿里只有重新入网的两台" || bad "登记簿：$(cat "$OUT/rotate-clean-devices.txt")"
# 反面：失陷主机（节点 S）手里有第 2 世代的全部角色密钥与旧解锁秘密。
python3 "$LIB/trustdiff.py" --graft "$W/g2-bootstrap.json" "$W/g/bootstrap.json" "$W/hybrid2.json"   # 第 2 世代的信任根，第 3 世代网关的地址与 TLS 指纹
[ "$(rc "${S2ADM[@]}" signer --dir "$W/s2" --unlock-file "$W/unlock" --bootstrap "$W/hybrid2.json" --once --checkpoint-dir "$W/old-cp2")" != 0 ] && grep -q "交给网关失败" "$W/last.out" \
  && ok "失陷主机用第 2 世代的密钥签状态包推给新网关：拒收（$(tail -1 "$W/last.out" | sed 's/^.*交给网关失败：//' | trunc 100)）" || bad "第 2 世代的状态包：$(cat "$W/last.out")"
[ "$(rc "${S2ADM[@]}" pending --dir "$W/s2" --unlock-file "$W/unlock" --bootstrap "$W/hybrid2.json")" != 0 ] && ok "失陷主机的管理请求：拒绝（$(tail -1 "$W/last.out" | sed 's/^qiao-admin：//' | trunc 100)）" || bad "失陷主机还能拉申请"
# 失陷主机也能自己运行 init --next-generation，得到另一个“第 3 世代”：指纹不同，谁也不认。
[ "$(rc "${S2ADM[@]}" init --next-generation --from "$W/s2" --dir "$W/s3evil" --unlock-file "$W/unlock")" = 0 ] || bad "失陷主机另建世代的准备步骤失败：$(cat "$W/last.out")"
FPEVIL="$(sed -n 's/^新信任根指纹：//p' "$W/last.out")"
[ -n "$FPEVIL" ] && [ "$FPEVIL" != "$FP3" ] && ok "失陷主机自己另建的“第 3 世代”指纹不同（${FPEVIL:0:24}…）：指纹经另一条途径交接，冒不了名" || bad "另建的世代指纹与干净主机的相同"
python3 "$LIB/trustdiff.py" --graft "$W/s3evil/trust.json" "$W/g/bootstrap.json" "$W/hybrid3.json"   # 冒名世代的信任根，第 3 世代网关的地址与 TLS 指纹
printf '{"rules":[{"src":"*","dst":"*","proto":"any","port":"*"}]}\n' >"$W/p-evil.json"
RP="$(rc "${S2ADM[@]}" policy --dir "$W/s3evil" --unlock-file "$W/unlock" --bootstrap "$W/hybrid3.json" --file "$W/p-evil.json")"; MP="$(tail -1 "$W/last.out" | sed 's/^qiao-admin：//' | trunc 100)"   # 先签一版策略，签名器才有东西可推
RS="$(rc "${S2ADM[@]}" signer --dir "$W/s3evil" --unlock-file "$W/unlock" --bootstrap "$W/hybrid3.json" --once --checkpoint-dir "$W/evil-cp")"; MS="$(tail -1 "$W/last.out" | sed 's/^qiao-admin：//' | trunc 140)"
[ "$RS" != 0 ] && grep -q "交给网关失败" "$W/last.out" && ok "它签策略并把状态包（世代号同为 3）推给新网关：拒收（发布策略退出码 ${RP}：${MP}；签名器：${MS}）" || bad "冒名世代的状态包：发布策略退出码 ${RP}：${MP}；签名器退出码 ${RS}：${MS}"
[ "$(rc "${S2ADM[@]}" pending --dir "$W/s3evil" --unlock-file "$W/unlock" --bootstrap "$W/hybrid3.json")" != 0 ] && ok "它的管理请求：拒绝（$(tail -1 "$W/last.out" | sed 's/^qiao-admin：//' | trunc 100)）" || bad "冒名世代还能拉申请"
newinvite x
[ "$(qinstall x --bootstrap "$W/hybrid3.json" --trust-fingerprint "$FP3" --invite-file "$W/x.invite" --name node-x)" != 0 ] && grep -q "指纹" "$W/last.out" && ok "拿它的信任根配干净主机的指纹装设备：拒绝" || bad "冒名的信任根装上了：$(cat "$W/last.out")"
rm -rf "${W:?}/x"
sleep 6
wait_ssh a2 5 && [ -z "$(problem b)$(problem a2)" ] && ok "以上尝试之后第 3 世代业务照常，B、A2 的证明有效" || bad "第 3 世代业务受了影响：$(problem b)"
grep -rqF "$(cat "$W/unlock3")" "$W"/*.log "$OUT"/rotate* 2>/dev/null && bad "新解锁秘密出现在日志或证据里" || ok "干净主机的解锁秘密不在服务日志与证据里"

say "== 9 秘密"
UNLOCK="$(cat "$W/unlock")"
LEAK=0
for s in "$UNLOCK" "$SMTP_PW" "$(head -1 "$W/recovery.txt")" "$(cat "$W/a2.invite")" "$(cat "$W/b.invite")"; do
  [ -n "$s" ] && grep -rqF "$s" "$W"/*.log "$OUT"/rotate* "$OUT"/replace* "$OUT"/rejoin* 2>/dev/null && LEAK=1
done
[ "$LEAK" = 0 ] && ok "服务日志与证据里没有解锁秘密、SMTP 口令、独立恢复凭据、邀请码" || bad "发现秘密外泄"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

#!/usr/bin/env bash
# M2-A 第三批：加密备份、恢复与独立检查点（T10、T13、GW-05、AUD-03、POL-03；ADR 0020）。需要 root 与已启动的实验网（make lab-up）。
# S 管理端兼状态签名器，G 网关，A、B、C 端点；D 是备份之后在 C 那台机器上入网的新设备，E 是第 6 步并发批准用的申请。
# 签名器把独立检查点与最新提交记录（latest.json）写在 $W/cp，代表“另一块盘”：管理端目录丢了它还在。
#
# 核对：
#   1 备份：网关与管理端各写一份加密备份；备份里没有明文秘密；错误的秘密打不开，改动过的备份被拒绝
#   2 备份之后：撤销 C；D 入网；新的授权、本机拒绝与审计；签名器写下检查点与最新提交记录
#   3 网关丢失，在空目录恢复：恢复模式（横幅、拒绝入网）；网页会话作废；端点不接受旧状态，已有业务照常
#   4 签名器推来恢复之后签发的状态即解除：撤销仍有效；补交备份之后入网的 D；端点补传审计；对照检查点一致
#   5 管理端丢失，用旧备份恢复：签名器停发、拒绝撤销；只有撤销之前的检查点时保持恢复模式（缺最新确认记录）；
#     按最新确认记录核对后解除；端点接受跳过余量的新一版且不隔离；撤销没有复活；已有授权与本机拒绝照旧
#   6 并发与回退（T13）：同时批准同一入网申请；并发发布策略；重放老状态包
#   6a 网关与签发端同时丢失（M3-A 第十九批）：两边都用第 1 步的旧备份，按 ADR 0020 第 9 条的顺序恢复——
#     恢复网关（恢复模式）→ qiao-admin reconcile --no-gateway --evidence latest.json → 起签名器、网关解除 → redeliver；
#     只有旧检查点时保持恢复模式；撤销没有复活；备份之后入网的 D、E 补交；端点不隔离，已有授权与本机拒绝照旧
#   6b 恢复模式期间端点的证明到期（M3-A 第十九批）：证明寿命改为 30 秒，网关恢复后签名器一直不起；
#     截止前业务照常，到截止各端停止业务；签名器起来、网关解除恢复模式后业务自动恢复，不用重新批准
#   7 秘密
#
# 用法：test/integration/m2a/restore_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/restore_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
source "$LIB/web.sh"
NSOF[d]="$C"; NSOF[e]="$A"

gwdb() { python3 -c 'import sqlite3,sys
for r in sqlite3.connect(sys.argv[1]).execute(sys.argv[2], sys.argv[3:]): print(*r)' "$W/g/gateway.db" "$@"; }
heads() { python3 -c 'import sqlite3,sys
for r in sqlite3.connect(sys.argv[1]).execute("select device_id, queue_id, max(batch_seq) from audit_batches group by device_id, queue_id order by 1, 2"): print(*r)' "$1"; }
problem() { ctl "$1" rules --json | jget proof_problem; }
rule() { ctl "$1" rules --json | jget "$2"; }               # 节点 字段
wait_proof() { for _ in $(seq 150); do [ "$(rule "$1" proof_valid_until)" != 0 ] && [ -z "$(problem "$1")" ] && return 0; sleep 0.2; done; return 1; }
wait_eq() { for _ in $(seq $(( $3 * 5 ))); do [ "$(eval "$1")" = "$2" ] && return 0; sleep 0.2; done; return 1; }  # 命令 期望 最长秒
st() { ctl "$1" peers --json | python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d.get(k, "") if isinstance(d, dict) else ""
print(d)' "$2"; }                                             # 节点 字段：本机服务的完整状态（没有这一项时为空）
unsent() { st "$1" audit.unsent; }
blocked() { [ "$(rc send "$1" "$2" "$3" probe 1)" != 0 ]; }  # 节点 目的 端口
newest_cp() { ls -t "$W/cp"/checkpoint-*.json 2>/dev/null | head -1; }
wait_cp_after() { # 时刻（秒）：等一份在它之后写的检查点 → 打印路径
  for _ in $(seq 100); do
    local f; f="$(newest_cp)"
    [ -n "$f" ] && [ "$(stat -c %Y "$f")" -gt "$1" ] && { echo "$f"; return 0; }
    sleep 0.2
  done
  return 1
}
start_d() {
  ip netns exec "$C" "$BIN/qiaod" --dir "$W/d" --unlock-file "$W/unlock" --listen "$CIP:4242" --sync-interval "$SYNC_INTERVAL" --probe-interval 1s --socket "$SOCKS/d.sock" 2>>"$W/d.qiaod.log" >/dev/null &
  QPID[d]=$!; PIDS+=(${QPID[d]})
  for _ in $(seq 50); do in_ns "$C" ip link show qiao0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
}
signer_exited() { for _ in $(seq 75); do kill -0 "$SIGPID" 2>/dev/null || return 0; sleep 0.2; done; return 1; }

say "== 0 搭建：建网、网关、三台设备、状态签名器（检查点每 4 秒，写在独立目录）、网站"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
SIGNER_ARGS=(--interval 3s --checkpoint-dir "$W/cp" --checkpoint-every 4s); start_signer
web_setup
stop_gw; start_gw; web_wait
[ "$(login adm admin@corp.test)" = "303 $URL/overview" ] || bad "管理员登录网站"
wait_proof a && wait_proof b && wait_proof c || bad "三台设备没有都拿到状态证明"
for p in 9000 9300; do ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" $p & PIDS+=($!); done
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 9100 & PIDS+=($!)
grant a b 9000 >/dev/null && send a "${VIP[b]}" 9000 x >/dev/null && ok "A→B tcp/9000 已批准并连通" || bad "A→B 没有连通"
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"

say "== 1 加密备份"
T1=$(date +%s)
wait_cp_after "$T1" >/dev/null || bad "签名器没有写检查点"
cp "$(newest_cp)" "$W/cp-old.json"   # 撤销 C 之前的一份检查点：第 5 步用来演示“只有旧安全快照”
"${GW[@]}" backup "${GD[@]}" --out "$W/gw.bak" >"$OUT/restore-gw-backup.txt" && ok "qiao-gateway backup 写出加密备份（$(sed -n 's/^  文件 *//p' "$OUT/restore-gw-backup.txt" | wc -w) 个文件，网关在运行）" || bad "网关备份失败：$(cat "$OUT/restore-gw-backup.txt")"
"${ADM[@]}" backup "${AF[@]}" --out "$W/adm.bak" >"$OUT/restore-adm-backup.txt" && ok "qiao-admin backup 写出加密备份（签名器在运行）" || bad "管理端备份失败：$(cat "$OUT/restore-adm-backup.txt")"
[ "$(stat -c %a "$W/gw.bak")" = 600 ] && [ "$(stat -c %a "$W/adm.bak")" = 600 ] && ok "备份文件仅属主可读（0600）" || bad "备份文件权限 $(stat -c %a "$W/gw.bak") $(stat -c %a "$W/adm.bak")"
UNLOCK="$(cat "$W/unlock")"
leak=""
for f in "$W/gw.bak" "$W/adm.bak"; do
  grep -qaF "$UNLOCK" "$f" && leak+=" 解锁秘密"
  grep -qaF "$SMTP_PW" "$f" && leak+=" SMTP 口令"
  grep -qa "PRIVATE KEY" "$f" && leak+=" 私钥"
  grep -qa "SQLite format 3" "$f" && leak+=" 明文数据库"
  grep -qa "admin@corp.test" "$f" && leak+=" 账号邮箱"
done
[ -z "$leak" ] && ok "备份里找不到解锁秘密、SMTP 口令、私钥、明文数据库与账号邮箱" || bad "备份里有明文：$leak"
printf 'wrong-%s' "$(head -c 9 /dev/urandom | base64)" >"$W/wrong"; chmod 600 "$W/wrong"
R="$(rc "${GW[@]}" restore --dir "$W/g-try" --from "$W/gw.bak" --secret-file "$W/wrong")"
[ "$R" != 0 ] && [ -z "$(ls -A "$W/g-try" 2>/dev/null)" ] && ok "错误的秘密打不开网关备份，目标目录里什么也没留下：$(tail -1 "$W/last.out")" || bad "错误的秘密打开了网关备份（退出码 $R）"
R="$(rc "${ADM[@]}" restore --dir "$W/s-try" --unlock-file "$W/wrong" --from "$W/adm.bak")"
[ "$R" != 0 ] && [ -z "$(ls -A "$W/s-try" 2>/dev/null)" ] && ok "错误的秘密打不开管理端备份：$(tail -1 "$W/last.out")" || bad "错误的秘密打开了管理端备份（退出码 $R）"
for at in 40 -200; do
  python3 - "$W/gw.bak" "$W/gw-bad.bak" "$at" <<'PY'
import sys
d = bytearray(open(sys.argv[1], 'rb').read()); i = int(sys.argv[3]); d[i] ^= 1
open(sys.argv[2], 'wb').write(d)
PY
  where_="$([ "$at" = 40 ] && echo 头部 || echo 正文末块)"
  R="$(rc "${GW[@]}" restore --dir "$W/g-try" --from "$W/gw-bad.bak" --unlock-file "$W/unlock")"
  [ "$R" != 0 ] && [ -z "$(ls -A "$W/g-try" 2>/dev/null)" ] && ok "改动一个字节（$where_）的备份被拒绝：$(tail -1 "$W/last.out")" || bad "改动过（$where_）的备份被接受（退出码 $R）"
  rm -f "$W/gw-bad.bak"
done
ls -a "$W" | grep -q '\.restoring-' && bad "失败的恢复留下了临时目录" || ok "失败的恢复不留下临时目录"

say "== 2 备份之后：撤销、入网、授权、本机拒绝与审计"
"${ADM[@]}" revoke "${AF[@]}" --device "${DEV[c]}" >/dev/null && ok "管理端撤销 C（${DEV[c]}）" || bad "撤销 C 失败"
wait_eq "gwdb \"select state from enrollments where name = 'node-c'\"" revoked 30 && ok "撤销送达网关" || bad "网关没有标记撤销"
stop_qiaod c
enroll d node-d; start_d
wait_proof d || bad "D 没有拿到状态证明"
grant d b 9000 >/dev/null && send d "${VIP[b]}" 9000 x >/dev/null && ok "备份之后入网的 D：D→B tcp/9000 已批准并连通" || bad "D→B 没有连通"
grant b a 9100 >/dev/null && send b "${VIP[a]}" 9100 x >/dev/null && ok "备份之后的新授权：B→A tcp/9100 已批准并连通" || bad "B→A 没有连通"
IDDENY="$(request a "${DEV[b]}" 9300)"
wait_row b in "$IDDENY" state pending 15 && ctl b deny --id "$IDDENY" >/dev/null && wait_row a out "$IDDENY" state denied 15 \
  && blocked a "${VIP[b]}" 9300 && ok "B 在本机拒绝 A→B tcp/9300（B 上有服务在听，仍不通）" || bad "本机拒绝没有生效：$(row a out "$IDDENY" state)"
for n in a b d; do wait_eq "unsent $n" 0 30 || bad "$n 的审计没有传完：$(unsent $n) 批"; done
T2=$(date +%s)
CPNEW="$(wait_cp_after "$T2")" && cp "$CPNEW" "$W/cp-new.json" && ok "签名器在这些变化之后写了检查点（$(basename "$CPNEW")）" || bad "没有新的检查点"
[ -s "$W/cp/latest.json" ] && [ "$(stat -c %a "$W/cp/latest.json")" = 600 ] && ok "最新提交记录 latest.json 随每次提交更新（0600）" || bad "没有 latest.json"
heads "$W/g/gateway.db" >"$W/heads-before.txt"

say "== 3 网关丢失，从备份恢复到空目录"
SEQ_A="$(st a proof_sequence)"; POL_A="$(rule a policy_version)"
stop_signer; stop_gw
mv "$W/g" "$W/g.lost"
"${GW[@]}" restore "${GD[@]}" --from "$W/gw.bak" >"$OUT/restore-gw.txt" && ok "qiao-gateway restore 恢复到空目录" || bad "网关恢复失败：$(cat "$OUT/restore-gw.txt")"
grep -q "独立恢复凭据" "$OUT/restore-gw.txt" && ok "恢复时作废：$(sed -n 's/^  已作废 *//p' "$OUT/restore-gw.txt")" || bad "恢复输出没有列出作废项"
[ "$(gwdb 'select active from recovery')" = 1 ] && ok "网关处于恢复模式" || bad "网关没有进入恢复模式"
heads "$W/g/gateway.db" >"$W/heads-restored.txt"
LOST="$(diff "$W/heads-before.txt" "$W/heads-restored.txt" | grep -c '^<' || true)"
note "恢复出来的网关落后：${LOST} 条审计链的链头不同（备份之后上传的批次不在里面）；D 的登记也不在：$(gwdb "select count(*) from enrollments where name = 'node-d'") 条"
start_gw; web_wait
W0="$(where adm /overview)"
case "$W0" in *"/login"*) ok "恢复之前的网页会话已作废（再访问总览被带到登录页）";; *) bad "旧会话仍可用：$W0";; esac
[ "$(login adm admin@corp.test)" = "303 $URL/overview" ] && ok "重新登录" || bad "恢复后不能登录"
page adm /overview >"$W/page.html"
grep -q "网关处于恢复模式" "$W/page.html" && ok "总览页显示恢复模式横幅" || bad "总览页没有恢复模式横幅"
in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/e0.invite" >/dev/null
R="$(rc in_ns "$A" "$BIN/qiao-install" client --dir "$W/e0" --unlock-file "$W/unlock" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$W/e0.invite" --name node-e0)"
[ "$R" != 0 ] && [ "$R" != 3 ] && grep -q "恢复模式" "$W/last.out" && ok "恢复模式期间拒绝入网：$(grep -m1 恢复模式 "$W/last.out")" || bad "恢复模式期间入网没有被拒（退出码 $R）：$(tail -1 "$W/last.out")"
sleep 8   # 端点同步两轮以上
[ "$(st a proof_sequence)" -ge "$SEQ_A" ] && [ "$(rule a policy_version)" = "$POL_A" ] && [ -n "$(st a last_sync_error)" ] && ok "A 不改动本机状态，提交序号仍是 $(st a proof_sequence)、策略版本不变；本机记下：$(st a last_sync_error)" || bad "A 回退了：序号 $(st a proof_sequence) 策略 $(rule a policy_version)"
send a "${VIP[b]}" 9000 x >/dev/null && send b "${VIP[a]}" 9100 x >/dev/null && ok "恢复模式期间已有的业务照常：A→B 9000、B→A 9100（端点按本机已接受的状态执行，对端没有清空）" || bad "恢复模式期间已有业务断了"

say "== 4 签名器推来新状态即解除；补交、补传与核对"
start_signer
wait_eq "gwdb 'select active from recovery'" 0 30 && ok "签名器推来恢复之后签发的状态，网关解除恢复模式" || bad "网关没有解除恢复模式"
[ "$(gwdb "select state from enrollments where name = 'node-c'")" = revoked ] && ok "备份里 C 还是已签发，推送后按撤销名单标为 revoked：撤销没有复活" || bad "C 的登记：$(gwdb "select state from enrollments where name = 'node-c'")"
page adm /overview >"$W/page.html"
! grep -q "网关处于恢复模式" "$W/page.html" && ok "总览页的恢复模式横幅消失" || bad "横幅仍在"
[ -n "$(st d last_sync_error)" ] && ok "补交之前网关不认识 D，D 的同步被拒：$(st d last_sync_error)" || bad "补交之前 D 的同步没有出错"
"${ADM[@]}" redeliver "${AF[@]}" >"$OUT/restore-redeliver.txt" 2>&1 && grep -q "✓ ${DEV[d]}" "$OUT/restore-redeliver.txt" && ok "qiao-admin redeliver 把备份之后入网的 D 补交给网关：$(grep "✓ ${DEV[d]}" "$OUT/restore-redeliver.txt" | sed 's/^✓ [^：]*：//')" || bad "补交失败：$(cat "$OUT/restore-redeliver.txt")"
"${ADM[@]}" redeliver "${AF[@]}" >"$W/redeliver2.txt" 2>&1 && grep -q "没有要补交" "$W/redeliver2.txt" && ok "再运行一次：网关的登记与签发端一致" || bad "第二次补交：$(cat "$W/redeliver2.txt")"
wait_eq "st d last_sync_error" "" 30 && wait_send d "${VIP[b]}" 9000 40 >/dev/null && ok "补交后 D 同步恢复，D→B 连通：授权沿用 D、B 两端本机的记录" || bad "D 没有恢复：$(st d last_sync_error)"
for n in a b d; do wait_eq "unsent $n" 0 30 || bad "$n 的审计没有补传完"; done
for _ in $(seq 50); do heads "$W/g/gateway.db" >"$W/heads-after.txt"; [ -z "$(comm -23 "$W/heads-before.txt" "$W/heads-after.txt")" ] && break; sleep 0.2; done
[ -z "$(comm -23 "$W/heads-before.txt" "$W/heads-after.txt")" ] && ok "端点按网关告知的链头补传，丢失前的 ${LOST} 条链头都回到网关" || bad "仍缺：$(comm -23 "$W/heads-before.txt" "$W/heads-after.txt" | tr '\n' ' ')"
R="$(rc "${GW[@]}" checkpoint-check --dir "$W/g" --file "$W/cp-new.json")"
cp "$W/last.out" "$OUT/restore-checkpoint-check.txt"
[ "$R" = 0 ] && ok "qiao-gateway checkpoint-check 对照丢失之前的最新检查点：$(tail -1 "$OUT/restore-checkpoint-check.txt")" || bad "检查点核对不一致：$(cat "$OUT/restore-checkpoint-check.txt")"

say "== 5 管理端丢失，用旧备份恢复"
SEQ_A="$(st a proof_sequence)"; POL_A="$(rule a policy_version)"
stop_signer
mv "$W/s" "$W/s.lost"
"${ADM[@]}" restore "${AF[@]}" --from "$W/adm.bak" >"$OUT/restore-adm.txt" && ok "qiao-admin restore 用撤销 C 之前的备份恢复，进入恢复模式" || bad "管理端恢复失败：$(cat "$OUT/restore-adm.txt")"
start_signer
signer_exited && grep -q "恢复模式" <(tail -3 "$W/signer.log") && ok "状态签名器拒绝签发并退出：$(grep 停止签发 "$W/signer.log" | tail -1 | sed 's/.*error="\(.*\)"$/\1/')" || bad "恢复模式下签名器仍在运行"
R="$(rc "${ADM[@]}" revoke "${AF[@]}" --device "${DEV[c]}")"
[ "$R" != 0 ] && grep -q "恢复模式" "$W/last.out" && ok "恢复模式下拒绝撤销（以及签署、批准、发布）" || bad "恢复模式下撤销没有被拒（退出码 $R）"
ctl a export-state --out "$W/ev-a.json" >"$OUT/restore-export-a.txt" && ok "qiaoctl export-state 从 A 导出本机所见：$(head -1 "$OUT/restore-export-a.txt")" || bad "A 导出失败"
R="$(rc "${ADM[@]}" reconcile "${AF[@]}" --no-gateway --evidence "$W/cp-old.json")"
cp "$W/last.out" "$OUT/restore-reconcile-old.txt"
[ "$R" != 0 ] && grep -q "缺少最新确认记录" "$OUT/restore-reconcile-old.txt" && ok "只有撤销之前的检查点（旧安全快照）时保持恢复模式：缺少独立的最新确认记录（T10）" || bad "只凭旧检查点就解除了恢复模式（退出码 $R）"
R="$(rc "${ADM[@]}" reconcile "${AF[@]}" --evidence "$W/cp/latest.json" --evidence "$W/ev-a.json")"
cp "$W/last.out" "$OUT/restore-reconcile.txt"
[ "$R" = 0 ] && grep -q "已解除恢复模式" "$OUT/restore-reconcile.txt" && ok "qiao-admin reconcile 按网关当前状态、latest.json 与 A 的导出核对后解除" || bad "核对失败：$(cat "$OUT/restore-reconcile.txt")"
grep -q "最新确认记录" "$OUT/restore-reconcile.txt" && note "$(grep "^登记簿" "$OUT/restore-reconcile.txt")；$(grep "^新的一版" "$OUT/restore-reconcile.txt")"
"${ADM[@]}" devices "${AF[@]}" >"$OUT/restore-devices.txt"
grep "${DEV[c]}" "$OUT/restore-devices.txt" | grep -q revoked && grep -q "${DEV[d]}" "$OUT/restore-devices.txt" && ok "登记簿：C 为已撤销，备份之后入网的 D 补登" || bad "登记簿不对：$(cat "$OUT/restore-devices.txt")"
SIGLINES="$(wc -l <"$W/signer.log")"
start_signer
for n in a b d; do wait_eq "[ \$(rule $n policy_version) -ge $(( POL_A + 100 )) ] && echo y" y 30 || bad "$n 没有接受新的一版"; done
[ "$(rule a policy_version)" -ge $(( POL_A + 100 )) ] && ok "端点接受新的一版：策略 ${POL_A} → $(rule a policy_version)，提交序号 ${SEQ_A} → $(st a proof_sequence)（跳过余量 100）" || bad "A 的策略版本 $(rule a policy_version)"
[ -z "$(problem a)$(problem b)$(problem d)" ] && ok "A、B、D 都没有报告分叉或隔离" || bad "有端点报告问题：A $(problem a) B $(problem b) D $(problem d)"
kill -0 "$SIGPID" 2>/dev/null && ! tail -n +$(( SIGLINES + 1 )) "$W/signer.log" | grep -q "停止签发\|WARN" && ok "状态签名器照常运行，没有报回退或分叉" || bad "签名器又停了：$(tail -2 "$W/signer.log")"
[ "$(gwdb "select state from enrollments where name = 'node-c'")" = revoked ] && ! ctl b peers --json | grep -q "\"${VIP[c]}\"" && ok "撤销没有复活：网关仍为 revoked，B 看不到 C" || bad "C 复活了"
send a "${VIP[b]}" 9000 x >/dev/null && send b "${VIP[a]}" 9100 x >/dev/null && send d "${VIP[b]}" 9000 x >/dev/null && ok "已有授权照常：A→B 9000、B→A 9100、D→B 9000（授权世代沿用）" || bad "已有授权失效"
[ "$(row b in "$IDDENY" state)" = denied ] && blocked a "${VIP[b]}" 9300 && ok "本机拒绝没有丢：A→B 9300 仍为 denied 且不通" || bad "本机拒绝丢了：$(row b in "$IDDENY" state)"

say "== 6 并发与回退（T13）"
in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/e.invite" >/dev/null
INST_E=(in_ns "$A" "$BIN/qiao-install" client --dir "$W/e" --unlock-file "$W/unlock")
[ "$(rc "${INST_E[@]}" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$W/e.invite" --name node-e)" = 3 ] || bad "E 提交申请：$(tail -1 "$W/last.out")"
ST="$(ctl e status --json || true)"; EID="$(echo "$ST" | jget enrollment_id)"; EFP="$(echo "$ST" | jget fingerprint)"
for i in 1 2; do ( set +e; "${ADM[@]}" approve "${AF[@]}" --id "$EID" --fingerprint "$EFP" >"$W/approve$i.out" 2>&1; echo $? >"$W/approve$i.rc" ) & done
wait_n=0; while [ ! -s "$W/approve1.rc" ] || [ ! -s "$W/approve2.rc" ]; do sleep 0.2; wait_n=$((wait_n + 1)); [ $wait_n -gt 300 ] && break; done
R1="$(cat "$W/approve1.rc")"; R2="$(cat "$W/approve2.rc")"
cat "$W/approve1.out" "$W/approve2.out" >"$OUT/restore-concurrent-approve.txt"
IDS="$({ grep -ho '"device_id":"[^"]*"' "$W/approve1.out" "$W/approve2.out" || true; } | sort -u | wc -l)"
[ "$R1" = 0 ] || [ "$R2" = 0 ] || bad "两次批准都失败：$(cat "$OUT/restore-concurrent-approve.txt")"
LOSER="$(cat "$W/approve1.out" "$W/approve2.out" | { grep -v device_id || true; } | tail -1)"
[ "$IDS" = 1 ] && ok "同时批准同一申请：退出码 $R1 / $R2，只产生一个设备编号；$([ -n "$LOSER" ] && echo "另一方：$LOSER" || echo "两方拿到同一结果（按授权公钥幂等）")" || bad "产生了 $IDS 个设备编号"
"${ADM[@]}" devices "${AF[@]}" >"$W/devices-e.txt"
[ "$(rc "${INST_E[@]}")" = 0 ] && EDEV="$(ctl e status --json | jget device_id)" && [ "$(grep -c "$EDEV" "$W/devices-e.txt")" = 1 ] \
  && [ "$(gwdb "select count(*) from enrollments where name = 'node-e' and state = 'issued'")" = 1 ] \
  && ok "E 领到身份：登记簿与网关各一条，地址 $(ctl e status --json | jget virtual_ip) 只分配一次" || bad "E 的登记不唯一：$(grep -c "${EDEV:-x}" "$W/devices-e.txt") / $(gwdb "select count(*) from enrollments where name = 'node-e'")"

cat >"$W/p1.json" <<'JSON'
{"rules":[{"src":"*","dst":"*","proto":"any","port":"*"}]}
JSON
cat >"$W/p2.json" <<JSON
{"rules":[{"src":"*","dst":"*","proto":"any","port":"*"},{"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9400,"max":"1h"}]}
JSON
POL0="$(rule a policy_version)"
for i in 1 2; do ( set +e; "${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/p$i.json" >"$W/publish$i.out" 2>&1; echo $? >"$W/publish$i.rc" ) & done
wait_n=0; while [ ! -s "$W/publish1.rc" ] || [ ! -s "$W/publish2.rc" ]; do sleep 0.2; wait_n=$((wait_n + 1)); [ $wait_n -gt 300 ] && break; done
cat "$W/publish1.out" "$W/publish2.out" >"$OUT/restore-concurrent-publish.txt"
"${ADM[@]}" policy "${AF[@]}" >"$W/policy-show.txt" 2>&1 || true
FINAL="$(sed -n 's/^策略第 \([0-9]*\) 版.*/\1/p' "$W/policy-show.txt")"
note "并发发布两份策略：退出码 $(cat "$W/publish1.rc") / $(cat "$W/publish2.rc")；签发端最终第 ${FINAL:-?} 版（之前 ${POL0}）"
[ -n "$FINAL" ] && [ "$FINAL" -gt "$POL0" ] && ok "并发发布有明确结果：签发端按顺序提交，最终第 $FINAL 版" || bad "签发端的策略版本：$(cat "$W/policy-show.txt")"
for n in a b d; do wait_eq "rule $n policy_version" "$FINAL" 30 || bad "$n 停在第 $(rule $n policy_version) 版"; done
[ "$(rule a policy_version)" = "$FINAL" ] && [ "$(rule b policy_version)" = "$FINAL" ] && [ -z "$(problem a)$(problem b)$(problem d)" ] && ok "各端收敛到第 $FINAL 版，无分叉、无隔离" || bad "各端没有收敛"
send a "${VIP[b]}" 9000 x >/dev/null && [ "$(row b in "$IDDENY" state)" = denied ] && ok "并发发布之后已有授权照常、本机拒绝仍在" || bad "并发发布之后授权或本机拒绝变了"

python3 - "$W/cp-old.json" "$W/replay.json" <<'PY'
import json, sys
f = json.load(open(sys.argv[1]))
json.dump({k: f[k] for k in ("proof", "policy", "membership", "revocation")}, open(sys.argv[2], "w"))
PY
CODE="$(in_ns "$S" python3 "$LIB/ctlpost.py" "https://$GIP:8443/v1/state" @"$W/replay.json" "$W/replay.out")"   # 控制通路只收混合组，curl 不行（ADR 0023）
POLB="$(rule b policy_version)"
[ "$CODE" = 409 ] && grep -q rollback "$W/replay.out" && ok "重放撤销之前的老状态包：网关以 409 rollback 拒收" || bad "重放老状态包：$CODE $(cat "$W/replay.out")"
sleep 4
[ "$(rule b policy_version)" = "$POLB" ] && [ "$(gwdb "select state from enrollments where name = 'node-c'")" = revoked ] && ok "重放之后各端版本不变，C 仍为已撤销" || bad "重放影响了状态"

say "== 6a 网关与签发端同时丢失：按 ADR 0020 第 9 条的顺序恢复（两边都用第 1 步的旧备份）"
for n in a b d; do wait_eq "unsent $n" 0 30 || bad "$n 的审计没有传完：$(unsent $n) 批"; done
T6=$(date +%s)
CPBOTH="$(wait_cp_after "$T6")" && cp "$CPBOTH" "$W/cp-both.json" || bad "丢失之前没有等到新的检查点"
heads "$W/g/gateway.db" >"$W/heads-before2.txt"
SEQ_A="$(st a proof_sequence)"; POL_A="$(rule a policy_version)"
stop_signer; stop_gw
mv "$W/g" "$W/g.lost2"; mv "$W/s" "$W/s.lost2"
note "丢失之前：A 的提交序号 ${SEQ_A}、策略第 ${POL_A} 版；网关目录与管理端目录都移走，只剩两份旧备份、独立目录里的检查点与 latest.json、各端点本机状态"
# 第 9 条之 1：恢复网关
"${GW[@]}" restore "${GD[@]}" --from "$W/gw.bak" >"$OUT/restore-both-gw.txt" && [ "$(gwdb 'select active from recovery')" = 1 ] && ok "（1）qiao-gateway restore：网关从旧备份恢复到空目录，处于恢复模式" || bad "网关恢复失败：$(cat "$OUT/restore-both-gw.txt")"
[ "$(gwdb "select state from enrollments where name = 'node-c'")" != revoked ] && [ "$(gwdb "select count(*) from enrollments where name in ('node-d', 'node-e')")" = 0 ] \
  && note "恢复出来的网关库是撤销之前的：C 的登记为 $(gwdb "select state from enrollments where name = 'node-c'")，没有 D、E" || bad "旧备份里的网关库不是预期的样子"
start_gw; web_wait
"${ADM[@]}" restore "${AF[@]}" --from "$W/adm.bak" >"$OUT/restore-both-adm.txt" && ok "qiao-admin restore：管理端从旧备份恢复到空目录，进入恢复模式" || bad "管理端恢复失败：$(cat "$OUT/restore-both-adm.txt")"
start_signer
signer_exited && grep -q "恢复模式" <(tail -3 "$W/signer.log") && [ "$(gwdb 'select active from recovery')" = 1 ] && ok "核对之前起签名器：拒绝签发并退出，网关仍在恢复模式（旧登记簿签不出东西）" || bad "核对之前签名器没有停下，或网关已解除恢复模式"
sleep 7   # 端点同步两轮以上
[ "$(st a proof_sequence)" -ge "$SEQ_A" ] && [ "$(rule a policy_version)" = "$POL_A" ] && [ -n "$(st a last_sync_error)" ] && [ -z "$(problem a)$(problem b)$(problem d)" ] \
  && send a "${VIP[b]}" 9000 x >/dev/null && send b "${VIP[a]}" 9100 x >/dev/null && send d "${VIP[b]}" 9000 x >/dev/null \
  && ok "两边都没恢复好的这段时间：端点不改动本机状态（A 仍是序号 $(st a proof_sequence)、第 ${POL_A} 版），已有业务照常（A→B、B→A、D→B）" || bad "同时丢失期间端点状态或业务变了：序号 $(st a proof_sequence) 策略 $(rule a policy_version) 问题 $(problem a)"
! ctl b peers --json | grep -q "\"${VIP[c]}\"" && ok "恢复模式中的网关不给对端表：B 仍看不到已撤销的 C" || bad "B 又看到了 C"
# 第 9 条之 2：只凭 --evidence 核对
R="$(rc "${ADM[@]}" reconcile "${AF[@]}" --no-gateway --evidence "$W/cp-old.json")"
cp "$W/last.out" "$OUT/restore-both-reconcile-old.txt"
[ "$R" != 0 ] && grep -q "缺少最新确认记录" "$OUT/restore-both-reconcile-old.txt" && ok "--no-gateway 只给撤销之前的检查点：保持恢复模式（缺少最新确认记录）" || bad "只凭旧检查点就解除了恢复模式（退出码 $R）"
R="$(rc "${ADM[@]}" reconcile "${AF[@]}" --no-gateway --evidence "$W/cp/latest.json")"
cp "$W/last.out" "$OUT/restore-both-reconcile.txt"
[ "$R" = 0 ] && grep -q "已解除恢复模式" "$OUT/restore-both-reconcile.txt" && ! grep -q "网关" <(grep "证据" "$OUT/restore-both-reconcile.txt") && ok "（2）qiao-admin reconcile --no-gateway --evidence latest.json：不向网关取证据，只凭最新提交记录核对后解除" || bad "核对失败（退出码 $R）：$(cat "$OUT/restore-both-reconcile.txt")"
note "$(grep "^基准" "$OUT/restore-both-reconcile.txt" || true)；$(grep "^登记簿" "$OUT/restore-both-reconcile.txt" || true)；$(grep "^新的一版" "$OUT/restore-both-reconcile.txt" || true)"
"${ADM[@]}" devices "${AF[@]}" >"$OUT/restore-both-devices.txt"
grep "${DEV[c]}" "$OUT/restore-both-devices.txt" | grep -q revoked && grep -q "${DEV[d]}" "$OUT/restore-both-devices.txt" && grep -q "$EDEV" "$OUT/restore-both-devices.txt" && ok "登记簿按 latest.json 重建：C 为已撤销，备份之后入网的 D、E 补登" || bad "登记簿不对：$(cat "$OUT/restore-both-devices.txt")"
[ "$(gwdb 'select active from recovery')" = 1 ] && ok "核对只动管理端：网关此时仍在恢复模式" || bad "网关在签名器推送之前就解除了恢复模式"
# 第 9 条之 3：起签名器
SIGLINES="$(wc -l <"$W/signer.log")"
T0=$(ms); start_signer
wait_eq "gwdb 'select active from recovery'" 0 30 && ok "（3）起签名器：推来新的一版，网关解除恢复模式（$(( $(ms) - T0 )) 毫秒）" || bad "网关没有解除恢复模式：$(tail -2 "$W/signer.log")"
[ "$(gwdb "select state from enrollments where name = 'node-c'")" = revoked ] && ok "网关按撤销名单把 C 标为 revoked：两边都从撤销之前的备份恢复，撤销没有复活" || bad "C 的登记：$(gwdb "select state from enrollments where name = 'node-c'")"
for n in a b; do wait_eq "[ \$(rule $n policy_version) -ge $(( POL_A + 100 )) ] && echo y" y 30 || bad "$n 没有接受新的一版"; done
[ "$(rule a policy_version)" -ge $(( POL_A + 100 )) ] && ok "A、B 接受新的一版：策略 ${POL_A} → $(rule a policy_version)，提交序号 ${SEQ_A} → $(st a proof_sequence)" || bad "A 的策略版本 $(rule a policy_version)"
[ -n "$(st d last_sync_error)" ] && ok "补交之前网关不认识 D，D 的同步被拒：$(st d last_sync_error)" || bad "补交之前 D 的同步没有出错"
# 第 9 条之 4：补交
"${ADM[@]}" redeliver "${AF[@]}" >"$OUT/restore-both-redeliver.txt" 2>&1 && grep -q "✓ ${DEV[d]}" "$OUT/restore-both-redeliver.txt" && grep -q "✓ $EDEV" "$OUT/restore-both-redeliver.txt" && ok "（4）qiao-admin redeliver：把 D、E 补交给网关" || bad "补交失败：$(cat "$OUT/restore-both-redeliver.txt")"
"${ADM[@]}" redeliver "${AF[@]}" >"$W/redeliver3.txt" 2>&1 && grep -q "没有要补交" "$W/redeliver3.txt" && ok "再运行一次：网关的登记与签发端一致" || bad "第二次补交：$(cat "$W/redeliver3.txt")"
wait_eq "st d last_sync_error" "" 30 && wait_eq "[ \$(rule d policy_version) -ge $(( POL_A + 100 )) ] && echo y" y 30 && wait_send d "${VIP[b]}" 9000 40 >/dev/null && ok "补交后 D 同步恢复并接受新的一版，D→B 连通" || bad "D 没有恢复：$(st d last_sync_error)"
[ -z "$(problem a)$(problem b)$(problem d)" ] && ok "A、B、D 都没有报告分叉或隔离" || bad "有端点报告问题：A $(problem a) B $(problem b) D $(problem d)"
kill -0 "$SIGPID" 2>/dev/null && ! tail -n +$(( SIGLINES + 1 )) "$W/signer.log" | grep -q "停止签发\|WARN" && ok "状态签名器照常运行，没有报回退或分叉" || bad "签名器又停了：$(tail -2 "$W/signer.log")"
! ctl b peers --json | grep -q "\"${VIP[c]}\"" && ok "B 仍看不到 C" || bad "C 复活了"
send a "${VIP[b]}" 9000 x >/dev/null && send b "${VIP[a]}" 9100 x >/dev/null && ok "已有授权照常：A→B 9000、B→A 9100（没有重新批准）" || bad "已有授权失效"
[ "$(row b in "$IDDENY" state)" = denied ] && blocked a "${VIP[b]}" 9300 && ok "本机拒绝没有丢：A→B 9300 仍为 denied 且不通" || bad "本机拒绝丢了：$(row b in "$IDDENY" state)"
for n in a b d; do wait_eq "unsent $n" 0 30 || bad "$n 的审计没有补传完"; done
for _ in $(seq 50); do heads "$W/g/gateway.db" >"$W/heads-after2.txt"; [ -z "$(comm -23 "$W/heads-before2.txt" "$W/heads-after2.txt")" ] && break; sleep 0.2; done
[ -z "$(comm -23 "$W/heads-before2.txt" "$W/heads-after2.txt")" ] && ok "端点补传：丢失前网关上的 $(wc -l <"$W/heads-before2.txt") 条审计链头都回到网关" || bad "仍缺：$(comm -23 "$W/heads-before2.txt" "$W/heads-after2.txt" | tr '\n' ' ')"
R="$(rc "${GW[@]}" checkpoint-check --dir "$W/g" --file "$W/cp-both.json")"
cp "$W/last.out" "$OUT/restore-both-checkpoint-check.txt"
[ "$R" = 0 ] && ok "qiao-gateway checkpoint-check 对照丢失之前的最新检查点：$(tail -1 "$OUT/restore-both-checkpoint-check.txt")" || bad "检查点核对不一致：$(cat "$OUT/restore-both-checkpoint-check.txt")"

say "== 6b 恢复模式期间端点的证明到期（证明寿命 30 秒；网关恢复后签名器一直不起）"
LIFE=30
left() { echo $(( $(rule "$1" proof_valid_until) - $(date +%s) )); }   # 节点 → 证明还剩几秒
stop_signer
SIGNER_ARGS=(--lifetime "${LIFE}s" --interval 5s --checkpoint-dir "$W/cp" --checkpoint-every 4s); start_signer
for _ in $(seq 150); do [ "$(left a)" -le "$LIFE" ] && [ "$(left b)" -le "$LIFE" ] && [ "$(left d)" -le "$LIFE" ] && break; sleep 0.2; done
[ "$(left a)" -le "$LIFE" ] && [ "$(left b)" -le "$LIFE" ] && ok "签名器改用 ${LIFE} 秒的证明寿命，各端手里的证明都是短寿命的" || bad "各端的证明还是长寿命的：A 剩 $(left a) 秒"
"${GW[@]}" backup "${GD[@]}" --out "$W/gw2.bak" >/dev/null || bad "网关备份失败"
for _ in $(seq 150); do [ "$(left a)" -ge $(( LIFE - 5 )) ] && [ "$(left b)" -ge $(( LIFE - 5 )) ] && break; sleep 0.2; done
stop_signer; stop_gw; T0=$(ms)
mv "$W/g" "$W/g.lost3"
"${GW[@]}" restore "${GD[@]}" --from "$W/gw2.bak" >"$OUT/restore-expire-gw.txt" && [ "$(gwdb 'select active from recovery')" = 1 ] || bad "网关恢复失败：$(cat "$OUT/restore-expire-gw.txt")"
start_gw; web_wait
ENDA="$(rule a proof_valid_until)"; ENDB="$(rule b proof_valid_until)"; ENDD="$(rule d proof_valid_until)"
END="$ENDA"; [ "$ENDB" -lt "$END" ] && END="$ENDB"          # A→B 两端里较早的一个截止
ENDX="$ENDA"; for e in "$ENDB" "$ENDD"; do [ "$e" -gt "$ENDX" ] && ENDX="$e"; done   # 三台里最晚的一个截止
ok "网关从刚做的备份恢复，处于恢复模式；签名器停着。此刻 A 的证明还剩 $(( ENDA - $(date +%s) )) 秒、B $(( ENDB - $(date +%s) )) 秒、D $(( ENDD - $(date +%s) )) 秒"
: >"$W/expire-probe.log"
( while :; do t=$(ms); if send a "${VIP[b]}" 9000 probe 1 >/dev/null 2>&1; then echo "$t ok"; else echo "$t fail"; fi; sleep 0.2; done >>"$W/expire-probe.log" ) & PROBE=$!; PIDS+=($PROBE)
while [ "$(date +%s)" -lt $(( END - 4 )) ]; do sleep 0.5; done
[ -n "$(st a last_sync_error)" ] && [ -z "$(problem a)$(problem b)" ] && send b "${VIP[a]}" 9100 x >/dev/null && send d "${VIP[b]}" 9000 x >/dev/null && tail -n 3 "$W/expire-probe.log" | grep -q " ok" \
  && ok "截止前（还剩约 $(( END - $(date +%s) )) 秒）业务照常：A→B、B→A、D→B；A 本机记下：$(st a last_sync_error)" || bad "截止前业务已断，或 A 没有记下同步错误：$(problem a)"
while [ "$(date +%s)" -lt $(( ENDX + 4 )) ]; do sleep 0.5; done
LASTOK="$(awk '$2=="ok" {t=$1} END {print t+0}' "$W/expire-probe.log")"
D=$(( LASTOK - END * 1000 ))
[ "$D" -le 1500 ] && [ "$(tail -n 1 "$W/expire-probe.log" | cut -d' ' -f2)" = fail ] && ok "到截止 A→B 停止：最后一次连通比 A、B 较早的截止时刻$([ "$D" -lt 0 ] && echo "早 $(( -D ))" || echo "晚 $D") 毫秒（探测每 0.2 秒一次，另加每次约 0.1～1 秒的探测耗时）" || bad "截止后 A→B 仍通：最后一次连通比截止时刻晚 ${D} 毫秒"
blocked b "${VIP[a]}" 9100 && blocked d "${VIP[b]}" 9000 && ok "B→A、D→B 也都停了（三台的证明都已过期）" || bad "证明过期后仍有业务连通"
[ -n "$(problem a)" ] && [ -n "$(problem b)" ] && [ -n "$(problem d)" ] && ok "各端本机显示证明不可用：$(problem a)" || bad "有端点仍显示证明可用：A“$(problem a)” B“$(problem b)” D“$(problem d)”"
ctl a peers >"$OUT/restore-expire-peers-a.txt" 2>&1 || true
ctl a doctor >"$OUT/restore-expire-doctor-a.txt" 2>&1 || true
grep -q "中央状态证明不可用" "$OUT/restore-expire-peers-a.txt" && note "A 的 qiaoctl peers（全文见 restore-expire-peers-a.txt）：$({ grep -E "证明|控制面" "$OUT/restore-expire-peers-a.txt" || true; } | tr '\n' ' ' | trunc 200)" || bad "qiaoctl peers 没有写明证明不可用"
note "A 的 qiaoctl doctor（全文见 restore-expire-doctor-a.txt）：$({ grep -m1 "state-proof" "$OUT/restore-expire-doctor-a.txt" || true; } | tr '\n' ' ' | trunc 200)"
[ "$(gwdb 'select active from recovery')" = 1 ] && ok "网关仍在恢复模式（已 $(( ($(ms) - T0) / 1000 )) 秒，超过证明寿命 ${LIFE} 秒）：没有签名器的推送，谁也解除不了" || bad "网关自己解除了恢复模式"
sleep 5
[ "$(awk '$2=="ok" {t=$1} END {print t+0}' "$W/expire-probe.log")" = "$LASTOK" ] && [ "$(gwdb 'select active from recovery')" = 1 ] && ok "再等 5 秒：一次也没有再连通，网关仍在恢复模式" || bad "证明过期后业务自己恢复了"
T1=$(ms); start_signer
wait_eq "gwdb 'select active from recovery'" 0 30 && ok "签名器起来后网关解除恢复模式（$(( $(ms) - T1 )) 毫秒）" || bad "网关没有解除恢复模式：$(tail -2 "$W/signer.log")"
wait_proof a && wait_proof b && wait_proof d && ok "各端自动取得新证明（签名器起来后 $(( $(ms) - T1 )) 毫秒内）" || bad "各端没有取得新证明：A“$(problem a)” B“$(problem b)” D“$(problem d)”"
for _ in $(seq 150); do tail -n 2 "$W/expire-probe.log" | grep -q " ok" && break; sleep 0.2; done
FIRSTOK="$(awk -v t="$T1" '$1>t && $2=="ok" {print $1; exit}' "$W/expire-probe.log")"
[ -n "$FIRSTOK" ] && ok "A→B 自动恢复：签名器起来后 $(( FIRSTOK - T1 )) 毫秒第一次连通；从停止到恢复共中断 $(( FIRSTOK - LASTOK )) 毫秒（取决于恢复模式拖了多久）" || bad "A→B 没有自动恢复"
kill_tree "$PROBE"
wait_send b "${VIP[a]}" 9100 20 >/dev/null && wait_send d "${VIP[b]}" 9000 20 >/dev/null && ok "B→A、D→B 也自动恢复：授权沿用各端本机的记录，没有重新申请或批准" || bad "B→A 或 D→B 没有恢复"
[ "$(row b in "$IDDENY" state)" = denied ] && blocked a "${VIP[b]}" 9300 && [ "$(gwdb "select state from enrollments where name = 'node-c'")" = revoked ] && ok "恢复之后本机拒绝仍在（A→B 9300 不通），C 仍为已撤销" || bad "恢复之后本机拒绝或撤销变了"
cp "$W/expire-probe.log" "$OUT/restore-expire-probe.txt"

say "== 7 秘密"
grep -qF "$UNLOCK" "$W"/*.log "$OUT"/restore-* "$W/ev-a.json" 2>/dev/null && bad "发现解锁秘密外泄" || ok "服务日志、命令输出与端点导出里没有解锁秘密"
grep -qF "$SMTP_PW" "$W"/*.log "$OUT"/restore-* 2>/dev/null && bad "发现 SMTP 口令外泄" || ok "日志与输出里没有 SMTP 口令"
grep -qiE "PRIVATE KEY" "$W"/*.log "$OUT"/restore-* "$W/ev-a.json" 2>/dev/null && bad "日志、输出或导出里有私钥" || ok "日志、输出与导出里没有私钥"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

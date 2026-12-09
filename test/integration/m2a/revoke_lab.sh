#!/usr/bin/env bash
# M2-A 第一批：撤销与换机（T04、T07、T08 的可模拟部分）。需要 root 与已启动的实验网（make lab-up）。
# S 管理端兼状态签名器，G 网关，A、B、C 端点；D 是在 C 那台机器上重新入网的“替换设备”。全部用编译出的命令操作。
#
# 核对：
#   1 撤销前：A→B、C→B、A→C 各有一条已批准的授权并连通
#   2 撤销消息到不了（签名器停着，网关一直给旧状态）：旧状态最多用到证明到期，之后各端一律拒绝
#   3 撤销送达：成员之间恢复；被撤销的 C 进出都不通，别人看不到它，它自己得知已被撤销
#   4 网关重启：撤销仍然有效
#   5 换机：旧名字不能被新设备占用；新设备是新的编号与地址，不继承旧设备的授权，须重新申请、重新批准
#   6 旧设备拿着原来的身份回来：仍然不通
#
# 用法：test/integration/m2a/revoke_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/revoke_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
NSOF[d]="$C"

blocked() { [ "$(rc send "$1" "$2" "$3" probe 1)" != 0 ]; }                                      # 节点 目的 端口
wait_blocked() { for _ in $(seq $(( $4 * 2 ))); do blocked "$1" "$2" "$3" && return 0; sleep 0.5; done; return 1; }  # … 最长秒
problem() { ctl "$1" rules --json | jget proof_problem; }
wait_proof() { for _ in $(seq 150); do [ "$(ctl "$1" rules --json | jget proof_valid_until)" != 0 ] && [ -z "$(problem "$1")" ] && return 0; sleep 0.2; done; return 1; }
start_d() {
  ip netns exec "$C" "$BIN/qiaod" --dir "$W/d" --unlock-file "$W/unlock" --listen "$CIP:4242" --sync-interval "$SYNC_INTERVAL" --probe-interval 1s --socket "$SOCKS/d.sock" 2>>"$W/d.qiaod.log" >/dev/null &
  QPID[d]=$!; PIDS+=(${QPID[d]})
  for _ in $(seq 50); do in_ns "$C" ip link show qiao0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
}

say "== 0 搭建：建网、网关、三台设备、状态签名器（证明寿命 20 秒）；默认规则"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
SIGNER_ARGS=(--lifetime 20s --interval 5s); start_signer
wait_proof a && wait_proof b && wait_proof c || bad "三台设备没有都拿到状态证明"
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 9000 & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/tcp.py" serve "${VIP[c]}" 8443 & PIDS+=($!)

say "== 1 撤销前"
grant a b 9000 >/dev/null && send a "${VIP[b]}" 9000 x >/dev/null && ok "A→B tcp/9000 已批准并连通" || bad "A→B 没有连通"
IDCB="$(grant c b 9000)" && send c "${VIP[b]}" 9000 x >/dev/null && ok "C→B tcp/9000 已批准并连通" || bad "C→B 没有连通"
grant a c 8443 >/dev/null && send a "${VIP[c]}" 8443 x >/dev/null && ok "A→C tcp/8443 已批准并连通" || bad "A→C 没有连通"

say "== 2 撤销消息到不了：签名器停着，网关一直给旧状态"
stop_signer
"${ADM[@]}" revoke "${AF[@]}" --device "${DEV[c]}" && ok "管理端撤销 C（${DEV[c]}）" || bad "撤销命令失败"
"${ADM[@]}" devices "${AF[@]}" >"$OUT/admin-devices.txt"
grep "${DEV[c]}" "$OUT/admin-devices.txt" | grep -q revoked && ok "管理端登记为已撤销" || bad "管理端登记：$(grep "${DEV[c]}" "$OUT/admin-devices.txt")"
T0=$(ms)
send c "${VIP[b]}" 9000 x >/dev/null 2>&1 && note "新状态送达之前，各端仍按上一份状态执行（C→B 此刻仍通）；这段时间以证明寿命为上限" || note "C→B 此刻已不通"
wait_blocked c "${VIP[b]}" 9000 40 && ok "旧证明到期后 C→B 不通（撤销后 $(( ($(ms) - T0) / 1000 )) 秒；证明寿命 20 秒）" || bad "旧证明到期后 C→B 仍通"
[ -n "$(problem b)" ] && ok "B 报告状态证明已失效：$(problem b)" || bad "B 没有报告证明失效"
blocked a "${VIP[b]}" 9000 && ok "证明失效期间成员之间也一律拒绝（A→B 不通），不沿用旧状态" || bad "证明失效后 A→B 仍通"

say "== 3 撤销送达"
start_signer
wait_proof a && wait_proof b || bad "A、B 没有拿到新证明"
[ "$(wait_send a "${VIP[b]}" 9000 30)" != -1 ] && ok "新状态送达后成员之间恢复：A→B 连通" || bad "A→B 没有恢复"
blocked c "${VIP[b]}" 9000 && ok "被撤销的 C→B 不通" || bad "被撤销的 C→B 仍通"
blocked a "${VIP[c]}" 8443 && ok "A→被撤销的 C 不通" || bad "A→C 仍通"
[ "$(path a "${VIP[c]}")" = absent ] && [ "$(path b "${VIP[c]}")" = absent ] && ok "A、B 的设备列表里不再有 C" || bad "A、B 仍列出 C：$(path a "${VIP[c]}") $(path b "${VIP[c]}")"
[ "$(row b in "$IDCB" effective)" != true ] && ok "B 上原先给 C 的授权不再生效" || bad "B 上给 C 的授权仍显示生效"
for _ in $(seq 50); do problem c | grep -q "已被撤销" && break; sleep 0.2; done
problem c | grep -q "已被撤销" && ok "C 自己得知：$(problem c)" || bad "C 的状态：$(problem c)"
[ "$(ctl c peers --json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["peers"]))')" = 0 ] && ok "C 拿不到任何对端与成员目录" || bad "C 仍拿到对端"
ctl c status >"$OUT/revoked-status.txt" 2>&1 || true
ctl a peers >"$OUT/peers-a-after.txt"

say "== 4 网关重启"
stop_gw; start_gw
sleep 8
blocked c "${VIP[b]}" 9000 && [ "$(path a "${VIP[c]}")" = absent ] && ok "网关重启后撤销仍然有效：C 不通，也不在 A 的列表里" || bad "网关重启后 C 回来了"
[ "$(wait_send a "${VIP[b]}" 9000 30)" != -1 ] && ok "网关重启后成员之间照常" || bad "网关重启后 A→B 不通"

say "== 5 换机：在 C 那台机器上重新入网"
stop_qiaod c
in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/d.invite" >/dev/null
R="$(rc in_ns "$C" "$BIN/qiao-install" client --dir "$W/d" --unlock-file "$W/unlock" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$W/d.invite" --name node-c)"
cp "$W/last.out" "$OUT/replace-same-name.txt"
[ "$R" != 3 ] && [ "$R" != 0 ] && ok "新设备不能占用被撤销设备的名字（退出码 $R）" || bad "新设备用旧名字提交成功了"
rm -rf "$W/d" "$W/d.invite"
enroll d
[ -n "${DEV[d]:-}" ] && [ "${DEV[d]}" != "${DEV[c]}" ] && [ "${VIP[d]}" != "${VIP[c]}" ] && ok "新设备是新的编号与地址（${VIP[d]}，旧 ${VIP[c]}）" || bad "新设备沿用了旧编号或旧地址"
start_d
wait_proof d || bad "新设备没有拿到状态证明"
blocked d "${VIP[b]}" 9000 && ok "新设备不继承旧设备的授权：D→B tcp/9000 不通" || bad "新设备没有申请就能访问 B"
IDDB="$(grant d b 9000)" && [ "$IDDB" != "$IDCB" ] && send d "${VIP[b]}" 9000 x >/dev/null && ok "重新申请、B 重新批准后 D→B 连通" || bad "新设备重新申请后仍不通"

say "== 6 旧设备拿着原来的身份回来"
stop_qiaod d
start_qiaod c
sleep 8
blocked c "${VIP[b]}" 9000 && ok "旧设备重新启动后仍然不通" || bad "旧设备回来后又能访问 B"
problem c | grep -q "已被撤销" && ok "旧设备仍被告知已被撤销" || bad "旧设备的状态：$(problem c)"

say "== 7 秘密"
UNLOCK="$(cat "$W/unlock")"
grep -qF "$UNLOCK" "$W"/*.log "$OUT"/* 2>/dev/null && bad "发现秘密外泄" || ok "服务日志与输出里没有解锁秘密"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

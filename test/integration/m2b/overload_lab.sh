#!/usr/bin/env bash
# M2-B 第 3 批：失效与过载（T12；GW-02 中继限速、GW-06 网关健康、AUD-04 审计队列、规格 L279、L322；补充与勘误 C9）。
# 需要 root 与已启动的实验网（make lab-up）。S 管理端兼状态签名器，G 网关（开后台网站），A、B、C 端点；全部用编译出的命令操作。
# G、S、B 的状态目录各放在一个 tmpfs 上，写满即“磁盘满”。业务用真实 SSH（A→B:22）与模型 API（B→C:8443），另有 TCP 长连接。
#
# 核对：
#   1 中继限速（网关 relay_rate_mbit 设为 RATE，默认 8）：A→B 直连的吞吐不受限；A→C、B→C 同时只走中继，各自稳定在限值以内、
#     互不挤占；网关日志与网站总览列出受影响的设备
#   2 CPU 受限（cgroup v1 cpu.cfs_quota_us 压到 5%）：G 受限时中继只是变慢、控制面照常；B 受限时撤回照样生效（记时延），
#     没有授权的端口照样不通
#   3 G 磁盘满：设备显示“网关存储故障”（不当成凭据或控制面离线），已建连接照常，B 的本机撤回照常，网关日志与网站总览写明；
#     腾出空间后自动恢复
#   4 S 磁盘满：状态没变时签名器照常续签（续签同一份状态写入的内容与库里相同，不需要新空间）；这时发布新策略被拒并写明。
#     状态变了而落不了盘时（暂停签名器进程、发布、写满、再继续，把两秒的窗口拉开）：签名器停签、写明库写不进（只记一行）、
#     进程不退出；设备显示“签名器可能停机”与剩余时间，网站总览写明全网停止时刻，新策略不生效；腾出空间后自动签出新策略，
#     业务一直没断
#   5 B 磁盘满：B 显示“本机库写不进”，新的申请被拒并给出提示，撤回照样生效；腾出空间后自动恢复
#   6 审计队列耗尽（A 用小的 --audit-max-bytes，G 停机）：先“即将满”，再“本地已无法记账”，新的申请被拒（conflict），
#     A 本机撤回照常；G 恢复、日志传上去后自动腾出空间，新的申请可用。顺带记 A 重启后已建 SSH 会话的去留：
#     A 一侧定期发包的会话续上；只由 B 单向输出的会话要等 A 再发包（连接跟踪随重启清空）
#   7 网关重启：只走中继的真实 SSH 自动恢复（记恢复时间），直连业务不受影响
#   8 无管理员审批端（S 整机断开）：新设备的入网申请停在待批；已有业务用到证明截止后停流；S 恢复后业务自动恢复，
#     新设备随即可以批准入网（可信恢复通道）
#   9 默认中继限速（100 Mbit/s）：经中继的单流吞吐在限值以内、不低于 NFR-04 的中继 50 Mbit/s（实验网 RTT 不到 1 毫秒；
#     NFR-04 规定的 50 毫秒 RTT 在第 4 批测）；记 4 流合计
#
# 证明寿命用 2 分钟（签名器每 30 秒续签）。
# 用法：test/integration/m2b/overload_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-B/lab}"
mkdir -p "$OUT"
LOG="$OUT/overload_lab.txt"
: >"$LOG"
RATE="${RATE:-8}"   # 第 1 步网关的每节点中继限速（Mbit/s）
source test/integration/lib/lab.sh
source "$LIB/web.sh"
SIGNER_ARGS=(--lifetime 2m --interval 30s)
CG=/sys/fs/cgroup/cpu
cleanup() {
  for g in qlab_g qlab_b; do
    if [ -d "$CG/$g" ]; then
      while read -r p; do echo "$p" >"$CG/cgroup.procs" 2>/dev/null || true; done <"$CG/$g/cgroup.procs"
      rmdir "$CG/$g" 2>/dev/null || true
    fi
  done
  lab_cleanup
  for ns in "$A" "$B" "$C"; do in_ns "$ns" nft delete table inet ov_block 2>/dev/null || true; done
  ip link set qlab-s up 2>/dev/null || true
  for n in g s b; do mountpoint -q "$W/$n" && umount -l "$W/$n" 2>/dev/null || true; done
}
trap cleanup EXIT

# ---------- 小工具 ----------
sfield() { ctl "$1" peers --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d.get(k, "") if isinstance(d, dict) else ""
print(str(d).lower() if isinstance(d, bool) else d)' "$2" 2>/dev/null || true; }   # 节点 字段（可写 audit.full）
wait_field() { for _ in $(seq $(( $4 * 5 ))); do [ "$(sfield "$1" "$2")" = "$3" ] && return 0; sleep 0.2; done; return 1; }   # 节点 字段 期望 最长秒
wait_proof() { for _ in $(seq 300); do [ "$(sfield "$1" proof_valid_until)" != 0 ] && [ -z "$(sfield "$1" proof_problem)" ] && return 0; sleep 0.2; done; return 1; }
wait_log() { for _ in $(seq $(( $3 * 5 ))); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.2; done; return 1; }   # 文件 正则 最长秒
ov_init() {
  for n in a b c; do in_ns "${NSOF[$n]}" nft -f - <<NFT
table inet ov_block {
  set peers { type ipv4_addr; }
  chain in { type filter hook input priority -10; ip saddr @peers udp sport 4242 drop; }
}
NFT
  done
}
block() { in_ns "${NSOF[$1]}" nft add element inet ov_block peers "{ $(lab_ip "$2") }"; in_ns "${NSOF[$2]}" nft add element inet ov_block peers "{ $(lab_ip "$1") }"; }
unblock() { in_ns "${NSOF[$1]}" nft delete element inet ov_block peers "{ $(lab_ip "$2") }"; in_ns "${NSOF[$2]}" nft delete element inet ov_block peers "{ $(lab_ip "$1") }"; }
grew() { local n0; n0=$(wc -l <"$1"); sleep "$2"; [ "$(wc -l <"$1")" -gt "$n0" ]; }   # 文件 秒：这段时间里有新行
api_ok() { local t; t=$(ms); sleep "$1"; [ "$(awk -v t="$t" '$1>t && $2==200' "$W/api-client.log" | wc -l)" -gt 0 ]; }   # 秒：这段时间里模型 API 有成功应答
tcount() { awk '{print $2}' "$W/ts-$1.log" 2>/dev/null || echo 0; }
tflowing() { local t0; t0=$(tcount "$1"); for _ in $(seq $(( $2 * 10 ))); do [ "$(tcount "$1")" != "$t0" ] && return 0; sleep 0.1; done; return 1; }   # 端口 最长秒
tsilent() { local t0; t0=$(tcount "$1"); sleep "$2"; [ "$(tcount "$1")" = "$t0" ]; }
alive() { # 真实 SSH 与模型 API 都还在交付；不在交付时记下是哪一个
  local why=""
  grew "$W/ssh-main.log" 1 || why="A→B SSH 1 秒内没有新行"
  api_ok 1.5 || why="${why:+$why；}B→C 模型 API 1.5 秒内没有成功应答"
  [ -z "$why" ] || note "业务检查：$why"
  [ -z "$why" ]
}
fill() { dd if=/dev/zero of="$W/$1/fill" bs=64k 2>/dev/null || true; }
unfill() { rm -f "$W/$1/fill"; }
bulk() { in_ns "${NSOF[$1]}" python3 "$LIB/bulk.py" send "$2" "$3" "${4:-8}"; }   # 节点 目的 端口 [秒] → “Mbit/s 字节 秒”
mbit() { echo "$1" | awk '{print $1}'; }
tray() { # 节点 Python 表达式（status 为状态，model 为托盘显示模型）：打印结果
  ctl "$1" peers --json >"$W/tray-status.json"
  (cd desktop && python3 -c 'import json,sys
from qiao_tray import model
status=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$W/tray-status.json" "$2")
}
cg_put() { mkdir -p "$CG/$1"; echo 100000 >"$CG/$1/cpu.cfs_period_us"; echo "$3" >"$CG/$1/cpu.cfs_quota_us"; echo "$2" >"$CG/$1/cgroup.procs"; }   # 组 进程号 配额（微秒/100 毫秒）
cg_out() { while read -r p; do echo "$p" >"$CG/cgroup.procs"; done <"$CG/$1/cgroup.procs"; rmdir "$CG/$1"; }
keep_page() { sed 's/name="csrf" value="[^"]*"/name="csrf" value="（已抹去）"/g' "$W/has.html" >"$OUT/$1"; }   # 证据里不留会话的防伪令牌
tmpfs_dir() { mkdir -p "$W/$1"; mount -t tmpfs -o size="$2",mode=0700 tmpfs "$W/$1"; }   # 目录名 大小

say "== 0 搭建：G、S、B 的状态目录在 tmpfs 上；网关开中继限速（${RATE} Mbit/s）与后台网站；真实 SSH、模型 API 与 TCP 长连接"
tmpfs_dir g 48m; tmpfs_dir s 48m; tmpfs_dir b 24m
lab_setup
web_setup
python3 - "$W/g/gateway.json" "$RATE" <<'PY'
import json,sys
p=sys.argv[1]; c=json.load(open(p)); c["relay_rate_mbit"]=int(sys.argv[2]); json.dump(c, open(p,"w"), indent=2)
PY
stop_gw; start_gw; web_wait
[ "$(login adm admin@corp.test)" = "303 $URL/overview" ] || bad "管理员登录网站"
grep -q "relay_rate_mbit=$RATE" "$W/gw.log" && ok "网关日志：网关隧道已启动，relay_rate_mbit=$RATE" || bad "网关没有按配置启用中继限速"
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
ov_init
python3 - "${DEV[a]}" "${DEV[b]}" "${DEV[c]}" >"$W/policy.json" <<'PY'
import json,sys
a,b,c=sys.argv[1:4]
print(json.dumps({"rules":[{"src":s,"dst":d,"proto":"tcp","port":"*"} for s,d in ((a,b),(b,c),(a,c),(b,a))]}))
PY
pv() { ctl "$1" rules --json | jget policy_version; }
v="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/policy.json" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
for _ in $(seq 150); do [ "$(pv a)" = "$v" ] && [ "$(pv b)" = "$v" ] && [ "$(pv c)" = "$v" ] && [ "$(sfield a proof_valid_until)" != 0 ] && [ "$(sfield b proof_valid_until)" != 0 ] && [ "$(sfield c proof_valid_until)" != 0 ] && break; sleep 0.2; done
chmod 755 "$W" "$BIN"
mkdir -p "$W/ssh" /run/sshd; chmod 755 "$W/ssh"
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"; ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 644 "$W/ssh/authorized_keys"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no -o ClientAliveInterval=0 2>>"$W/sshd.log" & PIDS+=($!)
SSH=(in_ns "$A" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 -o LogLevel=ERROR -o ServerAliveInterval=0 -o ServerAliveCountMax=1000 "root@${VIP[b]}")
ssh_stream() { # 名称 [ServerAliveInterval]：A→B 的 SSH 会话每 20 毫秒输出一行，A 上逐行记下收到的毫秒时刻；默认 A 一侧不发包
  : >"$W/ssh-$1.log"
  ( "${SSH[@]/ServerAliveInterval=0/ServerAliveInterval=${2:-0}}" 'while :; do echo t; sleep 0.02; done' 2>/dev/null | python3 -u -c 'import sys,time
for l in sys.stdin: print(int(time.time()*1000), flush=True)' >>"$W/ssh-$1.log" ) & PIDS+=($!)
  for _ in $(seq 50); do [ "$(wc -l <"$W/ssh-$1.log")" -ge 5 ] && return 0; sleep 0.1; done; return 1
}
TOKEN="lab-token-$(head -c 15 /dev/urandom | base64 | tr -d '/+=')"
printf '%s' "$TOKEN" >"$W/api.token"; chmod 600 "$W/api.token"
ip netns exec "$C" python3 "$LIB/modelapi.py" api "${VIP[c]}" 8443 "$W/api-cert" "$W/api.token" "$W/api-access.log" 2>>"$W/api.err" & PIDS+=($!)
for _ in $(seq 50); do [ -s "$W/api-cert/api.crt" ] && in_ns "$C" ss -ltn "sport = :8443" | grep -q LISTEN && break; sleep 0.1; done
ip netns exec "$B" python3 "$LIB/flow.py" serve "${VIP[b]}" 7201 "$W/ts-7201.log" & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/flow.py" serve "${VIP[c]}" 7202 "$W/ts-7202.log" & PIDS+=($!)
ip netns exec "$B" python3 "$LIB/flow.py" serve "${VIP[b]}" 7204 "$W/ts-7204.log" & PIDS+=($!)
ip netns exec "$B" python3 "$LIB/flow.py" serve "${VIP[b]}" 7205 "$W/ts-7205.log" & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 7203 & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 7206 & PIDS+=($!)
ip netns exec "$B" python3 "$LIB/bulk.py" serve "${VIP[b]}" 7303 & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/bulk.py" serve "${VIP[c]}" 7301 & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/bulk.py" serve "${VIP[c]}" 7302 & PIDS+=($!)
for spec in "a b 22" "a b 7201" "b c 8443" "a c 7202" "b a 7203" "a b 7204" "a b 7205" "b a 7206" "a b 7303" "a c 7301" "b c 7302"; do
  set -- $spec; id="$(grant "$1" "$2" "$3" permanent)" || bad "$1→$2:$3 授权失败"; declare "ID_$3=$id"
done
ssh_stream main || bad "A→B:22 的 SSH 会话没有建立"
ip netns exec "$B" python3 "$LIB/modelapi.py" client "${VIP[c]}" 8443 "$W/api-cert/api.crt" "$W/api.token" 0.05 "$W/api-client.log" & PIDS+=($!)
for p in 7201 7204 7205; do ip netns exec "$A" python3 "$LIB/flow.py" pump "${VIP[b]}" $p 0.02 "$W/tp-$p.state" & PIDS+=($!); done
ip netns exec "$A" python3 "$LIB/flow.py" pump "${VIP[c]}" 7202 0.05 "$W/tp-7202.state" & PIDS+=($!)
for p in "${VIP[b]} a" "${VIP[c]} b" "${VIP[c]} a"; do set -- $p; wait_path "$2" "$1" direct 20 >/dev/null || bad "$2 到 $1 没有直连"; done
alive && tflowing 7201 5 && tflowing 7202 5 && tflowing 7204 5 && tflowing 7205 5 && ok "业务都在跑，三对设备都是直连" || bad "业务没有都跑起来"
df -h "$W/g" "$W/s" "$W/b" | sed 's/^/    /' >>"$LOG"

say "== 1 中继限速：每节点 ${RATE} Mbit/s"
r="$(bulk a "${VIP[b]}" 7303)"; d=$(mbit "$r")
note "A→B 直连吞吐 ${d} Mbit/s（$r）"
awk -v d="$d" -v l="$RATE" 'BEGIN{exit !(d > 3*l)}' && ok "直连不受中继限速约束（${d} Mbit/s，远高于 ${RATE}）" || bad "直连吞吐 ${d} Mbit/s 不高于限值的 3 倍"
block a c; block b c
wait_path a "${VIP[c]}" relay 30 >/dev/null && wait_path b "${VIP[c]}" relay 30 >/dev/null || bad "A→C、B→C 没有转入中继"
r1="$(bulk a "${VIP[c]}" 7301 10)"; note "A→C 只走中继，单独：$r1"
in_ns "$A" python3 "$LIB/bulk.py" send "${VIP[c]}" 7301 10 >"$W/bulk-ac.out" & p1=$!
in_ns "$B" python3 "$LIB/bulk.py" send "${VIP[c]}" 7302 10 >"$W/bulk-bc.out" & p2=$!
wait $p1 $p2 || true
r2="$(cat "$W/bulk-ac.out")"; r3="$(cat "$W/bulk-bc.out")"
note "同时：A→C $r2；B→C $r3"
inrange() { awk -v d="$(mbit "$1")" -v l="$RATE" 'BEGIN{exit !(d <= l*1.05 && d >= l*0.4)}'; }
inrange "$r1" && ok "A→C 只走中继：$(mbit "$r1") Mbit/s，在限值 ${RATE} 以内且不低于它的 40%" || bad "A→C 中继吞吐 $(mbit "$r1") Mbit/s 不在限值附近"
inrange "$r2" && inrange "$r3" && ok "A→C、B→C 同时走中继：$(mbit "$r2") 与 $(mbit "$r3") Mbit/s，按节点各自限速、互不挤占" || bad "同时走中继：A→C $(mbit "$r2")、B→C $(mbit "$r3") Mbit/s"
wait_log "$W/gw.log" "中继限速.*ip=${VIP[a]}" 15 && wait_log "$W/gw.log" "中继限速.*ip=${VIP[b]}" 15 \
  && ok "网关日志按节点记了丢弃：$(grep -c '中继限速' "$W/gw.log") 行（每节点每分钟至多一行）" || bad "网关日志没有 A、B 的中继限速记录"
has adm /overview "中继限速：2 台设备" && grep -q "node-a" "$W/has.html" && grep -q "node-b" "$W/has.html" \
  && ok "网站总览列出受影响的设备：node-a、node-b" || bad "网站总览没有列出受影响的设备（$(grep -o '中继限速[^<]*' "$W/has.html" | head -1)）"
keep_page overload-overview-relay.html
alive && tflowing 7201 3 && ok "限速期间 A↔B 直连的 SSH、长连接与 B→C 的模型 API 照常" || bad "限速期间其他业务受影响"
unblock a c; unblock b c

say "== 2 CPU 受限：cgroup v1 cpu.cfs_quota_us = 5%"
wait_path a "${VIP[c]}" direct 60 >/dev/null || note "A→C 还没回到直连"
block a c; wait_path a "${VIP[c]}" relay 30 >/dev/null || bad "A→C 没有转入中继"
cg_put qlab_g "$GWPID" 5000
r="$(bulk a "${VIP[c]}" 7301 10)"; note "G 只有 5% CPU 时 A→C 中继吞吐：$r"
[ "$(mbit "$r")" != error ] && awk -v d="$(mbit "$r")" -v l="$RATE" 'BEGIN{exit !(d <= l*1.05)}' && ok "G 受限时中继只是变慢或持平（$(mbit "$r") Mbit/s），没有超出限值" || bad "G 受限时中继：$r"
sleep 10; [ "$(sfield a control)" = online ] && ok "G 受限时 A 的控制面仍在线（同步照常）" || bad "G 受限时 A 的控制面：$(sfield a control)"
alive && ok "G 受限时直连业务照常" || bad "G 受限时直连业务受影响"
cg_out qlab_g; unblock a c
cg_put qlab_b "${QPID[b]}" 5000
t0=$(ms); r="$(rc ctl b withdraw --id "$ID_7204")"; t1=$(ms)
[ "$r" = 0 ] && tsilent 7204 1.5 && ok "B 只有 5% CPU 时撤回 A→B:7204：命令 $((t1 - t0))ms 返回（返回前已在闸门上封住），长连接停止交付" || bad "B 受限时撤回（退出码 $r，$(tail -1 "$W/last.out")）"
! send a "${VIP[b]}" 7299 x 2 >/dev/null 2>&1 && ok "B 受限时没有授权的 A→B:7299 照样不通（无权限放大）" || bad "B 受限时 A→B:7299 通了"
tflowing 7201 5 && ok "B 受限时其他已允许的业务继续（A→B:7201）" || bad "B 受限时 A→B:7201 停了"
cg_out qlab_b

say "== 3 G 磁盘满"
fill g; df -h "$W/g" | tail -1 | sed 's/^/    /' >>"$LOG"
wait_field a storage gateway 40 && ok "A 显示网关存储故障（同步时网关回 storage_unavailable）" || bad "A 的 storage=$(sfield a storage)"
[ "$(sfield a control)" = online ] && [ "$(sfield a signer)" = unknown ] && ok "A 不把它说成控制面离线或签名器停机（control=online，signer=unknown）" || bad "A：control=$(sfield a control) signer=$(sfield a signer)"
ctl a peers >"$OUT/overload-peers-a-gwfull.txt" 2>&1 || true
grep -q "网关存储故障" "$OUT/overload-peers-a-gwfull.txt" && grep -q "已建连接可用到安全截止" "$OUT/overload-peers-a-gwfull.txt" \
  && ok "qiaoctl peers 写明网关存储故障与安全截止（overload-peers-a-gwfull.txt）" || bad "peers 没写网关存储故障"
r="$(rc ctl a doctor)"; cp "$W/last.out" "$OUT/overload-doctor-a-gwfull.txt"
grep -q "网关存储故障" "$W/last.out" && ok "doctor 写明网关存储故障（退出码 $r）" || bad "doctor 没写网关存储故障（退出码 $r）"
s="$(tray a 'model.tray_state(status)[1]')"
echo "$s" | grep -q "网关存储故障" && ok "托盘悬停：$(echo "$s" | sed 's/^qiao · [^·]* · [^·]* · //' | trunc 60)…" || bad "托盘：$s"
wait_log "$W/gw.log" "网关存储故障" 10 && ok "网关日志：$(grep -m1 '网关存储故障' "$W/gw.log" | sed 's/.*msg=//' | trunc 50)…" || bad "网关日志没有存储故障"
has adm /overview "网关存储故障" && grep -q "全部设备将于" "$W/has.html" \
  && ok "已登录的管理员打开网站总览：横幅写明网关存储故障与全部设备停止业务的时刻（库写不进时会话只读核对，不顺延空闲期）" \
  || bad "网站总览没有存储故障横幅：$(where adm /overview)"
keep_page overload-overview-gwfull.html
alive && tflowing 7201 3 && ok "已建连接照常（证明截止之前）" || bad "G 磁盘满后业务中断"
r="$(rc ctl b withdraw --id "$ID_7205")"
[ "$r" = 0 ] && tsilent 7205 1.5 && ok "B 的本机撤回照常：A→B:7205 停止交付" || bad "G 磁盘满时 B 撤回（退出码 $r）"
unfill g; t0=$(ms)
wait_field a storage "" 30 && ok "腾出空间后自动恢复：$(( $(ms) - t0 ))ms 后 A 不再显示存储故障" || bad "腾出空间后 A 仍是 storage=$(sfield a storage)"
wait_log "$W/gw.log" "网关存储已恢复" 90 && ok "网关日志：网关存储已恢复（$(( $(ms) - t0 ))ms；最近一次写不进满 1 分钟、又写进一次才算恢复）" || bad "网关日志没有恢复记录"
! has adm /overview "网关存储故障" && ok "网站总览的横幅消失" || bad "网站总览仍有存储故障横幅"
alive || bad "恢复后业务不通"

say "== 4 S 磁盘满"
python3 - "${DEV[a]}" "${DEV[b]}" "${DEV[c]}" >"$W/policy2.json" <<'PY'
import json,sys
a,b,c=sys.argv[1:4]
r=[{"src":s,"dst":d,"proto":"tcp","port":"*"} for s,d in ((a,b),(b,c),(a,c),(b,a))]
r.append({"src":c,"dst":a,"proto":"tcp","port":7999})
print(json.dumps({"rules":r}))
PY
v0="$(pv a)"
fill s; df -h "$W/s" | tail -1 | sed 's/^/    /' >>"$LOG"
i0="$(sfield a proof_issued_at)"
for _ in $(seq 200); do [ "$(sfield a proof_issued_at)" != "$i0" ] && break; sleep 0.2; done
[ "$(sfield a proof_issued_at)" != "$i0" ] && [ "$(sfield a signer)" = ok ] && ! grep -q '签名器的库写不进' "$W/signer.log" \
  && ok "状态没变时签名器照常续签：续签同一份状态写入的内容与库里相同，SQLite 不写新页，不需要新空间" || bad "S 磁盘满、状态没变时没有续签：signer=$(sfield a signer)"
r="$(rc "${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/policy2.json")"
[ "$r" != 0 ] && grep -q '存储故障\|disk is full' "$W/last.out" && ok "这时发布新策略被拒并写明：$(tail -1 "$W/last.out" | trunc 60)" \
  || bad "S 磁盘满时发布新策略：退出码 $r，$(tail -1 "$W/last.out" | trunc 60)"
sleep 3; [ "$(pv a)" = "$v0" ] && ok "设备仍是第 $v0 版策略（没有半截生效）" || bad "S 磁盘满时 A 的策略变成了第 $(pv a) 版"
unfill s
# 状态变了而签名器落不了盘：签名器每 2 秒看一次登记簿，发布与写满之间的窗口太短，
# 这里暂停签名器进程把窗口拉开（故障注入）：暂停 → 发布（S 还写得进）→ 写满 → 继续。
kill -STOP "$SIGPID"
v="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/policy2.json" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
fill s; kill -CONT "$SIGPID"; t0=$(ms)
wait_log "$W/signer.log" "签名器的库写不进" 15 && ok "签名器停签并写明：$(grep -m1 '签名器的库写不进' "$W/signer.log" | sed 's/.*msg=//' | trunc 40)…" || bad "签名器日志没有写明库写不进"
wait_field a signer late 90 && ok "A 显示签名器可能停机（停签后 $(( ($(ms) - t0) / 1000 )) 秒）" || bad "A 的 signer=$(sfield a signer)"
[ "$(grep -c '签名器的库写不进' "$W/signer.log")" = 1 ] && ok "签名器每 2 秒重试，日志只记了一行" || bad "签名器日志重复记了 $(grep -c '签名器的库写不进' "$W/signer.log") 行"
ctl a peers >"$OUT/overload-peers-a-sfull.txt" 2>&1 || true
grep -q "签名器可能停机" "$OUT/overload-peers-a-sfull.txt" && grep -q "后业务访问全部暂停" "$OUT/overload-peers-a-sfull.txt" \
  && ok "peers 写明签名器可能停机与剩余时间（overload-peers-a-sfull.txt）" || bad "peers 没写签名器可能停机"
has adm /overview "状态签名器已" && ok "网站总览：$(grep -o '状态签名器已[^<]*' "$W/has.html" | head -1 | trunc 50)…" || bad "网站总览没有签名器停推的提示"
keep_page overload-overview-sfull.html
kill -0 "$SIGPID" 2>/dev/null && ok "签名器进程没有退出（不误报成“另一个签名器在用同一目录”）" || bad "签名器进程退出了：$(tail -1 "$W/signer.log")"
[ "$(pv a)" = "$v0" ] && ok "第 $v 版策略没有签出，设备仍是第 $v0 版" || bad "签名器落不了盘时 A 的策略变成了第 $(pv a) 版"
alive && ok "证明截止之前业务照常" || bad "S 磁盘满后业务中断"
unfill s; t0=$(ms)
wait_field a signer ok 45 && ok "腾出空间后自动续签：$(( $(ms) - t0 ))ms 后 A 显示签名器正常" || bad "腾出空间后 A 的 signer=$(sfield a signer)"
for _ in $(seq 100); do [ "$(pv a)" = "$v" ] && break; sleep 0.2; done
[ "$(pv a)" = "$v" ] && grep -q '签名器的库已恢复' "$W/signer.log" && ok "签出第 $v 版策略，A 已采用；签名器日志：签名器的库已恢复" || bad "恢复后 A 的策略是第 $(pv a) 版"
alive && ok "业务一直没断" || bad "S 恢复后业务不通"

say "== 5 B 磁盘满"
fill b; df -h "$W/b" | tail -1 | sed 's/^/    /' >>"$LOG"
wait_field b storage local 40 && ok "B 显示本机库写不进" || bad "B 的 storage=$(sfield b storage)"
ctl b peers >"$OUT/overload-peers-b-bfull.txt" 2>&1 || true
grep -q "本机库写不进" "$OUT/overload-peers-b-bfull.txt" && ok "peers 写明本机库写不进与处置（overload-peers-b-bfull.txt）" || bad "peers 没写本机库写不进"
s="$(tray b 'model.footer(status)')"; echo "$s" | grep -q "本机库" && ok "托盘底栏有“本机库 写不进”一行" || bad "托盘底栏：$s"
r="$(rc ctl b request --to "${DEV[a]}" --port 7210)"
[ "$r" != 0 ] && ok "新的申请被拒：$(tail -1 "$W/last.out" | sed 's/^qiaoctl：//' | trunc 60)" || bad "B 磁盘满时新的申请成功了"
r="$(rc ctl a withdraw --id "$ID_7203")"
[ "$r" = 0 ] && ! send b "${VIP[a]}" 7203 x 2 >/dev/null 2>&1 && ok "A 撤回 B→A:7203 照常：A 一侧立即封住，B 已连不上；通知等 B 能写库后补记" || bad "A 撤回（退出码 $r）"
alive && ok "已建连接照常" || bad "B 磁盘满后业务中断"
unfill b; t0=$(ms)
wait_field b storage "" 90 && ok "腾出空间后自动恢复：$(( $(ms) - t0 ))ms（本机库的健康在最近一次写不进满 1 分钟、又写进一次后清除）" || bad "腾出空间后 B 仍是 storage=$(sfield b storage)"
wait_row b out "$ID_7203" state withdrawn 20 && ok "B 补记了撤回：B→A:7203 为已撤回" || bad "B 的 B→A:7203：$(row b out "$ID_7203" state)"

say "== 6 审计队列耗尽：A 用小的 --audit-max-bytes，G 停机"
ssh_stream keep 2 || bad "A→B 带保活的 SSH 会话没有建立"   # A 每 2 秒发一个保活包
stop_qiaod a; QIAOD_ARGS=(--audit-max-bytes 4096); start_qiaod a; QIAOD_ARGS=(); t0=$(ms)
for _ in $(seq 150); do [ -n "$(awk -v t="$t0" '$1>t {print; exit}' "$W/ssh-keep.log")" ] && break; sleep 0.1; done
k="$(awk -v t="$t0" '$1>t {print $1 - t; exit}' "$W/ssh-keep.log")"
[ -n "$k" ] && ok "A 的 qiaod 重启后，A 一侧定期发包的 SSH 会话（ServerAliveInterval=2）在 ${k}ms 后续上" || bad "A 重启后带保活的 SSH 会话 15 秒内没有续上"
if grew "$W/ssh-main.log" 3; then note "A 重启后原有的 SSH 会话照常交付"
else note "A 重启后原有的 SSH 会话（B 单向持续输出、A 一侧不发包）停住：隧道的连接跟踪随重启清空，B 发来的包要等 A 再发一个包才被认作应答（默认拒绝，未放宽）；后面各步改用重开的会话"; fi
wait_proof a || bad "A 重启后没拿到状态证明"
for _ in $(seq 60); do [ "$(sfield a audit.unsent)" = 0 ] && [ "$(sfield a audit.warn)" = false ] && break; sleep 0.5; done
note "A 的审计队列：已用 $(sfield a audit.bytes) / 4096 字节，未传 $(sfield a audit.unsent) 批"
stop_gw
warned=""; full=""
for i in $(seq 20); do   # 轮流申请访问 B 与 C：同一对端待处理的申请有 10 条上限（UX-03）
  to="${DEV[b]}"; [ $((i % 2)) = 0 ] && to="${DEV[c]}"
  r="$(rc ctl a request --to "$to" --port $((7400 + i)))"
  [ "$(sfield a audit.warn)" = true ] && [ -z "$warned" ] && { warned=$i; ctl a peers >"$OUT/overload-peers-a-auditwarn.txt" 2>&1 || true; }
  if [ "$r" != 0 ]; then full=$i; break; fi
  sleep 0.5
done
[ -n "$warned" ] && grep -q "审计队列即将满" "$OUT/overload-peers-a-auditwarn.txt" && ok "第 $warned 个申请后显示“审计队列即将满”（overload-peers-a-auditwarn.txt）" || bad "没有显示即将满"
if [ -n "$full" ]; then
  msg="$(tail -1 "$W/last.out" | sed 's/^qiaoctl：//')"
  echo "$msg" | grep -q "审计队列已满" && ok "第 $full 个申请被拒：$(echo "$msg" | trunc 60)" || bad "第 $full 个申请失败但不是队列已满：$msg"
else bad "20 个申请都成功，队列没满"; fi
r="$(rc ctl a request --to "${DEV[b]}" --port 7499 --json)"; code="$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("error",""))
except Exception: print("")' "$W/last.out")"
[ "$r" = 6 ] && ok "队列满时申请的退出码 6（本机接口错误码 conflict：状态不允许；--json 时错误仍写在标准错误）" || bad "队列满时申请的退出码 $r，错误码“${code}”"
[ "$(sfield a audit.full)" = true ] && ok "A 的状态：audit.full=true" || bad "A 的 audit.full=$(sfield a audit.full)"
ctl a peers >"$OUT/overload-peers-a-auditfull.txt" 2>&1 || true
grep -q "本地已无法记账" "$OUT/overload-peers-a-auditfull.txt" && ok "peers 写明“本地已无法记账”与处置（overload-peers-a-auditfull.txt）" || bad "peers 没写本地已无法记账"
s="$(tray a 'model.tray_state(status)[0] + " | " + " / ".join(r[1] for r in model.footer(status))')"
echo "$s" | grep -q "^limited | .*本地已无法记账" && ok "托盘：连接受限（悬停写首要原因：G 停机）；底栏“审计日志 本地已无法记账：新的申请与批准暂停”" || bad "托盘：$s"
id="$(request b "${DEV[a]}" 7211 --for 1h 2>/dev/null || true)"   # B 申请访问 A，A 来批准：批准也要先能记账
if [ -n "$id" ] && wait_row a in "$id" state pending 15; then
  r="$(rc approve a "$id" --for 1h)"
  [ "$r" != 0 ] && grep -q "审计队列已满" "$W/last.out" && ok "队列满时批准也被拒" || bad "队列满时批准：退出码 $r"
else note "B 的申请没有以待批出现在 A（队列满时 A 记不下收到的申请），批准一项未测"; fi
send b "${VIP[a]}" 7206 x 2 >/dev/null 2>&1 || bad "撤回之前 B→A:7206 就不通"
r="$(rc ctl a withdraw --id "$ID_7206")"
[ "$r" = 0 ] && ! send b "${VIP[a]}" 7206 x 2 >/dev/null 2>&1 && ok "撤回不受队列限制：队列满时 A 撤回 B→A:7206，B 已连不上" || bad "队列满时 A 撤回（退出码 $r，$(tail -1 "$W/last.out" | trunc 60)）"
start_gw; t0=$(ms)
for _ in $(seq 150); do [ "$(sfield a audit.full)" = false ] && break; sleep 0.2; done
[ "$(sfield a audit.full)" = false ] && ok "G 恢复后日志传上去，$(( $(ms) - t0 ))ms 后队列不再满（已用 $(sfield a audit.bytes) 字节，未传 $(sfield a audit.unsent) 批）" || bad "G 恢复后队列仍满"
r="$(rc ctl a request --to "${DEV[b]}" --port 7498)"; [ "$r" = 0 ] && ok "新的申请恢复可用" || bad "G 恢复后申请仍失败：$(tail -1 "$W/last.out")"
note "“中央积压”（同步正常而审计上传连续 3 轮没被收下）在实验网造不出来，由单元测试核对（TestHealth、托盘 test_storage_and_audit）"
stop_qiaod a; start_qiaod a; wait_proof a || bad "A 改回默认上限重启后没拿到状态证明"
ssh_stream main || bad "A 重启后重开 A→B:22 的 SSH 会话没有建立"

say "== 7 网关重启：只走中继的真实 SSH"
block a b
wait_path a "${VIP[b]}" relay 30 >/dev/null || bad "A→B 没有转入中继"
ssh_stream relay || bad "经中继的 SSH 会话没有建立"
grew "$W/ssh-relay.log" 1 || bad "经中继的 SSH 不交付"
t0=$(ms); stop_gw; start_gw; web_wait; t1=$(ms)
for _ in $(seq 300); do [ "$(awk -v t="$t1" '$1>t' "$W/ssh-relay.log" | wc -l)" -gt 20 ] && break; sleep 0.2; done
# 停网关的那一刻进程还没退出，之前发出的行还会到；按停网关前后最长的一段空档算中断，空档结束即恢复
read -r gap back < <(awk -v t="$t0" '$1>t-100 { if (p && $1-p>g) { g=$1-p; b=$1 } p=$1 } END { print g+0, b+0 }' "$W/ssh-relay.log")
[ "$(awk -v t="$t1" '$1>t' "$W/ssh-relay.log" | wc -l)" -gt 20 ] && [ "$back" -gt 0 ] \
  && ok "网关重启后只走中继的 SSH 会话自动恢复：中断 ${gap}ms，停网关后 $((back - t0))ms 恢复交付，会话没有断" || bad "网关重启后经中继的 SSH 没恢复"
tflowing 7202 3 && ok "A→C 直连长连接不受网关重启影响" || bad "A→C 直连在网关重启时受影响"
unblock a b
wait_path a "${VIP[b]}" direct 60 >/dev/null || note "A→B 还没回到直连"
for _ in $(seq 10); do grew "$W/ssh-main.log" 1 && api_ok 1.5 && break; done   # 等切回直连后业务稳定

say "== 8 无管理员审批端：S 整机断开"
stop_signer; ip link set qlab-s down; t0=$(ms)
# 签名器停下之前刚续签的证明，A 要到下一次同步才取到：等 A 的截止连续两次读到相同（间隔长于同步周期）再记
end="$(sfield a proof_valid_until)"
for _ in $(seq 10); do sleep 4; n="$(sfield a proof_valid_until)"; [ "$n" = "$end" ] && break; end="$n"; done
in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/d.invite" >/dev/null
r="$(rc in_ns "$C" "$BIN/qiao-install" client --dir "$W/d" --unlock-file "$W/unlock" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$W/d.invite" --name node-d)"
[ "$r" = 3 ] && ok "新设备 D 在 S 断开时提交入网申请：停在待批（退出码 3）" || bad "D 提交申请：退出码 $r"
sleep 5; r="$(rc in_ns "$C" "$BIN/qiao-install" client --dir "$W/d" --unlock-file "$W/unlock")"
[ "$r" = 3 ] && ok "无人批准：再领取仍是待批，D 没有身份" || bad "D 再领取：退出码 $r"
alive && ok "S 断开后证明截止之前业务照常" || bad "S 断开后业务马上中断"
note "A 的证明截止 $(date -d @"$end" +%T)，等它到期"
for _ in $(seq 900); do [ "$(date +%s)" -gt "$((end + 3))" ] && break; sleep 0.2; done
! grew "$W/ssh-main.log" 2 && ! api_ok 2 && ok "到截止后停流：SSH 与模型 API 都不再交付" || bad "截止后仍有业务交付"
[ "$(sfield a proof_valid_until)" = 0 ] || [ -n "$(sfield a proof_problem)" ] && ok "A 显示状态证明不可用：$(sfield a proof_problem | trunc 40)" || bad "A 仍显示证明有效"
ip link set qlab-s up; start_signer; t0=$(ms)
wait_proof a && wait_proof b && wait_proof c && ok "S 恢复后各设备自动取得新证明（$(( $(ms) - t0 ))ms）" || bad "S 恢复后没有新证明"
for _ in $(seq 100); do api_ok 1 && break; done
api_ok 2 && tflowing 7202 10 && ok "业务自动恢复：模型 API 与 A→C 长连接重新交付" || bad "S 恢复后业务没恢复"
# 实验网的“浏览器”在 S 上：S 断开时管理员也打不开网站，所以恢复后再看
has adm /overview "待审批的入网申请" && grep -o '待审批的入网申请</span>[0-9]*' "$W/has.html" | grep -q '>1$' \
  && ok "S 恢复后管理员打开网站，导航角标：待审批的入网申请 1" || bad "网站的导航角标没有 D 的申请：$(grep -o '待审批的入网申请</span>[0-9]*' "$W/has.html")"
st="$(in_ns "$C" "$BIN/qiaoctl" status --dir "$W/d" --json 2>/dev/null || true)"
eid="$(echo "$st" | jget enrollment_id 2>/dev/null || true)"; efp="$(echo "$st" | jget fingerprint 2>/dev/null || true)"
if [ -n "$eid" ] && "${ADM[@]}" approve "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id "$eid" --fingerprint "$efp" >/dev/null 2>"$W/approve-d.err"; then
  r="$(rc in_ns "$C" "$BIN/qiao-install" client --dir "$W/d" --unlock-file "$W/unlock")"
  [ "$r" = 0 ] && ok "S 恢复后批准 D 的入网申请，D 领到身份（可信恢复通道可用）" || bad "D 领取身份：退出码 $r"
else bad "S 恢复后批准 D 失败：$(cat "$W/approve-d.err" 2>/dev/null | tail -1)"; fi

say "== 9 默认中继限速（100 Mbit/s）下经中继的吞吐（实验网 RTT 不到 1 毫秒）"
python3 - "$W/g/gateway.json" <<'PY'
import json,sys
p=sys.argv[1]; c=json.load(open(p)); c.pop("relay_rate_mbit", None); json.dump(c, open(p,"w"), indent=2)
PY
stop_gw; start_gw; web_wait
[ "$(grep -o 'relay_rate_mbit=[0-9]*' "$W/gw.log" | tail -1)" = "relay_rate_mbit=100" ] && ok "网关改回默认：relay_rate_mbit=100" || bad "网关没有用默认限速：$(grep -o 'relay_rate_mbit=[0-9]*' "$W/gw.log" | tail -1)"
block a c
wait_path a "${VIP[c]}" relay 30 >/dev/null || bad "A→C 没有转入中继"
for _ in $(seq 10); do bulk a "${VIP[c]}" 7301 2 >/dev/null && break; sleep 1; done   # 预热：网关刚重启，等中继真的通了
r="$(bulk a "${VIP[c]}" 7301 15)"
awk -v d="$(mbit "$r")" 'BEGIN{exit !(d >= 50 && d <= 105)}' && ok "单流经中继 $(mbit "$r") Mbit/s：在限值 100 以内，不低于 NFR-04 的中继 50 Mbit/s（$r）" || bad "单流经中继：$r"
ps=(); for i in 1 2 3 4; do in_ns "$A" python3 "$LIB/bulk.py" send "${VIP[c]}" 7301 15 >"$W/m4-$i.out" & ps+=($!); done; wait "${ps[@]}" || true
note "4 流同时经中继：$(cat "$W"/m4-*.out | awk '{s+=$1; printf "%s ", $1} END {printf "合计 %.2f Mbit/s", s}')"
note "限值 8 Mbit/s 时单流只到限值的一半左右（第 1 步）：桶深 100 毫秒只有 100 KB，TCP 按线速成批发出，超出部分整批被丢；默认 100 Mbit/s 时桶深 1.25 MB，单流接近限值"
unblock a c

say "== 收尾"
grep -v 'level=INFO msg="\(Firewall rule added\|New firewall has been installed\|Client certificate(s) refreshed from disk\)"' "$W/gw.log" | grep -E '中继限速|存储|网关隧道已启动' >"$OUT/overload-gateway.log" || true
grep -E '签名器的库写不进|签名器的库已恢复|停止签发|已为新的权威状态签发' "$W/signer.log" >"$OUT/overload-signer.log" || true
if [ "$FAILS" = 0 ]; then say "全部通过"; else say "未通过 $FAILS 项"; fi
exit "$FAILS"

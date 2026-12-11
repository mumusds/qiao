#!/usr/bin/env bash
# M2-B 第 1 批：收紧途中中断、写库失败与本地否决的时点（T31、T06、CL-04；POL-04 规格 L275～279）。
# 需要 root 与已启动的实验网（make lab-up）。S 管理端兼状态签名器，G 网关，A、B、C 端点；全部用编译出的命令操作。
# qiaod 用 -tags qiaofault 构建：环境变量 QIAO_FAULT=点名 时进程走到该点立即 SIGKILL 自己（等同崩溃）；重启时不带这个变量。
#
# 核对：
#   1 放宽途中中断（approve-written / approve-applied / approve-receipt）：崩溃期间来源端不出现“已允许”、业务不通；
#     重启后按已落盘的批准补完，来源端收到回执才显示已允许
#   2 收紧途中中断（deny-blocked / deny-written / deny-applied），A→B 的 TCP 长连接与 UDP 序号流持续在跑：
#     崩溃后不再交付；已落盘的撤回跨重启有效、通知最终送达；没落盘的（deny-blocked）操作者看到的是失败
#   3 通知已被对端收下、本机还没出队时崩溃（notice-sent）：重启后重送，重复件不重开；B 显示“通知已送达”
#   4 来源端取消途中崩溃（cancel-written）：重启后仍是已取消，B 收到取消
#   5 第 1～4 步全程在 A、B 的物理口上抓包：UDP 业务带的明文标记一次也没出现
#   6 B 开启转发：失陷的 A（不带 qiao 策略层的隧道节点）把内层目的为第三方地址的包经隧道交给 B，第三方收不到
#   7 撤回写库失败（B 的状态目录在写满的 tmpfs 上）：阻断照样生效、提示未完成；腾出空间后自动写入并通知 A。
#     库写不进时重启 B：业务全部暂停，可写后自动恢复
#   8 T06：G 整机断开，A→B:22 真实 SSH 与 B→C:8443 模型 API 各 ROUNDS 轮（默认 100）；记四个时点
#     （本机执行完成、最后交付、通知首次发出、对端验签更新），给 P50、P95
#
# 时钟失信（往回拨墙上时钟）在容器里会改动整台虚拟机的时钟，这里不做，只有单元测试（cmd/qiaod/clock_test.go），列为真机项。
#
# 用法：test/integration/m2b/interrupt_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-B/lab}"
mkdir -p "$OUT"
LOG="$OUT/interrupt_lab.txt"
: >"$LOG"
ROUNDS="${ROUNDS:-100}"
source test/integration/lib/lab.sh
mkdir -p "$W/fault"; go build -tags qiaofault -o "$W/fault/qiaod" ./cmd/qiaod; cp "$W/fault/qiaod" "$BIN/qiaod"
note "qiaod 换成故障注入构建（当前源码 $(git rev-parse --short=12 HEAD 2>/dev/null)，-tags qiaofault）；其余程序照上"
# 失陷的 A 改了自己的程序：上游在发送一侧就会丢掉内层目的不在对端证书网络里的包（firewall.go 的 Drop，出站方向），
# 那样包根本到不了 B，测不到 B 一侧。构建测试工具时用 -overlay 换一份去掉出站检查的 firewall.go；third_party 不动，qiaod 不受影响。
python3 - third_party/nebula/firewall.go "$W/rogue-firewall.go" <<'PY'
import sys
s = open(sys.argv[1]).read()
head = "func (f *Firewall) Drop(fp firewall.Packet, incoming bool, h *HostInfo, caPool *cert.CAPool, localCache firewall.ConntrackCache) error {\n"
assert s.count(head) == 1, "上游 Firewall.Drop 的签名变了，改这里"
open(sys.argv[2], "w").write(s.replace(head, head + "\tif !incoming {\n\t\treturn nil\n\t}\n"))
PY
printf '{"Replace":{"%s":"%s"}}\n' "$PWD/third_party/nebula/firewall.go" "$W/rogue-firewall.go" >"$W/rogue-overlay.json"
go build -overlay "$W/rogue-overlay.json" -o "$BIN/rogue" ./test/tools/rogue
TMPFS="$W/b"   # 第 7 步把 B 的状态目录换成 tmpfs
cleanup() {
  lab_cleanup
  in_ns "$B" sysctl -qw net.ipv4.ip_forward=0 2>/dev/null || true
  mountpoint -q "$TMPFS" && umount -l "$TMPFS" 2>/dev/null || true
  ip link set qlab-g up 2>/dev/null || true
}
trap cleanup EXIT

CTL=4243
MARK="qiao-m2b-$(head -c 6 /dev/urandom | base64 | tr -d '/+=')"
SIGNER_ARGS=(--interval 1m)   # 第 8 步 G 断开时证明还剩尽量多的寿命
wait_proof() { for _ in $(seq 150); do [ "$(ctl "$1" rules --json | jget proof_valid_until)" != 0 ] && return 0; sleep 0.2; done; return 1; }
state() { row "$1" "$2" "$3" state; }
stage_text() { row "$1" "$2" "$3" stage_text; }
wait_dead() { for _ in $(seq 100); do kill -0 "${QPID[$1]}" 2>/dev/null || { wait "${QPID[$1]}" 2>/dev/null || true; return 0; }; sleep 0.1; done; return 1; }
with_fault() { # 节点 点名：带故障点重启该节点的 qiaod
  stop_qiaod "$1"; export QIAO_FAULT="$2"; start_qiaod "$1"; unset QIAO_FAULT
  wait_proof "$1" || bad "$1 带故障点 $2 重启后没拿到状态证明"
}
restart() { stop_qiaod "$1"; start_qiaod "$1"; wait_proof "$1" || bad "$1 重启后没拿到状态证明"; }

# A→B 的业务流：TCP 长连接（flow.py，端口 p）与 UDP 序号流（udpflow.py，端口 p+100，带明文标记）。
declare -A FP FU
serve_flows() { # 端口…：在 B 上起服务（B 的组网地址须已就绪）
  for p in "$@"; do
    ip netns exec "$B" python3 "$LIB/flow.py" serve "${VIP[b]}" "$p" "$W/ts-$p.log" & PIDS+=($!)
    ip netns exec "$B" python3 "$LIB/udpflow.py" recv "${VIP[b]}" $((p + 100)) "$W/us-$p.log" & PIDS+=($!)
  done
}
start_flows() {
  ip netns exec "$A" python3 "$LIB/flow.py" pump "${VIP[b]}" "$1" 0.02 "$W/tp-$1.state" & FP[$1]=$!; PIDS+=(${FP[$1]})
  ip netns exec "$A" python3 "$LIB/udpflow.py" send "${VIP[b]}" $(($1 + 100)) 0.02 "$MARK" "$W/up-$1.state" & FU[$1]=$!; PIDS+=(${FU[$1]})
}
stop_flows() { kill "${FP[$1]}" "${FU[$1]}" 2>/dev/null || true; }
tcount() { awk '{print $2}' "$W/ts-$1.log" 2>/dev/null || echo 0; }
ucount() { awk '{print $2}' "$W/us-$1.log" 2>/dev/null || echo 0; }
flowing() { # 端口 秒：这段时间里 TCP 与 UDP 都有新交付（最多等这么久）
  local t0 u0; t0=$(tcount "$1"); u0=$(ucount "$1")
  for _ in $(seq $(( ${2%.*} * 10 + 5 ))); do [ "$(tcount "$1")" != "$t0" ] && [ "$(ucount "$1")" != "$u0" ] && return 0; sleep 0.1; done
  return 1
}
silent() { # 端口 秒：这段时间里 TCP 与 UDP 都没有新交付
  local t0 u0; t0=$(tcount "$1"); u0=$(ucount "$1"); sleep "$2"; [ "$(tcount "$1")" = "$t0" ] && [ "$(ucount "$1")" = "$u0" ]
}
tsilent() { local t0; t0=$(tcount "$1"); sleep "$2"; [ "$(tcount "$1")" = "$t0" ]; }   # 端口 秒：只看 TCP
uflowing() { local u0; u0=$(ucount "$1"); sleep "$2"; [ "$(ucount "$1")" != "$u0" ]; }  # 端口 秒：UDP 有新交付
adopted() { grep -c "已采用对端送来的对象.*kind=$2" "$W/$1.qiaod.log" 2>/dev/null || true; }   # 节点 种类 → 行数

say "== 0 搭建：建网、网关、三台设备、状态签名器；qiaod 为故障注入构建"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
wait_proof a && wait_proof b && wait_proof c || bad "三台设备没有都拿到状态证明"
grep -q "故障注入构建" "$W/a.qiaod.log" && ok "qiaod 启动时写明这是故障注入构建（-tags qiaofault）" || bad "qiaod 日志里没有故障注入构建的说明"
PORTS=(7101 7102 7103 7111 7112 7113 7114 7115 7116)
python3 - "${DEV[a]}" "${DEV[b]}" "${DEV[c]}" "${PORTS[@]}" >"$W/policy.json" <<'PY'
import json,sys
a,b,c=sys.argv[1:4]
rules=[{"src":a,"dst":b,"proto":"tcp","port":22},{"src":b,"dst":c,"proto":"tcp","port":8443}]
for p in map(int,sys.argv[4:]):
    rules+=[{"src":a,"dst":b,"proto":"tcp","port":p},{"src":a,"dst":b,"proto":"udp","port":p+100}]
print(json.dumps({"rules":rules}))
PY
pv() { ctl "$1" rules --json | jget policy_version; }
v="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/policy.json" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
for _ in $(seq 150); do [ "$(pv a)" = "$v" ] && [ "$(pv b)" = "$v" ] && [ "$(pv c)" = "$v" ] && break; sleep 0.2; done
[ "$(pv a)" = "$v" ] && [ "$(pv b)" = "$v" ] && [ "$(pv c)" = "$v" ] || bad "策略第 $v 版没有到达三端"
serve_flows "${PORTS[@]}"
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}；中央规则 A→B tcp/22、B→C tcp/8443，及每轮一对 A→B 的 TCP/UDP 端口"
# 第 1～4 步全程在 A、B 的物理口上抓包。
ip netns exec "$A" python3 test/integration/m0a/sniff.py eth0 3600 "$MARK" "$OUT/interrupt-sniff-a-eth0.json" & SNA=$!; PIDS+=($SNA)
ip netns exec "$B" python3 test/integration/m0a/sniff.py eth0 3600 "$MARK" "$OUT/interrupt-sniff-b-eth0.json" & SNB=$!; PIDS+=($SNB)

# 一条入站申请：A 申请 A→B tcp/p 与 udp/p+100，B 都还没批。打印两个编号。
req_pair() { local t u; t="$(request a "${DEV[b]}" "$1" --for 8h)"; u="$(ctl a request --to "${DEV[b]}" --proto udp --port $(($1 + 100)) --for 8h --json | jget request_id)"
  wait_row b in "$t" state pending 15 && wait_row b in "$u" state pending 15 || bad "端口 $1 的申请没到 B"; echo "$t $u"; }
grant_pair() { # 端口 → 打印 TCP、UDP 两个编号；两条都生效
  local ids t u; ids="$(req_pair "$1")"; t="${ids% *}"; u="${ids#* }"
  approve b "$t" --for 8h >/dev/null && approve b "$u" --for 8h >/dev/null || bad "端口 $1 批准失败"
  wait_row a out "$t" effective true 15 && wait_row a out "$u" effective true 15 || bad "端口 $1 没有生效"
  echo "$t $u"
}

say "== 1 放宽途中中断（T31：写入决定 / 应用规则 / 签发回执）"
i=0
for f in approve-written approve-applied approve-receipt; do
  p=${PORTS[$i]}; i=$((i + 1))
  ids="$(req_pair "$p")"; t="${ids% *}"; u="${ids#* }"
  approve b "$u" --for 8h >/dev/null; wait_row a out "$u" effective true 15 || bad "$f：UDP 那条没有生效"
  start_flows "$p"
  with_fault b "$f"
  r="$(rc approve b "$t" --for 8h)"
  wait_dead b || bad "$f：B 没有在注入点退出"
  seen=no; for _ in $(seq 20); do [ "$(row a out "$t" effective)" = true ] && seen=yes; sleep 0.1; done
  [ "$seen" = no ] && silent "$p" 1 && ok "$f：B 批准途中崩溃（批准命令退出码 $r）；崩溃期间 A 没有出现“已允许”，TCP 与 UDP 都不通" || bad "$f：崩溃期间 A 显示 effective=$seen 或仍有交付"
  start_qiaod b
  wait_row a out "$t" effective true 20 && flowing "$p" 3 \
    && ok "$f：B 重启后按已落盘的批准补完：读回放行 → 签回执 → A 收到回执才显示已允许，业务通（B 的记录 $(state b in "$t")，applied=$(row b in "$t" applied)）" \
    || bad "$f：重启后 A=$(row a out "$t" effective) B=$(state b in "$t")/$(row b in "$t" applied)"
  stop_flows "$p"
done

say "== 2 收紧途中中断（T31：封住 / 写入决定 / 应用规则；TCP 与 UDP 持续流）"
for f in deny-blocked deny-written deny-applied; do
  p=${PORTS[$i]}; i=$((i + 1))
  ids="$(grant_pair "$p")"; t="${ids% *}"; u="${ids#* }"
  start_flows "$p"
  with_fault b "$f"
  flowing "$p" 5 || bad "$f：B 重启后业务没恢复"
  r="$(rc ctl b withdraw --id "$t")"; r2="$(rc ctl b withdraw --id "$u")"   # 第一条就会让 B 崩溃；第二条连不上
  wait_dead b || bad "$f：B 没有在注入点退出"
  silent "$p" 1.5 && ok "$f：B 撤回途中崩溃（撤回命令退出码 $r）；之后 TCP 与 UDP 都没有交付" || bad "$f：崩溃后仍有交付"
  start_qiaod b; wait_proof b || true
  case "$f" in
  deny-blocked)
    # 只封了闸门、决定没落盘：操作者看到失败（没有“已撤回”），重启后按库里的批准恢复放行，须再撤回一次。
    [ "$r" != 0 ] && [ "$(state b in "$t")" = approved ] && flowing "$p" 5 \
      && ok "$f：决定没落盘——撤回命令报失败，B 重启后按库里的批准恢复放行（规格 L279“不确认撤回已持久保存”；操作者须再撤回）" \
      || bad "$f：退出码 $r，B 的记录 $(state b in "$t")"
    ctl b withdraw --id "$t" >/dev/null; ctl b withdraw --id "$u" >/dev/null
    silent "$p" 1.5 && ok "$f：再撤回一次后 TCP 与 UDP 都停" || bad "$f：再撤回后仍有交付" ;;
  *)
    ctl b withdraw --id "$u" >/dev/null   # UDP 那条照常撤回
    [ "$(state b in "$t")" = withdrawn ] && silent "$p" 2 \
      && ok "$f：撤回已落盘——B 重启后仍阻断，TCP 与 UDP 都没有交付（撤回命令当时报失败：$r）" || bad "$f：B 重启后 $(state b in "$t")"
    wait_row a out "$t" state withdrawn 15 && ok "$f：留在待发队列里的通知在 B 重启后送达，A 显示已撤回" || bad "$f：A 仍是 $(state a out "$t")"
    for _ in $(seq 50); do stage_text b in "$t" | grep -q "通知已送达" && break; sleep 0.2; done
    stage_text b in "$t" | grep -q "本机已阻断 · 通知已送达" && ok "$f：B 显示“$(stage_text b in "$t")”" || bad "$f：B 的阶段文字 $(stage_text b in "$t")" ;;
  esac
  stop_flows "$p"
done

say "== 3 通知已被 A 收下、B 还没出队时崩溃（notice-sent）"
p=${PORTS[$i]}; i=$((i + 1))
ids="$(grant_pair "$p")"; t="${ids% *}"; u="${ids#* }"
ctl b withdraw --id "$u" >/dev/null
wait_row a out "$u" state withdrawn 15 || bad "notice-sent：UDP 那条的通知没送到 A"   # 待发队列先清空：否则重启时就在注入点崩溃
start_flows "$p"
with_fault b notice-sent
for _ in $(seq 50); do [ "$(tcount "$p")" != 0 ] && break; sleep 0.1; done
n0="$(adopted a 拒绝或撤回)"
r="$(rc ctl b withdraw --id "$t")"
wait_dead b || bad "notice-sent：B 没有在注入点退出"
[ "$r" = 0 ] && [ "$(state a out "$t")" = withdrawn ] && ok "notice-sent：撤回命令成功；A 收下通知、显示已撤回之后 B 才崩溃（通知还在 B 的待发队列里）" || bad "notice-sent：退出码 $r，A $(state a out "$t")"
start_qiaod b; wait_proof b || true
for _ in $(seq 50); do stage_text b in "$t" | grep -q "通知已送达" && break; sleep 0.2; done
n1="$(adopted a 拒绝或撤回)"
stage_text b in "$t" | grep -q "通知已送达" && [ "$(state a out "$t")" = withdrawn ] && [ "$(row a out "$t" effective)" = false ] && silent "$p" 2 && [ $((n1 - n0)) = 1 ] \
  && ok "notice-sent：B 重启后重送同一份通知，A 收到重复件不改变任何东西（A 采用决定的日志只有 1 条），仍不放行；B 显示“$(stage_text b in "$t")”" \
  || bad "notice-sent：B $(stage_text b in "$t")，A $(state a out "$t")/$(row a out "$t" effective)，A 采用次数 $((n1 - n0))"
stop_flows "$p"

say "== 4 来源端取消途中崩溃（cancel-written）"
p=${PORTS[$i]}; i=$((i + 1))
ids="$(grant_pair "$p")"; t="${ids% *}"; u="${ids#* }"
start_flows "$p"
with_fault a cancel-written
flowing "$p" 5 || bad "cancel-written：A 重启后业务没恢复"
r="$(rc ctl a request --cancel "$t")"
wait_dead a || bad "cancel-written：A 没有在注入点退出"
silent "$p" 1.5 || bad "cancel-written：崩溃后仍有交付"
start_qiaod a; wait_proof a || true
ctl a request --cancel "$u" >/dev/null   # UDP 那条照常取消
[ "$(state a out "$t")" = cancelled ] && silent "$p" 2 && ok "cancel-written：取消已落盘——A 重启后仍是已取消，业务不通（取消命令当时报失败：$r）" || bad "cancel-written：A $(state a out "$t")"
wait_row b in "$t" state cancelled 15 && ok "cancel-written：A 重启后把取消送到 B，B 的记录为已取消" || bad "cancel-written：B $(state b in "$t")"
stop_flows "$p"

say "== 5 物理口上没有受保护业务的明文"
kill -TERM "$SNA" "$SNB" 2>/dev/null || true; wait "$SNA" "$SNB" 2>/dev/null || true
ha="$(jget marker_hits <"$OUT/interrupt-sniff-a-eth0.json")"; hb="$(jget marker_hits <"$OUT/interrupt-sniff-b-eth0.json")"
ua="$(jget udp_frames <"$OUT/interrupt-sniff-a-eth0.json")"; ub="$(jget udp_frames <"$OUT/interrupt-sniff-b-eth0.json")"
[ "$ha" = 0 ] && [ "$hb" = 0 ] && [ "$ua" -gt 100 ] && [ "$ub" -gt 100 ] \
  && ok "第 1～4 步全程（含 B、A 的每次崩溃与重启）：A、B 物理口上分别抓到 $ua、$ub 个 UDP 帧，UDP 业务的明文标记出现 0 次" \
  || bad "物理口抓包：A 标记 $ha 次 / UDP $ua，B 标记 $hb 次 / UDP $ub"

say "== 6 B 开启转发：解密后目的不是 B 自己的包不被转发（CL-04）"
in_ns "$B" sysctl -qw net.ipv4.ip_forward=1
THIRD="$(lab_ip c)"   # 第三方：C 的物理地址，B 经物理口直接可达
ip netns exec "$C" python3 "$LIB/udpflow.py" recv "$THIRD" 7777 "$W/third.log" & PIDS+=($!)
in_ns "$B" ping -c 1 -W 1 "$THIRD" >/dev/null && ok "B 的 ip_forward=1，B 经物理口能到第三方 $THIRD" || bad "B 到不了第三方"
stop_qiaod a
in_ns "$A" nft delete table inet qiao_guard 2>/dev/null || true
ip netns exec "$A" "$BIN/rogue" --dir "$W/a" --unlock-file "$W/unlock" --listen "$AIP:4300" --tun rogue0 \
  --peer "${VIP[b]}=$BIP:4242" --route "$THIRD/32=${VIP[b]}" >"$W/rogue.log" 2>&1 & ROGUE=$!; PIDS+=($ROGUE)
for _ in $(seq 50); do in_ns "$A" ip link show rogue0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
in_ns "$A" ip route get "$THIRD" | grep -q rogue0 && ok "A 上起了不带 qiao 策略层的隧道节点（A 自己的身份），到 $THIRD 的包经它交给 B" || bad "rogue 路由：$(in_ns "$A" ip route get "$THIRD")"
ip netns exec "$B" python3 test/integration/m0a/sniff.py eth0 6 "$MARK" "$OUT/interrupt-forward-b-eth0.json" & S1=$!
ip netns exec "$B" python3 test/integration/m0a/sniff.py qiao0 6 "$MARK" "$OUT/interrupt-forward-b-qiao0.json" & S2=$!
ip netns exec "$A" timeout 5 python3 "$LIB/udpflow.py" send "$THIRD" 7777 0.02 "$MARK" "$W/third.state" || true
wait "$S1" "$S2" || true
sent="$(awk '{print $1}' "$W/third.state")"; got="$(awk '{print $2}' "$W/third.log" 2>/dev/null || echo 0)"
hb="$(jget marker_hits <"$OUT/interrupt-forward-b-eth0.json")"; hq="$(jget marker_hits <"$OUT/interrupt-forward-b-qiao0.json")"; ub="$(jget udp_frames <"$OUT/interrupt-forward-b-eth0.json")"
# 包确实经隧道到了 B：B 物理口上的 UDP 帧（含 B 与 G、C 之间的常规流量）不少于 A 发出的九成。
[ "$got" = 0 ] && [ "$hb" = 0 ] && [ "$hq" = 0 ] && [ "$ub" -ge $(( sent * 9 / 10 )) ] \
  && ok "A 发出 $sent 个内层目的为 $THIRD 的包，都加密经隧道送到 B（B 物理口收到隧道 UDP 帧 $ub 个）：第三方收到 0 个；B 的 qiao0 与物理口上都没有出现这些包" \
  || bad "转发：A 发出 $sent，B 物理口隧道帧 $ub，第三方收到 $got，B 物理口标记 $hb，qiao0 标记 $hq"
note "丢弃发生在上游防火墙：内层目的不在 B 的证书网络里（third_party/nebula/firewall.go 的 ErrInvalidLocalIP），包到不了闸门；闸门对目的地址另有一道检查（gate.allowIn 的 DropInDst）"
kill "$ROGUE" 2>/dev/null || true; wait "$ROGUE" 2>/dev/null || true
in_ns "$B" sysctl -qw net.ipv4.ip_forward=0
start_qiaod a; wait_proof a || bad "A 恢复后没拿到状态证明"

say "== 7 撤回写库失败（规格 L279）"
p=${PORTS[$i]}; i=$((i + 1))
stop_qiaod b
cp -a "$W/b" "$W/b.saved"
mount -t tmpfs -o size=24m tmpfs "$TMPFS"
cp -a "$W/b.saved/." "$TMPFS/"
start_qiaod b; wait_proof b || bad "B 换到 tmpfs 后没拿到状态证明"
ids="$(grant_pair "$p")"; t="${ids% *}"; u="${ids#* }"
start_flows "$p"; flowing "$p" 3 || bad "写库失败一节：业务没通"
dd if=/dev/zero of="$TMPFS/fill" bs=64k 2>/dev/null || true
df -h "$TMPFS" | tail -1 >>"$LOG"
r="$(rc ctl b withdraw --id "$t")"; msg="$(tail -1 "$W/last.out" | sed 's/^qiaoctl：//')"
tsilent "$p" 1.5 && ok "B 的状态目录写满后撤回 TCP 那条：阻断照样生效，TCP 没有交付" || bad "写满后撤回：TCP 仍有交付"
uflowing "$p" 1 && ok "UDP 那条没撤回，照常交付（写不进只封被撤回的那条）" || bad "写满后撤回：UDP 那条也停了"
[ "$r" != 0 ] && echo "$msg" | grep -q "没能写入本机库" && ok "撤回命令报未完成：$(echo "$msg" | trunc 90)" || bad "撤回命令：退出码 $r，$msg"
[ "$(state b in "$t")" = approved ] && stage_text b in "$t" | grep -q "未完成" && ok "B 显示“$(stage_text b in "$t")”（库里仍是批准；内存里封住并每秒重写）" || bad "B：$(state b in "$t") / $(stage_text b in "$t")"
sleep 3; tsilent "$p" 1 || bad "写不进的几秒里 TCP 又通了"
rm -f "$TMPFS/fill"
wait_row b in "$t" state withdrawn 10 && ok "腾出空间后自动写入：B 的记录为已撤回" || bad "腾出空间后 B 仍是 $(state b in "$t")"
wait_row a out "$t" state withdrawn 15 && ok "随后通知送达 A，A 显示已撤回" || bad "A 仍是 $(state a out "$t")"
# 库写不进时重启。两种情形：
#   (a) 写满时 B 崩溃（SIGKILL，库的 -wal、-shm 留在盘上）再启动：库能打开、写不进 → 业务全部暂停，可写后自动恢复
#   (b) 正常停下（-shm 已删）再写满启动：SQLite 建不出 -shm，库打不开，qiaod 拒绝启动（不带任何规则起隧道）
halted() { [ -n "$(ctl b rules --json 2>/dev/null | jget halt 2>/dev/null)" ]; }
uflowing "$p" 1.5 || bad "UDP 那条在重启前就不通"
dd if=/dev/zero of="$TMPFS/fill" bs=64k 2>/dev/null || true
kill -9 "${QPID[b]}"; wait_dead b || bad "B 没退出"
ls "$TMPFS" | grep -q -- '-shm$' && note "(a) B 已被 SIGKILL，状态目录里留着 $(ls "$TMPFS" | grep -c -- '-wal$\|-shm$') 个 -wal/-shm 文件" || note "(a) B 已被 SIGKILL，状态目录里没有 -shm"
start_qiaod b
for _ in $(seq 50); do halted && break; kill -0 "${QPID[b]}" 2>/dev/null || break; sleep 0.2; done
if halted; then
  halt="$(ctl b rules --json | jget halt)"
  ! uflowing "$p" 2 && ok "(a) 写满时崩溃再启动：业务全部暂停（$(echo "$halt" | trunc 70)），已批准的 UDP 那条也不通" || bad "(a) 暂停时 UDP 仍有交付"
  ctl b peers >"$OUT/interrupt-halt-peers-b.txt" 2>&1 || true
  grep -q "全部暂停" "$OUT/interrupt-halt-peers-b.txt" && ok "(a) qiaoctl peers 显示“业务访问 全部暂停：…”（interrupt-halt-peers-b.txt）" || bad "(a) peers 没有显示暂停"
  rm -f "$TMPFS/fill"
  for _ in $(seq 30); do halted || break; sleep 0.2; done
  ! halted && uflowing "$p" 3 && ok "(a) 腾出空间后自动恢复，UDP 那条重新通" || bad "(a) 腾出空间后仍暂停"
else
  st="$(kill -0 "${QPID[b]}" 2>/dev/null && echo 在运行 || echo 已退出)"
  bad "(a) 写满时崩溃再启动：qiaod $st，状态里没有暂停（$(tail -2 "$W/b.qiaod.log" | trunc 120)）"
  rm -f "$TMPFS/fill"; restart b
fi
stop_qiaod b
dd if=/dev/zero of="$TMPFS/fill" bs=64k 2>/dev/null || true
ls "$TMPFS" | grep -q -- '-shm$' && note "(b) 正常停下后状态目录里仍有 -shm" || true
start_qiaod b
wait_dead b && { ! uflowing "$p" 2; } \
  && ok "(b) 正常停下、写满后启动：qiaod 拒绝启动（$(grep -v '^$' "$W/b.qiaod.log" | tail -1 | trunc 90)），业务不通" \
  || bad "(b) 写满后启动：qiaod $(kill -0 "${QPID[b]}" 2>/dev/null && echo 在运行 || echo 已退出)"
rm -f "$TMPFS/fill"
start_qiaod b; wait_proof b || bad "(b) 腾出空间后 B 没拿到状态证明"
uflowing "$p" 3 && ok "(b) 腾出空间、再启动后恢复，UDP 那条重新通" || bad "(b) 腾出空间后 UDP 没恢复"
stop_flows "$p"
stop_qiaod b
cp -a "$TMPFS/." "$W/b.saved/"
umount "$TMPFS"; rm -rf "$W/b"; mv "$W/b.saved" "$W/b"
start_qiaod b; wait_proof b || bad "B 换回原目录后没拿到状态证明"

say "== 8 T06：G 整机断开，B 本地否决与主动通知（$ROUNDS 轮 SSH，$ROUNDS 轮模型 API）"
chmod 755 "$W" "$BIN"
mkdir -p "$W/ssh" /run/sshd; chmod 755 "$W/ssh"
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"; ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 644 "$W/ssh/authorized_keys"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no 2>>"$W/sshd.log" & PIDS+=($!)
SSH=(in_ns "$A" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 -o LogLevel=ERROR "root@${VIP[b]}")
TOKEN="lab-token-$(head -c 15 /dev/urandom | base64 | tr -d '/+=')"
printf '%s' "$TOKEN" >"$W/api.token"; chmod 600 "$W/api.token"
ip netns exec "$C" python3 "$LIB/modelapi.py" api "${VIP[c]}" 8443 "$W/api-cert" "$W/api.token" "$W/api-access.log" 2>>"$W/api.err" & PIDS+=($!)
for _ in $(seq 50); do [ -s "$W/api-cert/api.crt" ] && in_ns "$C" ss -ltn "sport = :8443" | grep -q LISTEN && break; sleep 0.1; done
ID22="$(grant a b 22 permanent)" || bad "A→B:22 授权失败"
IDBC="$(grant b c 8443 permanent)" || bad "B→C:8443 授权失败"
"${SSH[@]}" true && ok "A→B:22 真实 SSH 可登录；B→C:8443 已授权" || bad "SSH 登录失败"
ip netns exec "$B" python3 "$LIB/modelapi.py" client "${VIP[c]}" 8443 "$W/api-cert/api.crt" "$W/api.token" 0.02 "$W/api-client.log" & APIC=$!; PIDS+=($APIC)
ip netns exec "$B" python3 "$LIB/synwatch.py" qiao0 "$CTL" "$W/syn-b.log" & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/synwatch.py" qiao0 "$CTL" "$W/syn-c.log" & PIDS+=($!)
# 等一份新证明：G 断开后证明剩得越多，越能跑完全部轮次。
for _ in $(seq 400); do left=$(( $(ctl b rules --json | jget proof_valid_until) - $(date +%s) )); [ "$left" -ge 840 ] && break; sleep 0.25; done
stop_gw; ip link set qlab-g down
ok "G 整机断开（控制服务、发现、中继全部不可达）；B 的证明还剩 ${left} 秒"
: >"$W/ssh-rounds.csv"; : >"$W/api-rounds.csv"
for n in $(seq "$ROUNDS"); do
  wait_row a out "$ID22" effective true 10 || { say "    SSH 第 $n 轮：授权没恢复"; continue; }
  ( "${SSH[@]}" 'while :; do echo t; sleep 0.02; done' 2>/dev/null | python3 -u -c 'import sys,time
for l in sys.stdin: print(int(time.time()*1000), flush=True)' >"$W/ssh-$n.log" ) & SP=$!
  for _ in $(seq 50); do [ "$(wc -l 2>/dev/null <"$W/ssh-$n.log" || echo 0)" -ge 5 ] && break; sleep 0.1; done
  t0="$(ms)"; ctl b withdraw --id "$ID22" >/dev/null; t1="$(ms)"
  wait_row a out "$ID22" state withdrawn 5 || say "    SSH 第 $n 轮：A 5 秒内没收到撤回"
  sleep 0.3; te="$(ms)"
  kill "$SP" 2>/dev/null; pkill -f "ssh -i $W/ssh/id" 2>/dev/null || true; wait "$SP" 2>/dev/null || true
  echo "$n,$t0,$t1,$te" >>"$W/ssh-rounds.csv"
  ctl a request --submit "$ID22" >/dev/null; wait_row b in "$ID22" state pending 10 && approve b "$ID22" --for permanent >/dev/null || say "    SSH 第 $n 轮：重新授权失败"
done
for n in $(seq "$ROUNDS"); do
  wait_row b out "$IDBC" effective true 10 || { say "    API 第 $n 轮：授权没恢复"; continue; }
  ts="$(ms)"; for _ in $(seq 50); do [ "$(awk -v t="$ts" '$1>t && $2==200' "$W/api-client.log" | wc -l)" -ge 3 ] && break; sleep 0.1; done
  t0="$(ms)"; ctl c withdraw --id "$IDBC" >/dev/null; t1="$(ms)"
  wait_row b out "$IDBC" state withdrawn 5 || say "    API 第 $n 轮：B 5 秒内没收到撤回"
  sleep 0.3; te="$(ms)"
  echo "$n,$t0,$t1,$te" >>"$W/api-rounds.csv"
  ctl b request --submit "$IDBC" >/dev/null; wait_row c in "$IDBC" state pending 10 && approve c "$IDBC" --for permanent >/dev/null || say "    API 第 $n 轮：重新授权失败"
done
kill "$APIC" 2>/dev/null || true
python3 - "$W" "${VIP[a]}" "${VIP[b]}" "$OUT/interrupt-t06.csv" >"$W/t06.out" <<'PY'
import csv, datetime, glob, os, re, sys
w, va, vb, out = sys.argv[1:5]
def logtimes(path, kind):
    ts = []
    for l in open(path, encoding="utf-8", errors="replace"):
        if "已采用对端送来的对象" in l and "kind=" + kind in l:
            m = re.search(r"time=(\S+)", l)
            ts.append(int(datetime.datetime.fromisoformat(m.group(1)).timestamp() * 1000))
    return ts
def syns(path, dst):
    return [int(l.split()[0]) for l in open(path) if l.split()[2] == dst] if os.path.exists(path) else []
def first(xs, t):
    return next((x for x in xs if x >= t), None)
def pct(v, p):
    v = sorted(v); return v[min(len(v) - 1, int(round(p * (len(v) - 1))))]
res = {}
rows = [["业务", "轮次", "执行完成_ms", "最后交付_ms", "首次发出_ms", "对端验签更新_ms"]]
for name, rounds, last_of, syn, upd in (
    ("SSH A→B:22", "ssh-rounds.csv",
     lambda n, t0, te: [int(x) for x in open(f"{w}/ssh-{n}.log").read().split()],
     syns(f"{w}/syn-b.log", va), logtimes(f"{w}/a.qiaod.log", "拒绝或撤回")),
    ("模型 API B→C:8443", "api-rounds.csv",
     lambda n, t0, te: [int(l.split()[0]) for l in open(f"{w}/api-client.log") if l.split()[1] == "200" and t0 - 5000 <= int(l.split()[0]) <= te],
     syns(f"{w}/syn-c.log", vb), logtimes(f"{w}/b.qiaod.log", "拒绝或撤回"))):
    cols = {"done": [], "last": [], "send": [], "upd": []}
    miss = 0
    for r in csv.reader(open(f"{w}/{rounds}")):
        n, t0, t1, te = r[0], int(r[1]), int(r[2]), int(r[3])
        dl = last_of(n, t0, te)
        s, u = first(syn, t0), first(upd, t0)
        if not dl or s is None or u is None or u > te:
            miss += 1; continue
        vals = (t1 - t0, max(dl) - t0, s - t0, u - t0)
        for k, v in zip(("done", "last", "send", "upd"), vals):
            cols[k].append(v)
        rows.append([name, n, *vals])
    res[name] = (cols, miss)
with open(out, "w", newline="") as f:
    csv.writer(f).writerows(rows)
bad = False
for name, (c, miss) in res.items():
    if not c["done"]:
        print(f"{name}：没有有效轮次"); bad = True; continue
    fmt = lambda k: f"P50 {pct(c[k], .5)} / P95 {pct(c[k], .95)} / 最大 {max(c[k])}"
    print(f"{name}（{len(c['done'])} 轮有效，{miss} 轮缺数据）：执行完成 {fmt('done')}；最后交付 {fmt('last')}；首次发出 {fmt('send')}；对端验签更新 {fmt('upd')}（毫秒，均自操作开始计）")
    bad = bad or miss > 0 or pct(c["last"], .95) > 1000 or pct(c["done"], .95) > 1000
sys.exit(1 if bad else 0)
PY
t06=$?
while read -r l; do say "  $l"; done <"$W/t06.out"
[ "$t06" = 0 ] && ok "T06：两种业务在 G 断开时，本机执行与最后交付的 P95 都在 1 秒内（NFR-03），每轮都有通知发出与对端更新的时点（interrupt-t06.csv）" || bad "T06 测量：见上（门槛：最后交付与执行完成 P95 ≤ 1 秒，且每轮四个时点齐全）"
ip link set qlab-g up; start_gw

say "== 9 秘密"
grep -rl "$TOKEN" "$OUT" 2>/dev/null && bad "证据里出现了 API 令牌" || ok "证据目录里没有 API 令牌"
grep -l "$(cat "$W/unlock")" "$OUT"/* 2>/dev/null && bad "证据里出现了解锁材料" || ok "证据目录里没有解锁材料"
# B 的 qiaod 日志：在完整日志上查秘密。入库的副本去掉上游每次换规则都要刷一遍的三类 INFO 行
# （逐条防火墙规则、防火墙已换、证书已重读；qiaod 自己的“规则已更新”保留），完整日志的行数与 SHA-256 记在这里。
full="$W/b.qiaod.log"
grep -q "$TOKEN\|$(cat "$W/unlock")" "$full" && bad "B 的日志里出现了秘密" || ok "B 的 qiaod 完整日志里没有秘密"
grep -v 'level=INFO msg="\(Firewall rule added\|New firewall has been installed\|Client certificate(s) refreshed from disk\)"' "$full" >"$OUT/interrupt-b.qiaod.log" || true
note "B 的 qiaod 完整日志 $(wc -l <"$full") 行，SHA-256 $(sha256sum "$full" | cut -c1-64)，不入库；interrupt-b.qiaod.log 是去掉上述三类上游 INFO 行的副本，$(wc -l <"$OUT/interrupt-b.qiaod.log") 行"

say ""
[ "$FAILS" = 0 ] && say "结果：全部通过" || say "结果：$FAILS 项未通过"
exit "$FAILS"

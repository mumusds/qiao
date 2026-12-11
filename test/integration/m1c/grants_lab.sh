#!/usr/bin/env bash
# M1-C：端口授权与即时阻断。需要 root 与已启动的实验网（make lab-up）。
# S 管理端兼状态签名器，G 网关，A、B、C 端点。全部用编译出的命令操作。
#
# 核对（T05、T06、T27、T28、T30、T31 的实验网部分、X03、X05；POL-01～07、UX-06）：
#   1 申请 → 批准 → 生效回执 → 已允许；真实 SSH；方向、端口、设备粒度
#   2 草稿不外发；未批准与被拒时不显示已允许
#   3 G 停机时 B 在本机阻断：已建立的流与新连接立即停止（重复测量取 P95）；A 丢弃通知也成立
#   4 A 离线期间 B 阻断并重启：通知不丢，A 重连后失去“已允许”；重放旧回执不恢复
#   5 时长交集与到期即停；5a 缩短已批准的时长：两端同一截止，不能借旧回执或再缩短延长；
#     5b 并发的本机操作，申请说明随申请送到目的端（UX-02）
#   6 状态签名器停机：到最近一份证明的截止时间即停，重启端点不延后；恢复后自动恢复
#   7 中央规则删除后重建：旧同意不复用；无关规则变更不打扰已有同意
#   8 策略三态
#   9 端点重启后逐条重验再开放
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M1-C/lab}"
ROUNDS="${ROUNDS:-100}"
mkdir -p "$OUT"
LOG="$OUT/grants_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh

CTL=4243
now_ns() { date +%s%N; }
eff() { row "$1" "$2" "$3" effective; }          # 节点 out|in 编号 → true/false
state() { row "$1" "$2" "$3" state; }
flow_last() { cut -d' ' -f1 "$W/flow.log" 2>/dev/null || echo 0; }
flow_count() { cut -d' ' -f2 "$W/flow.log" 2>/dev/null || echo 0; }
wait_flow() { # 最长秒：等服务端收到新数据
  local c0; c0="$(flow_count)"
  for _ in $(seq $(( $1 * 20 ))); do [ "$(flow_count)" != "$c0" ] && return 0; sleep 0.05; done
  return 1
}
flow_stopped() { local c0; c0="$(flow_count)"; sleep "${1:-0.6}"; [ "$(flow_count)" = "$c0" ]; }
sim() { ctl "$1" simulate --direction "$2" --peer "$3" --port "$4" >/dev/null 2>&1 && echo allow || echo deny; }

say "== 0 搭建：建网、网关、三台设备、状态签名器"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"

# B 上的真实 SSH 服务，只监听组网地址；A 用密钥登录。
mkdir -p "$W/ssh" /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 600 "$W/ssh/authorized_keys"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no 2>>"$W/sshd.log" & PIDS+=($!)
SSH=(in_ns "$A" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 -o LogLevel=ERROR "root@${VIP[b]}")
for p in 9000 9001 9002; do ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" $p & PIDS+=($!); done
ip netns exec "$C" python3 "$LIB/tcp.py" serve "${VIP[c]}" 8443 & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 22 & PIDS+=($!)
ip netns exec "$B" python3 "$LIB/flow.py" serve "${VIP[b]}" 9100 "$W/flow.log" & PIDS+=($!)

policy() { # 是否包含 9002 规则
  cat >"$W/policy.json" <<JSON
{"rules":[
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":22,"max":"8h"},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9000},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9001,"max":"20s"},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9100}$( [ "$1" = with9002 ] && echo ",
 {\"src\":\"${DEV[a]}\",\"dst\":\"${DEV[b]}\",\"proto\":\"tcp\",\"port\":9002}" ),
 {"src":"${DEV[b]}","dst":"${DEV[c]}","proto":"tcp","port":8443}
]}
JSON
  publish "$W/policy.json"
}
policy with9002
sleep 4
# 网关只把签名器核对过、带本机证明的视图发给设备（ADR 0026）：签名器从未运行时，设备既没有策略也没有证明
[ "$(ctl a rules --json | jget proof_valid_until)" = 0 ] && [ "$(ctl a rules --json | jget policy_version)" = 0 ] && ok "签名器未运行：设备没有策略也没有状态证明，业务全部暂停" || bad "没有签名器却有策略或证明"
start_signer
for _ in $(seq 100); do [ "$(ctl a rules --json | jget proof_valid_until)" != 0 ] && [ "$(ctl b rules --json | jget proof_valid_until)" != 0 ] && [ "$(ctl c rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.2; done
[ "$(ctl a rules --json | jget proof_valid_until)" != 0 ] && ok "签名器启动后设备取得策略与状态证明" || bad "设备没有取得状态证明"
r="$(rc ctl a request --to "${DEV[b]}" --port 9000 --draft --json)"; DRAFT0="$(jget request_id <"$W/last.out" 2>/dev/null || true)"
wait_path a "${VIP[b]}" direct 20 >/dev/null || true

say "== 1 申请 → 批准 → 生效回执 → 已允许（T05）"
"${SSH[@]}" true 2>/dev/null && bad "没有授权却能 SSH" || ok "中央规则已有、无人申请与批准：SSH 不通（默认拒绝）"
[ "$(sim a out "${VIP[b]}" 22)" = deny ] && ok "simulate 与实际一致：不放行" || bad "simulate 说放行"
ID22="$(request a "${DEV[b]}" 22 --for 8h)"
wait_row b in "$ID22" state pending 15 && ok "A 提交申请，B 的入口出现待处理" || bad "B 没有收到申请"
[ "$(state a out "$ID22")" = requested ] && [ "$(eff a out "$ID22")" = false ] && ok "B 批准之前 A 显示“已申请”，不显示已允许" || bad "批准前 A 的状态是 $(state a out "$ID22")"
"${SSH[@]}" true 2>/dev/null && bad "B 未批准却能 SSH" || ok "B 未批准：SSH 不通"
approve b "$ID22" --for 8h >/dev/null
wait_row a out "$ID22" effective true 15 && ok "B 批准并生效后，A 验证回执并显示已允许" || bad "A 没有变为已允许：$(ctl a request)"
out="$("${SSH[@]}" 'echo qiao-ssh-ok' 2>&1 || true)"
[ "$out" = qiao-ssh-ok ] && ok "真实 SSH：A 登录 B（tcp/22）并执行命令成功" || bad "SSH 失败：$out"
[ "$(sim a out "${VIP[b]}" 22)" = allow ] && [ "$(sim b in "${VIP[a]}" 22)" = allow ] && ok "simulate 与实际一致：两侧都放行" || bad "simulate 与实际不一致"
send b "${VIP[a]}" 22 x 1 >/dev/null 2>&1 && bad "反向 B→A tcp/22 连通" || ok "反向 B→A tcp/22 不通（授权有方向）"
send a "${VIP[b]}" 9000 x 1 >/dev/null 2>&1 && bad "未申请的 9000 连通" || ok "同一对设备的其他端口（9000，有中央规则但未申请）不通"
send a "${VIP[c]}" 8443 x 1 >/dev/null 2>&1 && bad "A→C 连通" || ok "A→C 不通（没有中央规则）"
IDBC="$(grant b c 8443 1h)" && send b "${VIP[c]}" 8443 hello 2 >/dev/null && ok "B→C tcp/8443 同样流程后连通" || bad "B→C 8443 未连通（$IDBC）"
send c "${VIP[b]}" 9000 x 1 >/dev/null 2>&1 && bad "C→B 连通" || ok "C→B 不通"
ctl a rules >"$OUT/rules-a.txt"; ctl b rules >"$OUT/rules-b.txt"; ctl c rules >"$OUT/rules-c.txt"
grep -q "${VIP[c]}" "$OUT/rules-a.txt" && bad "A 的规则里出现了与它无关的 C" || ok "rules 只显示与本机有关的规则（A 看不到 B→C）"

say "== 2 草稿、拒绝（T27）"
[ -n "$DRAFT0" ] && [ "$(state a out "$DRAFT0")" = draft ] && [ -z "$(state b in "$DRAFT0")" ] && ok "草稿只在 A 本机，B 没有收到" || bad "草稿状态：A=$(state a out "$DRAFT0") B=$(state b in "$DRAFT0")"
ctl a request --cancel "$DRAFT0" >/dev/null && [ -z "$(state a out "$DRAFT0")" ] && ok "草稿可直接删除" || bad "删除草稿"
ID9002="$(request a "${DEV[b]}" 9002)"; wait_row b in "$ID9002" state pending 15 || bad "9002 申请未到 B"
ctl b deny --id "$ID9002" >/dev/null
wait_row a out "$ID9002" state denied 15 && [ "$(eff a out "$ID9002")" = false ] && ok "B 拒绝：A 显示已拒绝" || bad "拒绝后 A 的状态是 $(state a out "$ID9002")"
send a "${VIP[b]}" 9002 x 1 >/dev/null 2>&1 && bad "被拒后连通" || ok "被拒的端口不通"
[ "$(rc approve b "$ID9002")" != 0 ] && ok "已拒绝的修订不能再批准（须由来源端重新提交）" || bad "已拒绝的修订被批准"
ctl a request --submit "$ID9002" >/dev/null; wait_row b in "$ID9002" state pending 15 || bad "重新提交未到 B"
approve b "$ID9002" --for permanent >/dev/null; wait_row a out "$ID9002" effective true 15 && send a "${VIP[b]}" 9002 x 2 >/dev/null && ok "来源端重新提交、B 重新批准后连通" || bad "重新提交后未连通"

say "== 3 G 停机时 B 在本机阻断（T06）"
IDF="$(grant a b 9100 permanent)" || bad "9100 授权失败"
ip netns exec "$A" python3 "$LIB/flow.py" pump "${VIP[b]}" 9100 0.005 "$W/pump.state" & PIDS+=($!)
wait_flow 10 || bad "长连接流量没有建立"
( "${SSH[@]}" 'while true; do echo tick; sleep 0.1; done' >"$W/ssh.stream" 2>/dev/null || true ) & SSHLONG=$!
sleep 1.5
[ "$(wc -l <"$W/ssh.stream")" -gt 5 ] && ok "一条 SSH 长会话在持续输出" || bad "SSH 长会话没有输出"
stop_gw; ip link set qlab-g down
ok "G 整机断开（控制服务、发现、中继全部不可达）"
n0="$(wc -l <"$W/ssh.stream")"
ctl b withdraw --id "$ID22" >/dev/null
sleep 1; n1="$(wc -l <"$W/ssh.stream")"; sleep 1.5; n2="$(wc -l <"$W/ssh.stream")"
[ "$n2" = "$n1" ] && ok "B 阻断 tcp/22：已建立的 SSH 会话不再有数据交付（阻断前 $n0 行，之后停在 $n1 行）" || bad "SSH 会话仍在输出（$n1 → $n2）"
"${SSH[@]}" true 2>/dev/null && bad "阻断后新 SSH 连接成功" || ok "阻断后新的 SSH 连接不通"
wait_row a out "$ID22" state withdrawn 10 && ok "G 不在时，A 经端到端隧道直接收到 B 的撤回通知，失去“已允许”" || bad "A 没有收到撤回通知：$(state a out "$ID22")"
kill $SSHLONG 2>/dev/null || true; pkill -f "ssh -i $W/ssh/id" 2>/dev/null || true

say "  重复 $ROUNDS 轮：B 执行阻断 → 测量命令返回后是否还有数据被交付"
: >"$OUT/block-latency.csv"; echo "round,cmd_ms,after_return_ms" >>"$OUT/block-latency.csv"
late=0; fail_round=0
for i in $(seq "$ROUNDS"); do
  wait_flow 10 || { fail_round=$((fail_round+1)); say "    第 $i 轮：流量未恢复"; }
  t0="$(now_ns)"
  ctl b withdraw --id "$IDF" >/dev/null
  t1="$(now_ns)"
  sleep 0.35; l1="$(flow_last)"; c1="$(flow_count)"; sleep 0.35; c2="$(flow_count)"
  [ "$c1" = "$c2" ] || late=$((late+1))
  after=$(( (l1 - t1) / 1000000 )); [ "$after" -lt 0 ] && after=0
  echo "$i,$(( (t1 - t0) / 1000000 )),$after" >>"$OUT/block-latency.csv"
  ctl a request --submit "$IDF" >/dev/null
  wait_row b in "$IDF" state pending 10 || { fail_round=$((fail_round+1)); continue; }
  approve b "$IDF" --for permanent >/dev/null || fail_round=$((fail_round+1))
done
python3 - "$OUT/block-latency.csv" >"$W/p95.out" <<'PY'
import csv,sys
rows=list(csv.DictReader(open(sys.argv[1])))
def pct(v,p):
    v=sorted(v); return v[min(len(v)-1,int(round(p*(len(v)-1))))]
cmd=[int(r["cmd_ms"]) for r in rows]; aft=[int(r["after_return_ms"]) for r in rows]
print(f"{len(rows)} 轮：阻断命令耗时 P50={pct(cmd,.5)}ms P95={pct(cmd,.95)}ms 最大={max(cmd)}ms；命令返回后仍有数据交付的时间 P95={pct(aft,.95)}ms 最大={max(aft)}ms")
sys.exit(0 if pct(cmd,.95)+pct(aft,.95)<=1000 else 1)
PY
p95rc=$?
[ "$p95rc" = 0 ] && [ "$late" = 0 ] && [ "$fail_round" = 0 ] && ok "$(cat "$W/p95.out")；阻断后 0.35 秒起再无交付的轮数 $((ROUNDS-late))/$ROUNDS（门槛：P95 ≤ 1 秒）" \
  || bad "阻断测量：$(cat "$W/p95.out")；迟到 $late 轮，流程失败 $fail_round 轮"
wait_flow 10 || bad "最后一轮后流量未恢复"

say "  A 丢弃 B 的通知时"
in_ns "$A" nft -f - <<NFT
table inet lab_block {
  chain in { type filter hook input priority 0;
    iifname "qiao0" tcp dport $CTL drop
  }
}
NFT
ctl b withdraw --id "$IDF" >/dev/null
flow_stopped 0.8 && ok "A 收不到通知（控制端口被丢弃）：B 的阻断照样立即生效，已建立的流停止" || bad "A 不确认时流量仍在交付"
[ "$(state a out "$IDF")" = allowed ] && note "此时 A 仍显示旧状态（它没收到通知）；数据面以 B 为准，A 的包到 B 被丢弃"
in_ns "$A" nft delete table inet lab_block
wait_row a out "$IDF" state withdrawn 15 && ok "通知留在 B 的待发队列里重送：通路恢复后 A 收到并失去“已允许”" || bad "通路恢复后 A 仍是 $(state a out "$IDF")"
ip link set qlab-g up; start_gw; sleep 2

say "== 4 A 离线期间 B 阻断并重启；旧回执重放（T06）"
ctl a request --submit "$IDF" >/dev/null; wait_row b in "$IDF" state pending 10; approve b "$IDF" --for permanent >/dev/null
wait_row a out "$IDF" effective true 10 && wait_flow 10 || bad "重新授权 9100 失败"
python3 - "$W/a/grants.db" "$IDF" >"$W/old-receipt.hex" <<'PY'
import sqlite3,sys
c=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True)
print(c.execute("select notice_raw from outbound where request_id=?",(sys.argv[2],)).fetchone()[0].hex())
PY
python3 - "$W/a/grants.db" "$IDF" >"$W/old-request.hex" <<'PY'
import sqlite3,sys
c=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True)
print(c.execute("select request_raw from outbound where request_id=?",(sys.argv[2],)).fetchone()[0].hex())
PY
stop_qiaod a
ok "A 离线（服务停止）"
ctl b withdraw --id "$IDF" >/dev/null
stop_qiaod b; start_qiaod b
sleep 2
[ "$(state b in "$IDF")" = withdrawn ] && [ "$(eff b in "$IDF")" = false ] && ok "B 重启后仍然阻断（决定已落盘）" || bad "B 重启后状态 $(state b in "$IDF")"
start_qiaod a
wait_row a out "$IDF" state withdrawn 30 && ok "A 重连后收到 B 重启前留下的撤回通知（待发队列未丢），失去“已允许”" || bad "A 重连后状态 $(state a out "$IDF")"
flow_stopped 1 && ok "A 重连后流量没有恢复" || bad "A 重连后流量恢复了"
r="$(in_ns "$B" python3 "$LIB/inject.py" "${VIP[b]}" "${VIP[a]}" $CTL 3 "$W/old-receipt.hex" || true)"
sleep 1
[ "$r" = "status=2 reply=0" ] && [ "$(state a out "$IDF")" = withdrawn ] && [ "$(eff a out "$IDF")" = false ] && ok "从 B 的地址向 A 重放撤回之前的旧回执：A 拒绝（$r），仍是已撤回" || bad "重放旧回执：$r，A 状态 $(state a out "$IDF")"
r="$(in_ns "$C" python3 "$LIB/inject.py" "${VIP[c]}" "${VIP[b]}" $CTL 1 "$W/old-request.hex" || true)"
sleep 0.5
[ "$r" != "status=0 reply=0" ] && [ "$(state b in "$IDF")" = withdrawn ] && ok "C 把 A 的旧申请转送给 B：不被采用（$r），B 仍阻断" || bad "C 冒送 A 的申请：$r"
r="$(in_ns "$C" python3 "$LIB/inject.py" "${VIP[c]}" "${VIP[a]}" $CTL 3 "$W/old-receipt.hex" || true)"
[ "$r" = unreachable ] && ok "C 与 A 之间没有规则：连 A 的控制端口都到不了" || bad "C 连到了 A 的控制端口：$r"
flow_stopped 1 && ok "以上重放之后流量仍未恢复" || bad "重放后流量恢复"

say "== 5 时长交集与到期（T28、UX-06）"
ID9001="$(request a "${DEV[b]}" 9001 --for 8h)"; wait_row b in "$ID9001" state pending 10
approve b "$ID9001" --for 1h >/dev/null; wait_row a out "$ID9001" effective true 10 || bad "9001 未生效"
nb="$(row a out "$ID9001" not_before)"; na="$(row a out "$ID9001" not_after)"
[ $((na - nb)) = 20 ] && ok "A 申请 8 小时、B 选 1 小时、中央上限 20 秒：实际截止取三者最短（$((na - nb)) 秒；上限为便于实测设为 20 秒）" || bad "截止间隔 $((na - nb)) 秒"
[ "$(rc approve b "$ID9001" --for permanent)" = 0 ] && [ "$(row b in "$ID9001" not_after)" = "$na" ] && ok "重复批准不重置截止时间" || bad "重复批准改变了截止"
send a "${VIP[b]}" 9001 x 2 >/dev/null && ok "到期前连通" || bad "到期前不通"
while [ "$(date +%s)" -lt "$na" ]; do sleep 0.2; done; sleep 1.2
send a "${VIP[b]}" 9001 x 1 >/dev/null 2>&1 && bad "到期后仍连通" || ok "截止时间过后 1.2 秒内已不通"
[ "$(eff a out "$ID9001")" = false ] && [ "$(eff b in "$ID9001")" = false ] && ok "两侧都显示不再放行（$(ctl a rules | grep "$ID9001" | sed 's/.*← //')）" || bad "到期后仍显示放行"
send a "${VIP[b]}" 9002 x 2 >/dev/null && ok "另一条永久批准不受影响" || bad "永久批准受影响"

say "== 5a 缩短已批准的时长（UX-07；规格 L210、L243、L366）"
python3 - "$W/a/grants.db" "$ID9002" >"$W/perm-receipt.hex" <<'PY'
import sqlite3,sys
c=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True)
print(c.execute("select notice_raw from outbound where request_id=?",(sys.argv[2],)).fetchone()[0].hex())
PY
nb0="$(row b in "$ID9002" not_before)"
t0="$(date +%s)"; r="$(rc ctl b shorten --id "$ID9002" --for 1h)"; t1="$(date +%s)"
[ "$r" = 0 ] || bad "缩短失败（$r）：$(cat "$W/last.out")"
nab="$(row b in "$ID9002" not_after)"
[ "$nab" -ge $((t0 + 3600)) ] && [ "$nab" -le $((t1 + 3600)) ] && [ "$(row b in "$ID9002" not_before)" = "$nb0" ] && ok "B 把永久的 9002 缩短为从现在起 1 小时：截止 $nab，起点不变" || bad "B 缩短后截止 $nab、起点 $(row b in "$ID9002" not_before)"
wait_row a out "$ID9002" not_after "$nab" 10 && [ "$(row a out "$ID9002" not_before)" = "$nb0" ] && ok "A 收到序号更高的回执，显示同一截止（对端签名）" || bad "A 的截止 $(row a out "$ID9002" not_after)"
r="$(rc ctl b shorten --id "$ID9002" --for 8h)"
[ "$r" = 2 ] && [ "$(row b in "$ID9002" not_after)" = "$nab" ] && ok "再选 8 小时被拒（只能缩短；要延长须由对方重新申请），截止不变：$(cat "$W/last.out")" || bad "更长的缩短：退出码 $r，截止 $(row b in "$ID9002" not_after)（原 $nab）：$(cat "$W/last.out")"
r="$(in_ns "$B" python3 "$LIB/inject.py" "${VIP[b]}" "${VIP[a]}" $CTL 3 "$W/perm-receipt.hex" || true)"
sleep 0.5
[ "$r" = "status=2 reply=0" ] && [ "$(row a out "$ID9002" not_after)" = "$nab" ] && ok "从 B 的地址向 A 重放缩短之前的永久回执：A 拒绝（$r），截止不变" || bad "重放永久回执：$r，A 截止 $(row a out "$ID9002" not_after)"
send a "${VIP[b]}" 9002 x 2 >/dev/null && ok "新截止之前照常连通" || bad "缩短后立即不通"
ctl a rules | grep "$ID9002" >"$W/rules-a-9002.txt" || true
note "A 的规则：$(sed 's/  */ /g' "$W/rules-a-9002.txt")"
stop_qiaod b; start_qiaod b; sleep 2
[ "$(row b in "$ID9002" not_after)" = "$nab" ] && [ "$(eff b in "$ID9002")" = true ] && ok "B 重启后仍是缩短后的截止，照常放行" || bad "B 重启后截止 $(row b in "$ID9002" not_after)"
note "到点停流与第 5 步同一机制（闸门截止，两端同时）；可缩短的最短选项是 1 小时，实验网不等这一小时，到点停止由单元测试 TestShortenAppliedGrant 核对"

say "== 5b 并发的本机操作（T22）"
ID9000="$(request a "${DEV[b]}" 9000 --for permanent --note "部署新版本，用一小时")"; wait_row b in "$ID9000" state pending 10 || bad "9000 申请未到 B"
ctl b show --id "$ID9000" >"$W/show-9000.txt" 2>&1 || true
[ "$(row b in "$ID9000" note)" = "部署新版本，用一小时" ] && grep -q "部署新版本，用一小时" "$W/show-9000.txt" && grep -q "只供参考" "$W/show-9000.txt" \
  && ok "申请说明随申请签名送到 B，卡片注明“对方填写，只供参考”（UX-02）" || bad "申请说明：$(row b in "$ID9000" note)；$(grep 说明 "$W/show-9000.txt")"
incons=0
for i in $(seq 12); do
  # 两个进程同时对同一条申请下相反的指令；谁先到主循环谁生效，另一条按当时的状态处理。
  ( approve b "$ID9000" --for permanent >/dev/null 2>&1 || true ) & p1=$!
  ( ctl b withdraw --id "$ID9000" >/dev/null 2>&1 || true ) & p2=$!
  wait $p1 $p2; sleep 1.2
  sb="$(state b in "$ID9000")"; eb="$(eff b in "$ID9000")"; ea="$(eff a out "$ID9000")"
  send a "${VIP[b]}" 9000 x 1 >/dev/null 2>&1 && real=true || real=false
  case "$sb/$eb/$ea/$real" in
    approved/true/true/true|withdrawn/false/false/false|denied/false/false/false) ;;
    *) incons=$((incons+1)); say "    第 $i 轮不一致：B=$sb 生效=$eb，A 生效=$ea，实际连通=$real" ;;
  esac
  ctl a request --submit "$ID9000" >/dev/null 2>&1 || true; wait_row b in "$ID9000" state pending 10 || true
done
[ "$incons" = 0 ] && ok "同一条申请上并发执行批准与阻断 12 轮：每轮结束时 B 的记录、B 的判定、A 的显示与实际连通四者一致，没有中间态" || bad "并发操作后有 $incons 轮状态不一致"
ctl b deny --id "$ID9000" >/dev/null 2>&1 || true

say "== 6 状态签名器停机（T28、T30；POL-05）"
ctl a request --submit "$IDF" >/dev/null; wait_row b in "$IDF" state pending 10; approve b "$IDF" --for permanent >/dev/null
wait_row a out "$IDF" effective true 10 && wait_flow 10 || bad "重新授权 9100 失败"
stop_signer; SIGNER_ARGS=(--lifetime 20s --interval 5s); start_signer
for _ in $(seq 100); do v="$(ctl b rules --json | jget proof_valid_until)"; [ $((v - $(date +%s))) -le 20 ] && [ $((v - $(date +%s))) -gt 0 ] && break; sleep 0.2; done
sleep 6
stop_signer
sleep 5  # 等一个同步周期：两端都拿到签名器停止前签出的最后一份证明，之后不会再有更新的
vb="$(ctl b rules --json | jget proof_valid_until)"; va="$(ctl a rules --json | jget proof_valid_until)"
end=$(( vb > va ? vb : va )); first=$(( vb < va ? vb : va ))
note "签名器已停；证明寿命 20 秒（测试取值，默认 15 分钟）。A、B 手里最近一份证明的截止分别在 $((va - $(date +%s))) 秒、$((vb - $(date +%s))) 秒后"
wait_flow 3 && ok "截止之前：永久批准的流量仍在" || bad "截止前流量已停"
stop_qiaod b; start_qiaod b
vb2="$(ctl b rules --json | jget proof_valid_until)"
[ "$vb2" -le "$vb" ] && ok "重启 B：截止时间没有延后（$vb → $vb2）" || bad "重启后截止延后（$vb → $vb2）"
while [ "$(date +%s)" -lt "$first" ]; do sleep 0.2; done; sleep 1.5
flow_stopped 1 && ok "到较早一侧的截止时间后 1.5 秒内，永久批准的流量停止" || bad "证明过期后流量仍在"
while [ "$(date +%s)" -le "$end" ]; do sleep 0.2; done; sleep 1.2
[ "$(eff a out "$IDF")" = false ] && [ "$(eff b in "$IDF")" = false ] && ok "两侧显示：$(ctl b rules | sed -n '1p')" || bad "证明过期后仍显示放行"
send a "${VIP[b]}" 9002 x 1 >/dev/null 2>&1 && bad "证明过期后其他端口仍通" || ok "所有业务端口都停（不只是一条）"
[ "$(path a "${VIP[b]}")" != absent ] && ok "隧道与控制通道仍在：拒绝与撤回通知此时仍能送达" || bad "对端被移除"
ctl b withdraw --id "$ID9002" >/dev/null; wait_row a out "$ID9002" state withdrawn 10 && ok "证明过期期间 B 撤回 9002，A 仍然收到" || bad "证明过期期间撤回通知未达"
SIGNER_ARGS=(); start_signer
wait_flow 30 && ok "签名器恢复：设备取得新证明后，未撤回的永久批准自动恢复，无需人工操作" || bad "签名器恢复后流量未恢复"
send a "${VIP[b]}" 9002 x 1 >/dev/null 2>&1 && bad "期间撤回的 9002 随证明恢复了" || ok "期间被撤回的 9002 没有随之恢复"

say "== 7 中央规则删除后重建（T30、POL-03）"
ctl a request --submit "$ID9002" >/dev/null; wait_row b in "$ID9002" state pending 10; approve b "$ID9002" --for permanent >/dev/null
wait_row a out "$ID9002" effective true 10 || bad "9002 重新授权失败"
seq_before="$(row b in "$IDF" seq)"; c0="$(flow_count)"
policy without9002
for _ in $(seq 100); do [ "$(eff b in "$ID9002")" = false ] && [ "$(eff a out "$ID9002")" = false ] && break; sleep 0.2; done
send a "${VIP[b]}" 9002 x 1 >/dev/null 2>&1 && bad "规则删除后仍连通" || ok "中央删除 9002 规则：两侧停止放行（$(ctl b rules | grep "$ID9002" | sed 's/.*← //')）"
wait_flow 3 && [ "$(row b in "$IDF" seq)" = "$seq_before" ] && [ "$(eff b in "$IDF")" = true ] && ok "无关的 9100 授权不受这次策略变更影响：流量持续，决定序号未变，无需重新同意" || bad "无关授权受到影响"
policy with9002
sleep 6
[ "$(eff a out "$ID9002")" = false ] && [ "$(eff b in "$ID9002")" = false ] && ok "规则按原样重建：旧同意不复用（$(ctl a rules | grep "$ID9002" | sed 's/.*← //')）" || bad "重建后旧同意被复用"
send a "${VIP[b]}" 9002 x 1 >/dev/null 2>&1 && bad "重建后未经重新申请就连通" || ok "重建后不通，直到重新申请"
"${ADM[@]}" policy "${AF[@]}" | grep 9002 | grep -q "授权世代 2" && ok "管理端显示重建的规则授权世代为 2" || bad "授权世代未递增"
ctl a request --submit "$ID9002" >/dev/null; wait_row b in "$ID9002" state pending 10 && approve b "$ID9002" --for permanent >/dev/null
wait_row a out "$ID9002" effective true 10 && send a "${VIP[b]}" 9002 x 2 >/dev/null && ok "重新申请、重新批准后连通" || bad "重新申请后未连通"

say "== 8 策略三态（X03、GW-03）"
stop_qiaod c
policy without9002; sleep 8
in_ns "$G" "$BIN/qiao-gateway" policy-status --dir "$W/g" --json >"$OUT/policy-status.json"
in_ns "$G" "$BIN/qiao-gateway" policy-status --dir "$W/g" >>"$LOG"
python3 - "$OUT/policy-status.json" "${DEV[a]}" "${DEV[b]}" "${DEV[c]}" <<'PY' && ok "网关记录：A、B 已送达且有设备签名的“已生效”确认；离线的 C 为“未送达”" || bad "策略三态不符"
import json,sys
d={r["device_id"]:r for r in json.load(open(sys.argv[1]))}
a,b,c=(d[x] for x in sys.argv[2:5])
ok=a["state"]==b["state"]=="applied" and a["ack_version"]==a["published"] and c["state"]=="not_delivered" and c["delivered"]<c["published"]
sys.exit(0 if ok else 1)
PY
start_qiaod c
for _ in $(seq 60); do in_ns "$G" "$BIN/qiao-gateway" policy-status --dir "$W/g" --json | grep -q not_delivered || break; sleep 0.5; done
sleep 4
in_ns "$G" "$BIN/qiao-gateway" policy-status --dir "$W/g" --json | python3 -c 'import json,sys;sys.exit(0 if all(r["state"]=="applied" for r in json.load(sys.stdin)) else 1)' \
  && ok "C 上线后依次变为已送达、已生效" || bad "C 上线后未确认：$(in_ns "$G" "$BIN/qiao-gateway" policy-status --dir "$W/g")"
note "“设备报告未生效”一态由进程内测试覆盖（实验网里没有不做手脚就能让规则下发失败的办法）"

say "== 9 端点重启后逐条重验（T31、POL-04）"
wait_flow 5 || bad "重启前流量不在"
stop_qiaod b
flow_stopped 0.8 && ok "B 的服务停止：流量立即停止（出站保护保留，接口消失）" || bad "B 停止后流量仍在"
start_qiaod b
wait_flow 20 && ok "B 重启：已批准的 9100 重新验证后恢复" || bad "B 重启后未恢复"
[ "$(state b in "$ID22")" = withdrawn ] && ! "${SSH[@]}" true 2>/dev/null && ok "重启没有让已撤回的 tcp/22 恢复" || bad "重启后已撤回的规则恢复了"
stop_qiaod a; start_qiaod a
wait_flow 20 && ok "A 重启：与 B 核对最新决定后恢复出站" || bad "A 重启后未恢复"
grep -c "入站授权已生效并签发回执" "$W/b.qiaod.log" >"$W/receipts.count"
note "B 全程签发生效回执 $(cat "$W/receipts.count") 次（每次批准一次；重启与重送不重签）"

say "== 10 资源与秘密"
sleep 3
for n in a b; do
  rss="$(awk '/VmRSS/{print $2}' "/proc/${QPID[$n]}/status")"
  [ "$rss" -lt 81920 ] && ok "qiaod($n) 常驻内存 $((rss/1024)) MiB" || bad "qiaod($n) 常驻内存 $((rss/1024)) MiB 超过门槛"
done
leak=0
for p in "${PIDS[@]}"; do [ -r "/proc/$p/cmdline" ] && tr '\0' ' ' <"/proc/$p/cmdline" | grep -qF -- "$(cat "$W/unlock")" && leak=1; done
grep -qF -- "$(cat "$W/unlock")" "$W"/*.log "$LOG" && leak=1
dump_status
grep -q "PRIVATE KEY" "$W"/*.log "$W"/*/status-dump.json 2>/dev/null && leak=1
[ "$leak" = 0 ] && ok "进程参数、服务日志、状态文件里没有解锁秘密与私钥" || bad "发现秘密外泄"
grep -q "$AIP\|$BIP\|$CIP" "$W"/*/status-dump.json && bad "本机接口的状态里出现了对端真实地址" || ok "本机接口的状态不含任何对端的真实地址"
cp "$W/b.qiaod.log" "$OUT/qiaod-b.log"; cp "$W/a.qiaod.log" "$OUT/qiaod-a.log"; cp "$W/signer.log" "$OUT/signer.log"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

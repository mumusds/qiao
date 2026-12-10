#!/usr/bin/env bash
# M2-B 第 2 批：路径切换、回切冷却、控制面失联与诊断（NET-01、故障表 L385～391、T26、T32、T23；PRIV-01 L326～328）。
# 需要 root 与已启动的实验网（make lab-up）。S 管理端兼状态签名器，G 网关，A、B、C 端点；全部用编译出的命令操作。
# 业务用真实 SSH（A→B:22，会话里每 20 毫秒一行）与模型 API（B→C:8443，HTTPS，每 50 毫秒一次），另有 A→B、A→C 的 TCP 长连接。
# 底层直连的“断开”放在接收一侧的入口丢弃，发出的包仍在物理口上看得见（第 8 步要数）。
#
# 核对：
#   1 直连 → 中继 → 冷却后回切，ROUNDS 轮（默认 20）：A↔B、B↔C 同时断直连；记转入中继、业务中断、回切的时刻，给 P50、P95；
#     四个方向都转入中继并稳 2 秒后才恢复底层；回切不早于冷却（默认 30 秒）；第 1 轮在中继上撤回再批准，撤回照样有效；记下中继时 peers 的显示
#   2 直连抖动：断 8 秒、通 4 秒，共 72 秒；切回直连的次数受冷却约束（不超过 3 次）；结束后 10 秒内隧道可用，
#     同一个 SSH 会话 130 秒内续上（TCP 重传退避上限 120 秒），记 B 端的重传状态
#   3 只停中继（G 的隧道端口不通，控制服务照常）：已建直连 A↔B 继续，只靠中继的 A↔C 中断；分别显示业务路径与中继健康；
#     网关按配置不提供中继时显示“网关没有开启中继”
#   4 G 整机断开并超过证明寿命：截止前直连业务继续、B 能直接发出撤回；显示“控制面离线”与安全截止；到截止停流；G 恢复后自动补取，
#     同一个 SSH 会话续上（证明过期期间只在闸门上封住，上游保留规则）
#   5 签名器停机：显示“签名器可能停机”与剩余时间；到期停流；恢复后已撤回的授权不复活，同一个 SSH 会话续上
#   6 只通 HTTPS（A 的物理口丢弃全部 UDP）：诊断“没有可用数据路径”，控制面显示在线，本机撤回可用，任何地方都不显示已连接；
#     放开后重连；再做 R6 轮（默认 10）“只通 HTTPS 20～28 秒 → 放开”，重连 P95 ≤ 10 秒（NFR-04）
#   7 T23 只走中继：CLI 卡片与托盘的显示模型都写“经自有网关中继”与来源“本机观察”
#   8 探测频率：A↔B 直连断开 100 秒，在 A 的物理口上数发往 B 候选地址的测试包与握手包：冷却期内没有测试包，之后按 5→20 秒退避
#   10 重新连上、与对端核对完之前（POL-04）：A→B:22 停在“尚未与对端核对最新决定”，B 在输出也一行不交付；核对完成后同一个 SSH 会话续上
#   11 只有 A 的证明过期（A 到 G 的控制通路断开超过证明寿命，A↔B 直连照常、B 的证明有效）：A 到截止停流；取得新证明后同一个 SSH 会话续上
#
# 执行顺序是 1、8、2、7、3、6、5、4、10、11（第 3 步接着用第 7 步断开的 A↔C，第 4 步结束时 G 恢复）。
# 证明寿命用 2 分钟（签名器每 30 秒续签）：第 4、5 步要等它到期。
# 用法：test/integration/m2b/failover_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-B/lab}"
mkdir -p "$OUT"
LOG="$OUT/failover_lab.txt"
: >"$LOG"
ROUNDS="${ROUNDS:-20}"
R6="${R6:-10}"   # 第 6 步“只通 HTTPS → 放开”重连的轮数（NFR-04）
COOL=30   # qiaod --promote-cooldown 的默认值（秒）
source test/integration/lib/lab.sh
SIGNER_ARGS=(--lifetime 2m --interval 30s)
cleanup() {
  lab_cleanup
  for ns in "$A" "$B" "$C" "$G"; do in_ns "$ns" nft delete table inet fo_block 2>/dev/null || true; done
  in_ns "$A" nft delete table inet fo_https 2>/dev/null || true
  in_ns "$A" nft delete table inet fo_ctl 2>/dev/null || true
  in_ns "$A" nft delete table inet fo_nosync 2>/dev/null || true
  ip link set qlab-g up 2>/dev/null || true
}
trap cleanup EXIT

# ---------- 小工具 ----------
sfield() { ctl "$1" peers --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); v=d.get(sys.argv[1], "")
print(str(v).lower() if isinstance(v, bool) else v)' "$2" 2>/dev/null || true; }   # 节点 字段
peerf() { ctl "$1" peers --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)
print(next((str(p.get(sys.argv[2], "")) for p in d["peers"] if p["ip"]==sys.argv[1]), ""))' "$2" "$3" 2>/dev/null || true; }   # 节点 对端地址 字段
wait_field() { for _ in $(seq $(( $4 * 5 ))); do [ "$(sfield "$1" "$2")" = "$3" ] && return 0; sleep 0.2; done; return 1; }   # 节点 字段 期望 最长秒
wait_proof() { for _ in $(seq 300); do [ "$(sfield "$1" proof_valid_until)" != 0 ] && [ -z "$(sfield "$1" proof_problem)" ] && return 0; sleep 0.2; done; return 1; }
# 底层直连：两台之间的隧道 UDP 在双方入口丢弃。
fo_init() {
  for n in a b c; do in_ns "${NSOF[$n]}" nft -f - <<NFT
table inet fo_block {
  set peers { type ipv4_addr; }
  chain in { type filter hook input priority -10; ip saddr @peers udp sport 4242 drop; }
}
NFT
  done
}
block() { in_ns "${NSOF[$1]}" nft add element inet fo_block peers "{ $(lab_ip "$2") }"; in_ns "${NSOF[$2]}" nft add element inet fo_block peers "{ $(lab_ip "$1") }"; }
unblock() { in_ns "${NSOF[$1]}" nft delete element inet fo_block peers "{ $(lab_ip "$2") }"; in_ns "${NSOF[$2]}" nft delete element inet fo_block peers "{ $(lab_ip "$1") }"; }
gap() { # 记录文件 起 止（毫秒） [200]：该时段内最长的中断（毫秒）。带 200 时只算结果码为 200 的行
  python3 - "$@" <<'PY'
import sys
f, t0, t1 = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
only200 = len(sys.argv) > 4
ts = []
for l in open(f):
    p = l.split()
    if p and (not only200 or (len(p) > 1 and p[1] == "200")):
        ts.append(int(p[0]))
before = [x for x in ts if x < t0]
pts = ([before[-1]] if before else [t0]) + [x for x in ts if t0 <= x <= t1] + [t1]
print(max(b - a for a, b in zip(pts, pts[1:])))
PY
}
last_ts() { tail -n 1 "$1" 2>/dev/null | awk '{print $1}'; }
rel() { if [ "$1" -lt 0 ]; then echo "比截止时刻早 $(( -$1 ))ms"; else echo "比截止时刻晚 $1ms"; fi; }
grew() { local n0; n0=$(wc -l <"$1"); sleep "$2"; [ "$(wc -l <"$1")" -gt "$n0" ]; }   # 文件 秒：这段时间里有新行
api_ok() { local t; t=$(ms); sleep "$1"; [ "$(awk -v t="$t" '$1>t && $2==200' "$W/api-client.log" | wc -l)" -gt 0 ]; }   # 秒：这段时间里模型 API 有成功应答
tray() { # 节点 Python 表达式（status 为状态，model 为托盘显示模型）：打印结果
  ctl "$1" peers --json >"$W/tray-status.json"
  (cd desktop && python3 -c 'import json,sys
from qiao_tray import model
status=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$W/tray-status.json" "$2")
}

say "== 0 搭建：建网、网关、三台设备、状态签名器（证明寿命 2 分钟）；真实 SSH、模型 API 与 TCP 长连接"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
fo_init
python3 - "${DEV[a]}" "${DEV[b]}" "${DEV[c]}" >"$W/policy.json" <<'PY'
import json,sys
a,b,c=sys.argv[1:4]
print(json.dumps({"rules":[{"src":a,"dst":b,"proto":"tcp","port":22},{"src":a,"dst":b,"proto":"tcp","port":7201},
  {"src":b,"dst":c,"proto":"tcp","port":8443},{"src":a,"dst":c,"proto":"tcp","port":7202},{"src":b,"dst":a,"proto":"tcp","port":7203}]}))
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
SSH=(in_ns "$A" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 -o LogLevel=ERROR -o ServerAliveInterval=0 "root@${VIP[b]}")
ssh_stream() { # 名称：A→B 的 SSH 会话每 20 毫秒输出一行，A 上逐行记下收到的毫秒时刻
  : >"$W/ssh-$1.log"
  ( "${SSH[@]}" 'while :; do echo t; sleep 0.02; done' 2>/dev/null | python3 -u -c 'import sys,time
for l in sys.stdin: print(int(time.time()*1000), flush=True)' >>"$W/ssh-$1.log" ) & PIDS+=($!)
  for _ in $(seq 50); do [ "$(wc -l <"$W/ssh-$1.log")" -ge 5 ] && return 0; sleep 0.1; done; return 1
}
TOKEN="lab-token-$(head -c 15 /dev/urandom | base64 | tr -d '/+=')"
printf '%s' "$TOKEN" >"$W/api.token"; chmod 600 "$W/api.token"
ip netns exec "$C" python3 "$LIB/modelapi.py" api "${VIP[c]}" 8443 "$W/api-cert" "$W/api.token" "$W/api-access.log" 2>>"$W/api.err" & PIDS+=($!)
for _ in $(seq 50); do [ -s "$W/api-cert/api.crt" ] && in_ns "$C" ss -ltn "sport = :8443" | grep -q LISTEN && break; sleep 0.1; done
ip netns exec "$B" python3 "$LIB/flow.py" serve "${VIP[b]}" 7201 "$W/ts-7201.log" & PIDS+=($!)
ip netns exec "$C" python3 "$LIB/flow.py" serve "${VIP[c]}" 7202 "$W/ts-7202.log" & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 7203 & PIDS+=($!)
ID22="$(grant a b 22 permanent)" || bad "A→B:22 授权失败"
ID01="$(grant a b 7201 permanent)" || bad "A→B:7201 授权失败"
IDBC="$(grant b c 8443 permanent)" || bad "B→C:8443 授权失败"
ID02="$(grant a c 7202 permanent)" || bad "A→C:7202 授权失败"
ID03="$(grant b a 7203 permanent)" || bad "B→A:7203 授权失败"
ssh_stream main || bad "A→B:22 的 SSH 会话没有建立"
ip netns exec "$B" python3 "$LIB/modelapi.py" client "${VIP[c]}" 8443 "$W/api-cert/api.crt" "$W/api.token" 0.05 "$W/api-client.log" & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/flow.py" pump "${VIP[b]}" 7201 0.02 "$W/tp-7201.state" & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/flow.py" pump "${VIP[c]}" 7202 0.05 "$W/tp-7202.state" & PIDS+=($!)
tcount() { awk '{print $2}' "$W/ts-$1.log" 2>/dev/null || echo 0; }
tflowing() { local t0; t0=$(tcount "$1"); for _ in $(seq $(( $2 * 10 ))); do [ "$(tcount "$1")" != "$t0" ] && return 0; sleep 0.1; done; return 1; }   # 端口 最长秒
tsilent() { local t0; t0=$(tcount "$1"); sleep "$2"; [ "$(tcount "$1")" = "$t0" ]; }
ssh_bk() { in_ns "$B" ss -tnio state established '( sport = :22 )' | grep -o 'rto:[0-9]*\|backoff:[0-9]*\|unacked:[0-9]*' | tr '\n' ' '; }   # B 端各 SSH 连接的重传状态
ssh_back() { # 会话名 起点毫秒 说明：同一个 SSH 会话 130 秒内续上（TCP 重传退避上限 120 秒）
  local ok=0; for _ in $(seq 65); do grew "$W/ssh-$1.log" 2 && { ok=1; break; }; done
  [ "$ok" = 1 ] && ok "同一个 SSH 会话在$3 $(( $(ms) - $2 ))ms 续上：上游没有删掉这条连接的状态跟踪" || bad "$3同一个 SSH 会话 130 秒内没有续上（B 端：$(ssh_bk)）"
}
for p in "${VIP[b]} a" "${VIP[c]} b" "${VIP[c]} a"; do set -- $p; wait_path "$2" "$1" direct 20 >/dev/null || bad "$2 到 $1 没有直连"; done
api_ok 2 && tflowing 7201 5 && tflowing 7202 5 && grew "$W/ssh-main.log" 1 && ok "四种业务都在跑，三对设备都是直连" || bad "业务没有都跑起来"
[ "$(sfield a control)" = online ] && [ "$(sfield a relay)" = available ] && [ "$(sfield a signer)" = ok ] && ok "A 显示：控制面在线、可经网关中继、签名器正常" \
  || bad "A 的健康项：control=$(sfield a control) relay=$(sfield a relay) signer=$(sfield a signer)"

say "== 1 直连 → 中继 → 冷却后回切（$ROUNDS 轮；A↔B、B↔C 同时断直连）"
echo "轮次,断开,A看B转中继_ms,B看C转中继_ms,恢复底层_ms,A看B回直连_ms,B看C回直连_ms,SSH最长中断_ms,API最长中断_ms" >"$OUT/failover-rounds.csv"
for n in $(seq "$ROUNDS"); do
  tb=$(ms); block a b; block b c
  ra=-1; rb=-1
  for _ in $(seq 150); do
    [ "$ra" = -1 ] && [ "$(path a "${VIP[b]}")" = relay ] && ra=$(( $(ms) - tb ))
    [ "$rb" = -1 ] && [ "$(path b "${VIP[c]}")" = relay ] && rb=$(( $(ms) - tb ))
    [ "$ra" != -1 ] && [ "$rb" != -1 ] && break; sleep 0.1
  done
  # 等反方向（B 看 A、C 看 B）也转入中继，再稳 2 秒才恢复底层：两端几乎同时判定直连失效时会各自发起握手，
  # 一端先以应答方接受经中继的握手而显示“中继”，自己发起的那次握手还在重发（受保护的 handshake_manager.go）；
  # 这时恢复底层，那次握手会从直连完成。那是失效切换本身的一部分，不是冷却期内的回切探测（CHANGES.md 第 8 节）。
  wait_path b "${VIP[a]}" relay 15 >/dev/null || true; wait_path c "${VIP[b]}" relay 15 >/dev/null || true; sleep 2
  if [ "$n" = 1 ]; then
    { ctl a peers; echo; ctl a show --id "$ID22"; } >"$OUT/failover-peers-relay.txt" 2>&1
    [ "$(grep -c "经自有网关中继（本机观察，自" "$OUT/failover-peers-relay.txt")" -ge 2 ] \
      && ok "中继时 A 的 peers 与卡片显示“经自有网关中继（本机观察）”（failover-peers-relay.txt）" || bad "中继时的显示不对，见 failover-peers-relay.txt"
    ctl b withdraw --id "$ID01" >/dev/null
    tsilent 7201 1 && wait_row a out "$ID01" state withdrawn 5 && ok "中继上 B 撤回 A→B:7201：长连接不再交付，撤回通知经中继送达 A" || bad "中继上撤回没有生效或没送达"
    ctl a request --submit "$ID01" >/dev/null; wait_row b in "$ID01" state pending 10 && approve b "$ID01" --for permanent >/dev/null
    wait_row a out "$ID01" effective true 10 && tflowing 7201 15 && ok "重新申请、批准后恢复（仍在中继上）" || bad "重新批准后没有恢复"
  fi
  tu=$(ms); unblock a b; unblock b c
  da=-1; db=-1
  for _ in $(seq 700); do
    [ "$da" = -1 ] && [ "$(path a "${VIP[b]}")" = direct ] && da=$(( $(ms) - tb ))
    [ "$db" = -1 ] && [ "$(path b "${VIP[c]}")" = direct ] && db=$(( $(ms) - tb ))
    [ "$da" != -1 ] && [ "$db" != -1 ] && break; sleep 0.1
  done
  sleep 2; te=$(ms)
  sg="$(gap "$W/ssh-main.log" "$tb" "$te")"; ag="$(gap "$W/api-client.log" "$tb" "$te" 200)"
  echo "$n,$tb,$ra,$rb,$(( tu - tb )),$da,$db,$sg,$ag" >>"$OUT/failover-rounds.csv"
  say "    第 $n 轮：转中继 ${ra}/${rb}ms，恢复底层于 $(( tu - tb ))ms，回直连 ${da}/${db}ms，SSH 最长中断 ${sg}ms，API 最长中断 ${ag}ms"
done
r1=0; python3 - "$OUT/failover-rounds.csv" "$COOL" >"$W/rounds.out" <<'PY' || r1=$?
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
cool = int(sys.argv[2]) * 1000
def pct(v, p):
    v = sorted(v); return v[min(len(v) - 1, int(round(p * (len(v) - 1))))]
cols = {"转中继": [], "回直连": [], "SSH 最长中断": [], "API 最长中断": []}
bad = 0
for r in rows:
    ra, rb, da, db = (int(r[k]) for k in ("A看B转中继_ms", "B看C转中继_ms", "A看B回直连_ms", "B看C回直连_ms"))
    if min(ra, rb, da, db) < 0 or da - ra < cool - 3000 or db - rb < cool - 3000:
        bad += 1
    cols["转中继"] += [ra, rb]; cols["回直连"] += [da, db]
    cols["SSH 最长中断"].append(int(r["SSH最长中断_ms"])); cols["API 最长中断"].append(int(r["API最长中断_ms"]))
for k, v in cols.items():
    v = [x for x in v if x >= 0]
    print(f"{k}：P50 {pct(v, .5)} / P95 {pct(v, .95)} / 最小 {min(v)} / 最大 {max(v)} 毫秒" if v else f"{k}：没有数据")
print(f"轮数 {len(rows)}；没转中继、没回直连或转入中继后不到 {cool // 1000 - 3} 秒就回直连的轮数：{bad}")
sys.exit(1 if bad or not rows else 0)
PY
while read -r l; do say "  $l"; done <"$W/rounds.out"
[ "$r1" = 0 ] && ok "每轮都自动转入中继、冷却 ${COOL} 秒之后才自动回切直连（从转入中继起计，容差 3 秒：冷却从判定直连失效起算，略早于看到中继）；没有改任何配置" || bad "见上（failover-rounds.csv）"
grew "$W/ssh-main.log" 1 && ok "同一个 SSH 会话经历 $ROUNDS 轮切换仍在交付" || bad "SSH 会话断了"
note "路径事件：A 的 qiaod 日志里“数据路径变化” $(grep -c '数据路径变化' "$W/a.qiaod.log" || true) 行"

say "== 8 探测频率：A↔B 直连断开 100 秒，数 A 发往 B 候选地址的包"
ip netns exec "$A" python3 "$LIB/probewatch.py" eth0 "$AIP" "$BIP" 4242 "$W/probes.log" & PW=$!; PIDS+=($PW)
sleep 1; tb=$(ms); block a b
wait_path a "${VIP[b]}" relay 20 >/dev/null || bad "A 没有转入中继"
tr=$(ms); sleep 100; unblock a b; kill "$PW" 2>/dev/null || true
r8=0; python3 - "$W/probes.log" "$tb" "$tr" "$COOL" >"$W/probes.out" <<'PY' || r8=$?
import sys
f, tb, tr, cool = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]) * 1000
pk = [(int(t), k) for t, k, _ in (l.split() for l in open(f)) if int(t) >= tb]
kinds = {}
for _, k in pk:
    kinds[k] = kinds.get(k, 0) + 1
tests = [t for t, k in pk if k == "test" and t >= tr]
pre = [t for t, k in pk if k == "test" and t < tr]
rounds = []
for t in tests:
    if not rounds or t - rounds[-1][-1] > 1000:
        rounds.append([t])
    else:
        rounds[-1].append(t)
starts = [r[0] for r in rounds]
early = [t for t in tests if t < tr + cool - 3000]
gaps = [b - a for a, b in zip(starts, starts[1:])]
print("自断开起 %.1f 秒内发往 B 底层地址的包：%s" % ((max(t for t, _ in pk) - tb) / 1000 if pk else 0, "、".join(f"{k} {v}" for k, v in sorted(kinds.items())) or "无"))
print("转入中继前的测试包：%d 个（上游判定直连失效前的存活检查，不受冷却约束）" % len(pre))
print("转入中继后测试包的轮次（相对转入中继的秒数）：" + ("、".join("%.1f" % ((s - tr) / 1000) for s in starts) or "无"))
print("相邻两轮的间隔（秒）：" + ("、".join("%.1f" % (g / 1000) for g in gaps) or "—"))
ok = bool(starts) and not early and len(starts) <= 7 and all(g <= 21000 for g in gaps) and (not gaps or gaps[0] <= 6500) \
    and all(b >= a - 1500 for a, b in zip(gaps, gaps[1:]))
print("冷却期内（转入中继后 %d 秒内）的测试包：%d 个" % (cool // 1000 - 3, len(early)))
sys.exit(0 if ok else 1)
PY
while read -r l; do say "  $l"; done <"$W/probes.out"
cp "$W/probes.out" "$OUT/failover-probes.txt"
[ "$r8" = 0 ] && ok "冷却期内不发测试包；之后每轮间隔从 5 秒起翻倍、不超过 20 秒（此前每发 16 个包探测一轮，没有冷却）" || bad "探测频率不符合冷却与退避（failover-probes.txt）"
wait_path a "${VIP[b]}" direct 60 >/dev/null && ok "恢复后回到直连" || bad "没有回到直连"

say "== 2 直连抖动：断 8 秒、通 4 秒，共 72 秒"
wait_path a "${VIP[b]}" direct 60 >/dev/null || true
: >"$W/flap.log"
( for _ in $(seq 190); do echo "$(ms) $(path a "${VIP[b]}")" >>"$W/flap.log"; sleep 0.3; done ) & FL=$!
for _ in $(seq 6); do block a b; sleep 8; unblock a b; sleep 4; done
kill "$FL" 2>/dev/null || true; wait "$FL" 2>/dev/null || true
read -r to_relay to_direct < <(awk '{if (p!="" && $2!=p) {if ($2=="relay") r++; if ($2=="direct" && p!="direct") d++} p=$2} END{print r+0, d+0}' "$W/flap.log")
note "72 秒里 A 看 B：转入中继 $to_relay 次，切回直连 $to_direct 次（采样每 0.3 秒）"
[ "$to_direct" -le 3 ] && ok "切回直连的次数受冷却约束（不超过 72/30 向上取整 = 3 次；不冷却时每个 4 秒的连通窗口都会切回）" || bad "抖动期间切回直连 $to_direct 次"
# 隧道是否可用看 A→B 的测试流（断流 0.5 秒即重连，不受 TCP 退避影响）；SSH 是同一条 TCP 连接，
# 抖动中反复丢包会把它的重传间隔推到几十秒（上限 120 秒），恢复时刻取决于下一次重传，所以单独记时间。
bk="$(in_ns "$B" ss -tnio state established '( sport = :22 )' | grep -o 'rto:[0-9]*\|backoff:[0-9]*' | tr '\n' ' ')"
t0=$(ms); tflowing 7201 10 && tun=1 || tun=0; tt=$(( $(ms) - t0 ))
sshok=0; for _ in $(seq 65); do grew "$W/ssh-main.log" 2 && { sshok=1; break; }; done; st=$(( $(ms) - t0 ))
note "抖动结束时 A 看 B 的路径 $(path a "${VIP[b]}")；B 端 sshd 连接 ${bk:-（无）}"
[ "$tun" = 1 ] && ok "抖动结束后 ${tt}ms 内 A→B 的测试流在交付（隧道可用）" || bad "抖动结束后 10 秒内 A→B 的测试流没有交付"
[ "$sshok" = 1 ] && ok "同一个 SSH 会话没有断，${st}ms 内恢复交付（TCP 重传退避，上限 120 秒）" || bad "抖动之后 SSH 会话 130 秒内没有恢复交付"

say "== 7 T23 只走中继的显示（A↔C 断直连）"
block a c
wait_path a "${VIP[c]}" relay 20 >/dev/null && tflowing 7202 15 || bad "A↔C 没有转入中继"
ctl a show --id "$ID02" >"$OUT/failover-card-relay.txt" 2>&1
grep -q "数据路径　　经自有网关中继（本机观察，自" "$OUT/failover-card-relay.txt" && ok "qiaoctl show 卡片：数据路径 经自有网关中继（本机观察，自 …）" || bad "卡片显示不对（failover-card-relay.txt）"
r="$(tray a '[model.card(status, r)["path"] for r in status["outbound"] if r["request_id"]=="'"$ID02"'"][0]')"
d="$(tray a '[(p["path"].split(" · ")[0], p["path_source"]) for p in model.devices(status)["peers"] if p["ip"]=="'"${VIP[c]}"'"][0]')"
[ "$r" = "经自有网关中继（本机观察）" ] && [ "$d" = "('经自有网关中继', '本机观察')" ] && ok "托盘显示模型：卡片“$r”，设备页 $d" || bad "托盘显示模型：卡片“$r”，设备页 $d"

say "== 3 只停中继：G 的隧道端口不通，控制服务照常（A↔B 直连，A↔C 只靠中继）"
in_ns "$G" nft -f - <<NFT
table inet fo_block {
  chain in { type filter hook input priority -10; udp dport 4242 drop; }
}
NFT
t0=$(ms)
wait_path a "${VIP[c]}" none 30 >/dev/null && ok "只靠中继的 A↔C 中断，显示“没有可用数据路径”（$(( $(ms) - t0 ))ms）" || bad "A↔C 路径为 $(path a "${VIP[c]}")"
tsilent 7202 2 && ok "A→C 长连接不再交付" || bad "A→C 仍在交付"
tflowing 7201 3 && grew "$W/ssh-main.log" 1 && [ "$(path a "${VIP[b]}")" = direct ] && ok "已建直连 A↔B 的长连接与 SSH 照常" || bad "A↔B 直连业务受了影响"
wait_field a relay unreachable 20 || true
why="$(peerf a "${VIP[c]}" reason)"; retry="$(peerf a "${VIP[c]}" retry)"
[ "$(sfield a relay)" = unreachable ] && [ "$(sfield a control)" = online ] && [ "$(sfield a no_data_path)" != true ] && [ "$why" = "直连没有建立；到网关隧道不通，无法中继" ] && [ -n "$retry" ] \
  && ok "A 分别显示：中继不通、控制面在线；到 C 的原因“$why”，每 $retry 秒自动重试；到 B 仍是直连，不诊断为没有可用数据路径" \
  || bad "A 的显示：relay=$(sfield a relay) control=$(sfield a control) no_data_path=$(sfield a no_data_path) 原因“$why” 重试 $retry"
ctl a peers >"$OUT/failover-peers-norelay.txt" 2>&1 || true
in_ns "$G" nft delete table inet fo_block
t0=$(ms)
wait_path a "${VIP[c]}" relay 30 >/dev/null && tflowing 7202 15 && ok "G 的隧道恢复：A↔C 经中继恢复（$(( $(ms) - t0 ))ms）" || bad "A↔C 没有经中继恢复"
stop_gw; in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g" --no-relay >/dev/null; start_gw
for _ in $(seq 150); do [ "$(sfield a relay)" = off ] && [ "$(peerf a "${VIP[c]}" reason)" = "直连没有建立；网关没有开启中继" ] && break; sleep 0.2; done
[ "$(sfield a relay)" = off ] && [ "$(path a "${VIP[c]}")" = none ] && [ "$(peerf a "${VIP[c]}" reason)" = "直连没有建立；网关没有开启中继" ] \
  && ok "网关按配置不提供中继：A 显示“网关没有开启中继”，到 C 的原因同此" || bad "relay=$(sfield a relay)，到 C：$(path a "${VIP[c]}")“$(peerf a "${VIP[c]}" reason)”"
stop_gw; in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g" --no-relay=false >/dev/null; start_gw
wait_field a relay available 30 && wait_path a "${VIP[c]}" relay 30 >/dev/null && ok "重新开启中继后恢复" || bad "重新开启中继后没有恢复"
unblock a c
wait_path a "${VIP[c]}" direct 70 >/dev/null || true

say "== 6 只通 HTTPS：A 的物理口丢弃全部 UDP"
https_only() {
  in_ns "$A" nft -f - <<NFT
table inet fo_https {
  chain out { type filter hook output priority -10; oifname "eth0" meta l4proto udp drop; }
  chain in { type filter hook input priority -10; iifname "eth0" meta l4proto udp drop; }
}
NFT
}
https_only
t0=$(ms)
wait_field a no_data_path true 40 && ok "A 诊断为没有可用数据路径（$(( $(ms) - t0 ))ms）" || bad "A 没有诊断出没有可用数据路径"
for _ in $(seq 60); do [ "$(peerf a "${VIP[b]}" retry)" = 8 ] && break; sleep 0.5; done
ctl a peers >"$OUT/failover-peers-https.txt" 2>&1 || true
[ "$(sfield a control)" = online ] && [ "$(path a "${VIP[b]}")" = none ] && [ "$(peerf a "${VIP[b]}" retry)" = 8 ] \
  && ok "控制面显示在线；到 B 没有路径，原因“$(peerf a "${VIP[b]}" reason)”，退避到每 8 秒重试" || bad "control=$(sfield a control) 到 B：$(path a "${VIP[b]}") 重试 $(peerf a "${VIP[b]}" retry)"
grep -q "没有可用数据路径：到网关隧道（UDP）不通，也没有直连；控制通路（HTTPS）正常。首版不能只靠 HTTPS 组网" "$OUT/failover-peers-https.txt" && ! grep -q "已连接" "$OUT/failover-peers-https.txt" \
  && ok "qiaoctl peers 写明“首版不能只靠 HTTPS 组网”，没有一处写“已连接”（failover-peers-https.txt）" || bad "peers 的诊断文字不对"
r="$(rc ctl a doctor --json)"; python3 -c 'import json,sys
d=json.load(open(sys.argv[1])); c={x["id"]:x for x in d["checks"]}
print(c["data-path"]["status"], c["gateway"]["status"]); sys.exit(0 if c["data-path"]["status"]=="fail" and "首版不能只靠 HTTPS 组网" in c["data-path"]["detail"] and c["gateway"]["status"]=="pass" else 1)' "$W/last.out" >"$W/doc.out" \
  && [ "$r" = 1 ] && ok "doctor：控制通路通过，数据路径失败并写明只通 HTTPS（退出码 1）" || bad "doctor（退出码 $r，$(cat "$W/doc.out")）"
cp "$W/last.out" "$OUT/failover-doctor-https.json"
t="$(tray a 'model.tray_state(status)[0] + "|" + model.tray_state(status)[1] + "|" + str(model.footer(status))')"
case "$t" in limited\|*没有可用数据路径*) ! echo "$t" | grep -q "已连接" && ok "托盘：连接受限，“没有可用数据路径（控制通路正常；首版不能只靠 HTTPS 组网）”，图标与底栏都没有“已连接”" || bad "托盘：$t";; *) bad "托盘：$t";; esac
r="$(rc ctl a withdraw --id "$ID03")"
[ "$r" = 0 ] && [ "$(row a in "$ID03" state)" = withdrawn ] && ok "只通 HTTPS 时本机撤回照常：B→A:7203 已撤回（通知等路径恢复后送达）" || bad "本机撤回（退出码 $r）"
t0=$(ms); in_ns "$A" nft delete table inet fo_https
t="$(wait_path a "${VIP[b]}" direct 30)" && ok "放开 UDP 后 ${t}ms 重连直连（NFR-04：P95 ≤ 10 秒；退避上限 8 秒）" || bad "放开 UDP 后没有重连"
[ "${t:-99999}" -le 10000 ] || bad "重连用了 ${t}ms，超过 10 秒"
wait_field a no_data_path "" 10 && ok "诊断随之消失" || bad "诊断没有消失"
wait_row b out "$ID03" state withdrawn 20 && ok "撤回通知在路径恢复后送达 B" || bad "B 没收到撤回通知"
echo "轮,断开秒,重连_ms,路径" >"$OUT/failover-reconnect.csv"
for n in $(seq "$R6"); do
  https_only; off=$(( 20 + RANDOM % 9 )); sleep "$off"
  t0=$(ms); in_ns "$A" nft delete table inet fo_https; p=none
  for _ in $(seq 150); do p="$(path a "${VIP[b]}")"; { [ "$p" = direct ] || [ "$p" = relay ]; } && break; sleep 0.2; done
  echo "$n,$off,$(( $(ms) - t0 )),$p" >>"$OUT/failover-reconnect.csv"
done
r6=0; python3 - "$OUT/failover-reconnect.csv" >"$W/reconnect.out" <<'PY' || r6=$?
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
ok = [int(r["重连_ms"]) for r in rows if r["路径"] in ("direct", "relay")]
v = sorted(ok); pct = lambda p: v[min(len(v) - 1, int(round(p * (len(v) - 1))))]
paths = {}
for r in rows:
    paths[r["路径"]] = paths.get(r["路径"], 0) + 1
print("%d 轮，重连 %d 轮（%s）；P50 %d / P95 %d / 最大 %d 毫秒" % (len(rows), len(ok), "、".join(f"{k} {n}" for k, n in sorted(paths.items())), pct(.5), pct(.95), v[-1]) if v else "没有一轮重连")
sys.exit(0 if v and len(ok) == len(rows) and pct(.95) <= 10000 else 1)
PY
while read -r l; do say "  $l"; done <"$W/reconnect.out"
[ "$r6" = 0 ] && ok "只通 HTTPS 20～28 秒后放开 UDP：每轮都自动重连，P95 ≤ 10 秒（NFR-04；实验网 RTT 不到 1 毫秒，业务流在跑；failover-reconnect.csv）" || bad "重连不满足（failover-reconnect.csv）"

say "== 5 签名器停机：显示签名器健康与实际剩余；到期停流；恢复后不复活已撤回的授权"
ssh_stream s5 || bad "SSH 会话没有建立"
for _ in $(seq 200); do left=$(( $(sfield a proof_valid_until) - $(date +%s) )); [ "$left" -ge 110 ] && break; sleep 0.25; done
stop_signer; t0=$(ms)
wait_field a signer late 90 && ok "签名器停机 $(( ($(ms) - t0) / 1000 )) 秒后 A 显示签名器可能停机（证明签发距今超过寿命的一半）" || bad "A 没有显示签名器可能停机"
ctl a peers >"$OUT/failover-peers-signer.txt" 2>&1 || true
grep -q "签名器可能停机：证明已 .*没有续签，.*后业务访问全部暂停" "$OUT/failover-peers-signer.txt" && ok "peers 写明多久没续签、还剩多久业务全部暂停（failover-peers-signer.txt）" || bad "peers 没有写明签名器状态"
r="$(rc ctl a doctor --json)"; grep -q "签名器可能停机" "$W/last.out" && [ "$r" = 1 ] && ok "doctor 的 state-proof 失败并写明签名器可能停机" || bad "doctor（退出码 $r）"
t="$(tray a 'model.tray_state(status)[0] + "|" + model.tray_state(status)[1]')"
case "$t" in limited\|*签名器可能停机*) ok "托盘：连接受限，悬停写明签名器可能停机与剩余";; *) bad "托盘：$t";; esac
ctl b withdraw --id "$ID01" >/dev/null
wait_row a out "$ID01" state withdrawn 5 && tsilent 7201 1 && ok "签名器停机期间 B 撤回 A→B:7201：立即停止，A 收到通知" || bad "签名器停机期间撤回"
end="$(sfield a proof_valid_until)"; endb="$(sfield b proof_valid_until)"; [ "$endb" -lt "$end" ] && end="$endb"
while [ "$(date +%s)" -lt $(( end - 3 )) ]; do sleep 0.5; done
grew "$W/ssh-s5.log" 1 && ok "截止前 SSH 照常" || bad "截止前 SSH 已不交付"
sleep 6
lt="$(last_ts "$W/ssh-s5.log")"; d=$(( lt - end * 1000 ))
[ "$d" -le 1500 ] && ! grew "$W/ssh-s5.log" 2 && ok "到截止停流：最后一行$(rel "$d")" || bad "截止后仍交付（最后一行$(rel "$d")）"
[ "$(sfield a proof_valid_until)" = 0 ] || [ -n "$(sfield a proof_problem)" ] && ok "A 显示证明不可用、业务全部暂停" || bad "A 仍显示证明可用"
start_signer
wait_proof a && wait_proof b && ok "签名器恢复后自动取得新证明" || bad "签名器恢复后没取得新证明"
ssh_back s5 "$(ms)" 取得新证明后
for _ in $(seq 60); do "${SSH[@]}" true 2>/dev/null && break; sleep 0.5; done
"${SSH[@]}" true && ok "SSH 恢复" || bad "SSH 没有恢复"
[ "$(row a out "$ID01" state)" = withdrawn ] && [ "$(row b in "$ID01" state)" = withdrawn ] && ! send a "${VIP[b]}" 7201 x 1 >/dev/null 2>&1 \
  && ok "已撤回的 A→B:7201 没有复活（两端仍是已撤回，连接不通）" || bad "已撤回的授权复活了"
[ "$(sfield a signer)" = ok ] && ok "签名器状态恢复正常" || bad "签名器状态 $(sfield a signer)"

say "== 4 G 整机断开并超过证明寿命"
ctl a request --submit "$ID01" >/dev/null; wait_row b in "$ID01" state pending 10 && approve b "$ID01" --for permanent >/dev/null
wait_row a out "$ID01" effective true 10 || bad "A→B:7201 重新授权失败"
ssh_stream s4 || bad "SSH 会话没有建立"
for _ in $(seq 200); do left=$(( $(sfield a proof_valid_until) - $(date +%s) )); [ "$left" -ge 110 ] && break; sleep 0.25; done
stop_gw; ip link set qlab-g down; t0=$(ms)
wait_field a control offline 60 && ok "G 断开 $(( ($(ms) - t0) / 1000 )) 秒后 A 显示控制面离线（连续 3 次同步失败）" || bad "A 没有显示控制面离线"
ctl a peers >"$OUT/failover-peers-offline.txt" 2>&1 || true
grep -q "离线 本机观察 · 最后同步\|控制面离线（本机观察，最后同步" "$OUT/failover-peers-offline.txt" && grep -q "已建连接可用到安全截止 .*（剩余" "$OUT/failover-peers-offline.txt" \
  && ok "peers 写明控制面离线与安全截止、剩余时间（failover-peers-offline.txt）" || bad "peers 没有写明控制面离线与安全截止"
[ "$(sfield a signer)" = unknown ] && ok "控制面离线时不对签名器下结论（unknown）" || bad "控制面离线时签名器为 $(sfield a signer)"
t="$(tray a 'model.tray_state(status)[0] + "|" + model.tray_state(status)[1]')"
case "$t" in limited\|*控制面离线*安全截止*) ok "托盘：连接受限，悬停写明控制面离线与安全截止";; *) bad "托盘：$t";; esac
grew "$W/ssh-s4.log" 1 && tflowing 7201 3 && ok "G 断开后已建直连 A↔B 的 SSH 与长连接继续" || bad "G 断开后直连业务中断"
ctl b withdraw --id "$ID01" >/dev/null
wait_row a out "$ID01" state withdrawn 5 && tsilent 7201 1 && ok "G 断开时 B 直接把撤回通知发给 A，A 收到并停止" || bad "G 断开时撤回通知没送达"
ctl a request --submit "$ID01" >/dev/null; wait_row b in "$ID01" state pending 10 && approve b "$ID01" --for permanent >/dev/null
wait_row a out "$ID01" effective true 10 && tflowing 7201 10 && ok "G 断开时 A 重新申请、B 批准，直连上恢复（证明仍有效）" || bad "G 断开时重新批准没恢复"
end="$(sfield a proof_valid_until)"; endb="$(sfield b proof_valid_until)"; [ "$endb" -lt "$end" ] && end="$endb"
while [ "$(date +%s)" -lt $(( end - 3 )) ]; do sleep 0.5; done
grew "$W/ssh-s4.log" 1 && ok "安全截止前直连业务一直可用" || bad "截止前已不交付"
sleep 6
lt="$(last_ts "$W/ssh-s4.log")"; d=$(( lt - end * 1000 ))
[ "$d" -le 1500 ] && ! grew "$W/ssh-s4.log" 2 && tsilent 7201 2 && ok "到安全截止停流：SSH 最后一行$(rel "$d")，长连接也停了" || bad "截止后仍交付（最后一行$(rel "$d")）"
ip link set qlab-g up; start_gw; t0=$(ms)
wait_field a control online 60 && wait_proof a && wait_proof b && ok "G 恢复 $(( ($(ms) - t0) / 1000 )) 秒后自动补取：控制面在线、证明有效" || bad "G 恢复后没有补取"
ssh_back s4 "$(ms)" 取得新证明后
tflowing 7201 20 && ok "业务自动恢复" || bad "业务没有恢复"

say "== 10 重新连上、与对端核对完之前：已建连接一个包也不交付，核对后同一条连接续上（POL-04）"
# 与 B 重新连上以后，A 要先与 B 核对最新决定才恢复 A→B 的出站。把 A、B 之间隧道里的控制端口流量丢掉，
# 让核对停住；这段时间 B 仍在 SSH 会话里输出，包经隧道到达 A。修好之前，A 在核对期间把 A→B:22 从上游规则里
# 去掉，上游据此删掉这条连接的状态跟踪，之后 B 的包一律被当作没有规则的入站丢掉，会话再也接不上。
wait_path a "${VIP[b]}" direct 60 >/dev/null || true
ssh_stream s10 || bad "SSH 会话没有建立"
in_ns "$A" nft -f - <<NFT
table inet fo_ctl {
  chain out { type filter hook output priority -10; oifname "qiao0" ip daddr ${VIP[b]} tcp dport 4243 drop; }
  chain in { type filter hook input priority -10; iifname "qiao0" ip saddr ${VIP[b]} tcp dport 4243 drop; }
}
NFT
https_only
wait_path a "${VIP[b]}" none 40 >/dev/null || bad "A 到 B 没有断开"
in_ns "$A" nft delete table inet fo_https
wait_path a "${VIP[b]}" direct 30 >/dev/null || bad "放开 UDP 后 A 到 B 没有重连"
sleep 1; why="$(row a out "$ID22" reason)"; n0=$(wc -l <"$W/ssh-s10.log"); sleep 15; n1=$(wc -l <"$W/ssh-s10.log")
[ "$why" = "尚未与对端核对最新决定" ] && [ "$n1" = "$n0" ] && [ "$(path a "${VIP[b]}")" = direct ] \
  && ok "重新连上后 A→B:22 停在“$why”：直连已通、B 在输出，15 秒里 SSH 一行也没交付" || bad "核对完成前：理由“$why”，SSH 交付了 $(( n1 - n0 )) 行"
t0=$(ms); in_ns "$A" nft delete table inet fo_ctl
wait_row a out "$ID22" reason "" 30 && ok "放开控制端口后 $(( $(ms) - t0 ))ms 核对完成，A→B:22 恢复放行" || bad "放开控制端口后没有核对完成（理由“$(row a out "$ID22" reason)”）"
ssh_back s10 "$t0" 放开后

say "== 11 只有 A 的证明过期（A 到 G 的控制通路断开超过证明寿命，A↔B 直连照常、B 的证明有效）：A 到截止停流，取得新证明后同一个 SSH 会话续上（POL-05）"
# 两端同时到期时（第 4、5 步），B 的包在 B 自己的闸门就被挡住，到不了 A。只有 A 到期、B 照常时，B 的重传经直连到达 A：
# 修好之前，A 这段时间把规则从上游配置里拿掉，上游据此删掉这条连接的状态跟踪，A 取得新证明后会话也接不上（休眠唤醒同理）。
wait_path a "${VIP[b]}" direct 60 >/dev/null || true
wait_proof a; wait_proof b
ssh_stream s11 || bad "SSH 会话没有建立"
in_ns "$A" nft -f - <<NFT
table inet fo_nosync {
  chain out { type filter hook output priority -10; ip daddr $GIP tcp dport 8443 drop; }
}
NFT
end="$(sfield a proof_valid_until)"
while [ "$(date +%s)" -lt $(( end + 8 )) ]; do sleep 0.5; done
lt="$(last_ts "$W/ssh-s11.log")"; d=$(( lt - end * 1000 ))
[ "$d" -le 1500 ] && ! grew "$W/ssh-s11.log" 2 && [ "$(path a "${VIP[b]}")" = direct ] && [ -z "$(sfield b proof_problem)" ] \
  && ok "A 到截止停流（最后一行$(rel "$d")）；A↔B 仍是直连，B 的证明有效" || bad "A 到截止：最后一行$(rel "$d")，路径 $(path a "${VIP[b]}")，B 的证明问题“$(sfield b proof_problem)”"
t0=$(ms); in_ns "$A" nft delete table inet fo_nosync
wait_proof a && ok "恢复控制通路后 $(( $(ms) - t0 ))ms 取得新证明" || bad "恢复控制通路后没有取得新证明"
ssh_back s11 "$t0" 恢复控制通路后

say "== 9 秘密"
grep -rl "$TOKEN" "$OUT" 2>/dev/null && bad "证据里出现了 API 令牌" || ok "证据目录里没有 API 令牌"
grep -l "$(cat "$W/unlock")" "$OUT"/* 2>/dev/null && bad "证据里出现了解锁材料" || ok "证据目录里没有解锁材料"
grep -q "$TOKEN\|$(cat "$W/unlock")" "$W"/*.qiaod.log "$W/gw.log" && bad "日志里出现了秘密" || ok "qiaod 与网关日志里没有秘密"
dump_status
grep -q "$AIP\|$BIP\|$CIP" "$W"/*/status-dump.json && bad "本机接口的状态里出现了对端真实地址" || ok "本机接口的状态不含对端真实地址"

say ""
[ "$FAILS" = 0 ] && say "结果：全部通过" || say "结果：$FAILS 项未通过"
exit "$FAILS"

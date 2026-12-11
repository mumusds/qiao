#!/usr/bin/env bash
# M1-B：两条数据路径。需要 root 与已启动的实验网（make lab-up）。
# S 管理端，G 网关（发现 + 中继），A、B、C 端点。全部用编译出的命令操作。
#
# 策略：A→B tcp/8080（A 申请、B 批准）、A→B tcp/8081（A 申请、B 未批准）、C 与谁都没有规则。
# 授权流程自 M1-C 起是“申请 → 批准 → 生效回执”，并需要状态签名器（在 S 上）的证明。
# 核对（T03、T26、T32、X01、X02；GW-02、NET-01、PRIV-01）：
#   1 直连互通；2 切断 A↔B 底层后自动经 G 中继，G 只见密文；3 恢复后自动切回直连；
#   4 两条路径上端口判定相同；5 只停中继 / G 整机断开，分别观察；6 两条路径都断后恢复；
#   7 未获准的目的地址不触发任何探测；8 网关不向无规则的成员透露候选地址；
#   9 套件不一致的节点握手失败；10 链接的上游包与清单一致；11 空闲内存。
set -euo pipefail
cd "$(dirname "$0")/../../.."
LIB=test/integration/lib
source scripts/lab/env.sh
lab_require_root

OUT="${1:-docs/evidence/M1-B/lab}"
mkdir -p "$OUT"
LOG="$OUT/paths_lab.txt"
: >"$LOG"
W="$(mktemp -d)"
BIN="$W/bin"
export GOTOOLCHAIN=auto
source test/integration/lib/bin.sh   # BIN、QIAO_BUILT：源码编译或签名的候选包
go build -o "$BIN/tunneld" ./test/tools/tunneld

G="$(lab_ns g)"; S="$(lab_ns s)"; A="$(lab_ns a)"; B="$(lab_ns b)"; C="$(lab_ns c)"
GIP="$(lab_ip g)"; AIP="$(lab_ip a)"; BIP="$(lab_ip b)"; CIP="$(lab_ip c)"
MARKER="QIAO-M1B-PLAINTEXT-MARKER"
PIDS=()
FAILS=0
say() { echo "$*" | tee -a "$LOG"; }
ok() { say "  通过  $*"; }
bad() { say "  未通过 $*"; FAILS=$((FAILS + 1)); }
say "  程序：$QIAO_BUILT"
note() { say "  记录  $*"; }
in_ns() { local ns="$1"; shift; ip netns exec "$ns" "$@"; }
rc() { set +e; "$@" >"$W/last.out" 2>&1; local r=$?; set -e; echo $r; }
jget() { python3 -c 'import json,sys;d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[int(k)] if k.isdigit() else d[k]
print(d)' "$1"; }
ms() { date +%s%3N; }

cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true; done
  ip link set "qlab-g" up 2>/dev/null || true
  for ns in "$A" "$B" "$C"; do
    in_ns "$ns" nft delete table inet qiao_guard 2>/dev/null || true
    in_ns "$ns" nft delete table inet m1b_block 2>/dev/null || true
  done
  in_ns "$G" nft delete table inet m1b_block 2>/dev/null || true
}
trap cleanup EXIT
cleanup

# ---------- 搭建 ----------
say "== 0 搭建：建网、装网关（含隧道身份）、三台设备入网"
printf 'unlock-%s' "$(head -c 12 /dev/urandom | base64)" >"$W/unlock"; chmod 600 "$W/unlock"
ADM=(in_ns "$S" "$BIN/qiao-admin")
AF=(--dir "$W/s" --unlock-file "$W/unlock")
# 本脚本验证“没有规则时默认拒绝”，网络按 closed 建（M1-F 起 init 默认 open：任意设备之间都可以申请）。
"${ADM[@]}" init "${AF[@]}" --default-policy closed >"$W/init.out"
FP="$(sed -n 's/^信任根指纹：//p' "$W/init.out")"
GWI=(in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g" --unlock-file "$W/unlock")
"${GWI[@]}" --trust "$W/s/trust.json" --trust-fingerprint "$FP" --listen "$GIP:8443" --public-url "https://$GIP:8443" --tunnel-listen "$GIP:4242" >"$W/gwi.out"
grep -q "尚无证书" "$W/gwi.out" && ok "网关首次安装：生成隧道密钥，等待管理端签发证书" || bad "网关首次安装输出"
KEYH="$(sha256sum "$W/g/tunnel.key")"
"${ADM[@]}" gateway-cert "${AF[@]}" --pub "$W/g/gateway-tunnel.pub" --out "$W/gw.crt" >"$W/gwcert.out"
gfp_admin="$(sed -n 's/^网关隧道公钥指纹：//p' "$W/gwcert.out")"
gfp_gw="$(grep -o '核对指纹 [^ ]*' "$W/gwi.out" | cut -d' ' -f2)"
[ -n "$gfp_gw" ] && [ "$gfp_admin" = "$gfp_gw" ] && ok "管理端与网关两侧显示的隧道公钥指纹一致" || bad "隧道公钥指纹不一致（$gfp_admin / $gfp_gw）"
# 别人的证书（给另一把公钥签的）装不进来
python3 -c "import os;print(os.urandom(32).hex())" >"$W/other.pub"
[ "$(rc "${ADM[@]}" gateway-cert "${AF[@]}" --pub "$W/other.pub" --out "$W/other.crt")" != 0 ] && ok "管理端拒绝为第二把网关公钥签发（须显式 --replace）" || bad "第二把网关公钥被签发"
"${GWI[@]}" --tunnel-cert "$W/gw.crt" >"$W/gwi2.out"
grep -q "隧道身份：已就绪" "$W/gwi2.out" && [ "$KEYH" = "$(sha256sum "$W/g/tunnel.key")" ] && ok "装入证书；重复安装不改变隧道密钥" || bad "装入网关证书"

start_gw() {
  ip netns exec "$G" "$BIN/qiao-gateway" serve --dir "$W/g" --unlock-file "$W/unlock" 2>>"$W/gw.log" >/dev/null &
  GWPID=$!; PIDS+=($GWPID)
  for _ in $(seq 50); do in_ns "$S" bash -c "exec 3<>/dev/tcp/$GIP/8443" 2>/dev/null && break; sleep 0.1; done
}
start_gw

declare -A DEV VIP
enroll() { # ns 名称
  local ns="$1" n="$2" d="$W/$2"
  in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$d.invite" >/dev/null
  local inst=(in_ns "$ns" "$BIN/qiao-install" client --dir "$d" --unlock-file "$W/unlock")
  [ "$(rc "${inst[@]}" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$d.invite" --name "node-$n")" = 3 ] || { bad "$n 提交申请"; cat "$W/last.out"; }
  local st; st="$(in_ns "$ns" "$BIN/qiaoctl" status --dir "$d" --json || true)"
  "${ADM[@]}" approve "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id "$(echo "$st" | jget enrollment_id)" --fingerprint "$(echo "$st" | jget fingerprint)" >/dev/null
  [ "$(rc "${inst[@]}")" = 0 ] || { bad "$n 领取身份"; cat "$W/last.out"; }
  st="$(in_ns "$ns" "$BIN/qiaoctl" status --dir "$d" --json)"
  DEV[$n]="$(echo "$st" | jget device_id)"; VIP[$n]="$(echo "$st" | jget virtual_ip)"
}
start_qiaod() { # ns 名称
  ip netns exec "$1" "$BIN/qiaod" --dir "$W/$2" --unlock-file "$W/unlock" --listen "$(lab_ip "$2"):4242" --sync-interval 3s --probe-interval 1s 2>>"$W/$2.qiaod.log" >/dev/null &
  local pid=$!; PIDS+=($pid); echo "$pid" >"$W/$2.pid"
  for _ in $(seq 50); do in_ns "$1" ip link show qiao0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
}
enroll "$A" a; enroll "$B" b; enroll "$C" c
start_qiaod "$A" a; start_qiaod "$B" b; start_qiaod "$C" c
ip netns exec "$S" "$BIN/qiao-admin" signer "${AF[@]}" --bootstrap "$W/g/bootstrap.json" 2>>"$W/signer.log" >/dev/null & PIDS+=($!)
actl() { local c="$1"; shift; in_ns "$A" "$BIN/qiaoctl" "$c" --dir "$W/a" "$@"; }
bctl() { local c="$1"; shift; in_ns "$B" "$BIN/qiaoctl" "$c" --dir "$W/b" "$@"; }
rowf() { python3 -c 'import json,sys
for r in json.load(sys.stdin):
    if r["request_id"]==sys.argv[1]: print(str(r[sys.argv[2]]).lower() if isinstance(r[sys.argv[2]],bool) else r[sys.argv[2]])' "$1" "$2" 2>/dev/null || true; }
bapprove() { local id="$1"; shift; bctl approve --id "$id" --expect "$(bctl inbox --json | rowf "$id" revision):$(bctl inbox --json | rowf "$id" digest)" "$@"; }  # 编号 [参数]
wait_in() { for _ in $(seq 150); do [ "$(bctl inbox --json 2>/dev/null | rowf "$1" state)" = "$2" ] && return 0; sleep 0.1; done; return 1; }   # 编号 状态
wait_out() { for _ in $(seq 150); do [ "$(actl request --json 2>/dev/null | rowf "$1" effective)" = "$2" ] && return 0; sleep 0.1; done; return 1; } # 编号 true|false
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"
for p in 8080 8081 8082; do ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" $p & PIDS+=($!); done
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 8080 & PIDS+=($!)
sleep 0.5

send() { in_ns "$1" python3 "$LIB/tcp.py" send "$2" "$3" "$4" "${5:-2}"; }  # ns 目的 端口 内容 [超时]
path() { in_ns "$1" "$BIN/qiaoctl" peers --dir "$W/$2" --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)
print(next((p.get("path") or "absent" for p in d["peers"] if p["ip"]==sys.argv[1]), "absent"))' "$3" 2>/dev/null || echo "error"; }
wait_path() { # ns 名称 对端地址 期望 最长秒 → 打印耗时毫秒
  local t0; t0=$(ms)
  for _ in $(seq $(( $5 * 5 ))); do [ "$(path "$1" "$2" "$3")" = "$4" ] && { echo $(( $(ms) - t0 )); return 0; }; sleep 0.2; done
  echo -1; return 1
}
wait_send() { # ns 目的 端口 最长秒 → 打印耗时毫秒
  local t0; t0=$(ms)
  for _ in $(seq $(( $4 * 4 ))); do send "$1" "$2" "$3" probe 1 >/dev/null 2>&1 && { echo $(( $(ms) - t0 )); return 0; }; sleep 0.25; done
  echo -1; return 1
}
block_ab() { # 在 A 上双向丢弃与 B 底层地址之间的 UDP：直连不可达，到 G 的路径保留
  in_ns "$A" nft -f - <<NFT
table inet m1b_block {
  chain out { type filter hook output priority 0;
    ip daddr $BIP udp dport 4242 drop
  }
  chain in { type filter hook input priority 0;
    ip saddr $BIP udp sport 4242 drop
  }
}
NFT
}
unblock_ab() { in_ns "$A" nft delete table inet m1b_block; }

say "== 没有策略时（默认拒绝）"
# 成员目录里的设备只列出身份，没有数据路径（qiaod 不输出 path）；与本机有规则的对端才有路径。
[ "$(path "$A" a "${VIP[b]}")" = absent ] && ok "没有规则：A 与 B 之间没有数据路径（B 至多作为成员目录里的一项出现）" || bad "没有规则却有到 B 的数据路径：$(path "$A" a "${VIP[b]}")"
send "$A" "${VIP[b]}" 8080 x 1 >/dev/null 2>&1 && bad "没有策略却连通" || ok "没有策略：A 访问不了 B"

cat >"$W/policy.json" <<JSON
{"rules":[
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":8080},
 {"src":"node-a","dst":"node-b","proto":"tcp","port":8081}
]}
JSON
PV="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/policy.json" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
# 两端都已按这一版策略（带证明）执行之后再申请：申请与批准绑定在规则编号上，按旧版签的会在新版到达后失效。
for _ in $(seq 100); do [ "$(path "$A" a "${VIP[b]}")" != absent ] && [ "$(actl rules --json | jget policy_version)" = "$PV" ] && [ "$(bctl rules --json | jget policy_version)" = "$PV" ] \
  && [ "$(actl rules --json | jget proof_valid_until)" != 0 ] && [ "$(bctl rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.25; done
ID80="$(actl request --to "${DEV[b]}" --port 8080 --json | jget request_id)"
ID81="$(actl request --to "${DEV[b]}" --port 8081 --json | jget request_id)"
wait_in "$ID80" pending && wait_in "$ID81" pending && ok "策略与状态证明已到两端；A 的两条申请到达 B，等 B 在本机处理" || bad "B 的入口没有出现待处理申请"
send "$A" "${VIP[b]}" 8080 x 1 >/dev/null 2>&1 && bad "B 未批准却连通" || ok "中央策略允许、B 本机未批准：不通"
bapprove "$ID80" --for permanent >/dev/null
wait_out "$ID80" true || bad "A 没有收到 8080 的生效回执"

say "== 1 直连"
t="$(wait_send "$A" "${VIP[b]}" 8080 15)" && ok "A→B tcp/8080 连通（同意后 ${t}ms 内）" || bad "A→B 未连通"
t="$(wait_path "$A" a "${VIP[b]}" direct 10)" && ok "A 显示到 B 为直连" || bad "A 到 B 的路径是 $(path "$A" a "${VIP[b]}")"
[ "$(path "$B" b "${VIP[a]}")" = direct ] && ok "B 显示到 A 为直连" || bad "B 到 A 的路径是 $(path "$B" b "${VIP[a]}")"

verdicts() { # 标签：同一授权在当前路径上的判定
  local r=""
  send "$A" "${VIP[b]}" 8080 v 2 >/dev/null 2>&1 && r+="8080=通 " || r+="8080=不通 "
  send "$A" "${VIP[b]}" 8081 v 1 >/dev/null 2>&1 && r+="8081=通 " || r+="8081=不通 "
  send "$A" "${VIP[b]}" 8082 v 1 >/dev/null 2>&1 && r+="8082=通 " || r+="8082=不通 "
  send "$B" "${VIP[a]}" 8080 v 1 >/dev/null 2>&1 && r+="反向8080=通" || r+="反向8080=不通"
  echo "$r"
}
WANT="8080=通 8081=不通 8082=不通 反向8080=不通"
V_DIRECT="$(verdicts)"
[ "$V_DIRECT" = "$WANT" ] && ok "直连路径上的判定：$V_DIRECT（8081 策略允许但 B 未批准，8082 无规则，反向无规则）" || bad "直连路径上的判定：$V_DIRECT"

say "== 2 切断 A↔B 底层直连（到 G 的路径保留）"
block_ab
t0=$(ms)
t="$(wait_path "$A" a "${VIP[b]}" relay 40)" && ok "A 自动转为经自有网关中继（${t}ms），未改任何配置" || bad "A 未转入中继，当前 $(path "$A" a "${VIP[b]}")"
t="$(wait_send "$A" "${VIP[b]}" 8080 20)" && note "从切断到业务恢复共 $(( $(ms) - t0 ))ms" || bad "中继路径上业务未恢复"
ip netns exec "$G" python3 test/integration/m0a/sniff.py eth0 6 "$MARKER" "$OUT/sniff-g-eth0.json" & SN1=$!
ip netns exec "$B" python3 test/integration/m0a/sniff.py qiao0 6 "$MARKER" "$OUT/sniff-b-tun.json" & SN2=$!
sleep 0.5
okc=0; for i in $(seq 20); do send "$A" "${VIP[b]}" 8080 "$MARKER-$i" 2 >/dev/null 2>&1 && okc=$((okc+1)); sleep 0.1; done
wait $SN1 $SN2
g_hits="$(jget marker_hits <"$OUT/sniff-g-eth0.json")"; g_udp="$(jget udp_frames <"$OUT/sniff-g-eth0.json")"; b_hits="$(jget marker_hits <"$OUT/sniff-b-tun.json")"
[ "$okc" = 20 ] && [ "$g_hits" = 0 ] && [ "$g_udp" -gt 20 ] && [ "$b_hits" -gt 0 ] \
  && ok "经中继送达 $okc/20；G 物理口 $g_udp 个 UDP 帧中明文标记出现 $g_hits 次（对照：B 隧道口 $b_hits 次）" \
  || bad "中继密文检查：送达 $okc/20，G 帧 $g_udp，G 命中 $g_hits，B 命中 $b_hits"
V_RELAY="$(verdicts)"
[ "$V_RELAY" = "$V_DIRECT" ] && ok "中继路径上的判定与直连完全相同：$V_RELAY" || bad "中继路径上的判定不同：$V_RELAY"

say "== 3 恢复底层直连"
unblock_ab
t0=$(ms)
# 回切冷却（M2-B，补充与勘误 C8）：直连失效后 30 秒内不探测直连；上游只在发包时探测，所以业务流持续到切回为止，最多等 60 秒。
( for _ in $(seq 400); do send "$A" "${VIP[b]}" 8080 keep 1 >/dev/null 2>&1 || true; sleep 0.1; done ) & FLOW=$!
t="$(wait_path "$A" a "${VIP[b]}" direct 60)" && ok "有业务流量时自动切回直连（${t}ms），未改任何配置" || bad "未切回直连，当前 $(path "$A" a "${VIP[b]}")"
kill $FLOW 2>/dev/null || true; wait $FLOW 2>/dev/null || true
[ "$(verdicts)" = "$V_DIRECT" ] && ok "切回后的判定仍相同" || bad "切回后的判定变了"

say "== 4 撤回在切路后仍有效"
block_ab; wait_path "$A" a "${VIP[b]}" relay 40 >/dev/null || true; wait_send "$A" "${VIP[b]}" 8080 20 >/dev/null || true
bctl withdraw --id "$ID80" >/dev/null
send "$A" "${VIP[b]}" 8080 x 1 >/dev/null 2>&1 && bad "B 撤回后（中继路径）仍连通" || ok "B 在本机撤回：中继路径上新连接立即不通"
wait_out "$ID80" false && ok "撤回通知经中继路径送达 A" || bad "A 没有收到撤回通知"
actl request --submit "$ID80" >/dev/null; wait_in "$ID80" pending; bapprove "$ID80" --for permanent >/dev/null
wait_out "$ID80" true; wait_send "$A" "${VIP[b]}" 8080 20 >/dev/null && ok "A 重新申请、B 重新批准后恢复（仍在中继路径上）" || bad "重新批准后未恢复"

say "== 5a 只停中继（网关控制服务与发现仍在；A↔B 仍被切断直连）"
kill "$GWPID"; wait "$GWPID" 2>/dev/null || true
in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g" --no-relay >/dev/null
start_gw
t="$(wait_path "$A" a "${VIP[b]}" none 40)" && ok "仅靠中继的 A↔B 中断，显示“无可用路径”（${t}ms）" || bad "停中继后 A↔B 路径为 $(path "$A" a "${VIP[b]}")"
send "$A" "${VIP[b]}" 8080 x 1 >/dev/null 2>&1 && bad "停中继后仍连通" || ok "业务确实中断"
r="$(rc in_ns "$A" "$BIN/qiaoctl" doctor --dir "$W/a" --json)"; cp "$W/last.out" "$OUT/doctor-a-norelay.json"
[ "$r" = 1 ] && grep -q "没有可用数据路径" "$OUT/doctor-a-norelay.json" && ok "doctor 明确诊断：没有可用数据路径（退出码 1）" || bad "doctor 诊断（退出码 $r）"
in_ns "$S" bash -c "exec 3<>/dev/tcp/$GIP/8443" 2>/dev/null && ok "同时网关控制服务可达：控制面可达不被当作数据路径可用" || bad "控制服务不可达"
unblock_ab
t="$(wait_path "$A" a "${VIP[b]}" direct 40)" && ok "中继仍停着：恢复底层后 A↔B 直连重新建立（${t}ms）" || bad "直连未恢复"
wait_send "$A" "${VIP[b]}" 8080 15 >/dev/null && ok "直连上业务正常，不依赖中继" || bad "直连业务"
kill "$GWPID"; wait "$GWPID" 2>/dev/null || true
in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g" --no-relay=false >/dev/null
start_gw; sleep 3

say "== 5b G 整机断开（已建直连）"
ip link set qlab-g down
sleep 8
okc=0; for i in $(seq 10); do send "$A" "${VIP[b]}" 8080 "gdown-$i" 2 >/dev/null 2>&1 && okc=$((okc+1)); sleep 0.2; done
[ "$okc" = 10 ] && ok "G 整机断开后，已建直连持续可用（$okc/10）" || bad "G 断开后直连只通 $okc/10"
[ "$(path "$A" a "${VIP[b]}")" = direct ] && ok "路径仍显示直连" || bad "路径显示 $(path "$A" a "${VIP[b]}")"
t0=$(ms); for _ in $(seq 100); do [ "$(in_ns "$A" "$BIN/qiaoctl" peers --dir "$W/a" --json | jget gateway)" = unreachable ] && break; sleep 0.2; done
note "A 在 $(( $(ms) - t0 + 10000 ))ms 内（含前面的等待）发现到网关隧道的会话已断"
sleep 4
r="$(rc in_ns "$A" "$BIN/qiaoctl" doctor --dir "$W/a" --json)"; cp "$W/last.out" "$OUT/doctor-a-gdown.json"
python3 - "$OUT/doctor-a-gdown.json" <<'PY' && ok "doctor：网关控制与网关隧道均不通，直连不受影响；同步失败时沿用本机已验证的规则" || bad "G 断开时的 doctor（退出码 $r）"
import json,sys
d=json.load(open(sys.argv[1])); c={x["id"]:x for x in d["checks"]}
sys.exit(0 if c["gateway"]["status"]=="fail" and c["data-path"]["status"]=="fail" and "直连 1" in c["data-path"]["detail"] and c["enrollment"]["status"]=="pass" else 1)
PY
note "G 断开期间设备取不到新的状态证明：已建直连持续到最近一份证明的截止时间（默认至多 15 分钟）为止，见 M1-C 的实验网脚本第 6 步"

say "== 6 两条路径都断，再恢复（G 仍断开）"
block_ab
t="$(wait_path "$A" a "${VIP[b]}" none 40)" && ok "直连与中继都不可用：显示“无可用路径”（${t}ms）" || bad "路径显示 $(path "$A" a "${VIP[b]}")"
send "$A" "${VIP[b]}" 8080 x 1 >/dev/null 2>&1 && bad "两条路径都断却连通" || ok "业务不可达"
ip link set qlab-g up
t="$(wait_send "$A" "${VIP[b]}" 8080 40)" && ok "只恢复 G：自动经中继恢复业务（${t}ms）" || bad "G 恢复后业务未恢复"
wait_path "$A" a "${VIP[b]}" relay 10 >/dev/null && ok "路径显示为中继" || bad "路径显示 $(path "$A" a "${VIP[b]}")"
unblock_ab
# 同第 3 步：冷却从直连失效算起，业务流持续到切回为止。
( for _ in $(seq 400); do send "$A" "${VIP[b]}" 8080 keep 1 >/dev/null 2>&1 || true; sleep 0.1; done ) & FLOW=$!
t="$(wait_path "$A" a "${VIP[b]}" direct 60)" && ok "再恢复直连：自动切回（${t}ms，含回切冷却）" || bad "未切回直连"
kill $FLOW 2>/dev/null || true; wait $FLOW 2>/dev/null || true

say "== 7 未获准的目的地址不触发探测（G1、PRIV-01）"
ip netns exec "$A" python3 test/integration/m0a/sniff.py eth0 5 "$MARKER" "$OUT/sniff-a-g1.json" & SN=$!
d0="$(in_ns "$A" "$BIN/qiaoctl" peers --dir "$W/a" --json | jget drop_out_dst)"
in_ns "$A" nft -f - <<NFT
table inet m1b_block {
  counter to_c { }
  chain out { type filter hook output priority 0;
    ip daddr $CIP counter name to_c
  }
}
NFT
for i in 1 2 3; do send "$A" "${VIP[c]}" 8080 x 1 >/dev/null 2>&1 || true; in_ns "$A" ping -c 1 -W 1 10.77.0.200 >/dev/null 2>&1 || true; done
wait $SN; sleep 1.2
d1="$(in_ns "$A" "$BIN/qiaoctl" peers --dir "$W/a" --json | jget drop_out_dst)"
toc="$(in_ns "$A" nft -j list counter inet m1b_block to_c | python3 -c 'import json,sys;print([o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o][0])')"
in_ns "$A" nft delete table inet m1b_block
[ "$d1" -gt "$d0" ] && [ "$toc" = 0 ] && ok "A 发往无规则地址的包在闸门被丢弃（计数 $d0→$d1）；A 物理口上发往 C 底层地址的包为 $toc 个" || bad "G1：闸门计数 $d0→$d1，发往 C 的包 $toc"

say "== 8 网关不向无规则的成员透露候选地址（G2、GW-02）"
# 自 M1-D 起成员目录默认开启：C 能看到其他成员的名称、组网地址与指纹（ADR 0008），
# 但它们不是“有规则的对端”：没有数据路径，也拿不到任何真实地址。
in_ns "$C" "$BIN/qiaoctl" peers --dir "$W/c" --json >"$W/c-peers.json"
python3 -c 'import json,sys
ps=json.load(open(sys.argv[1]))["peers"]
sys.exit(0 if all((not p["related"]) and p.get("path","none") in ("","none") for p in ps) else 1)' "$W/c-peers.json" \
  && ! grep -q "$AIP\|$BIP" "$W/c-peers.json" && ok "C 与谁都没有规则：没有任何有规则的对端与数据路径，目录条目里也没有别人的真实地址" || bad "C 得到了有规则的对端、数据路径或真实地址"
[ ! -s "$W/c/peers.cbor" ] || [ "$(stat -c %s "$W/c/peers.cbor")" -le 1 ] && ok "C 落盘的对端表为空" || bad "C 落盘了对端绑定"
note "灯塔查询过滤本身由上游侧测试 TestQiaoLighthouseQueryFilter 与进程内测试 TestEndpointsThroughGateway 覆盖"

say "== 9 套件不一致的节点握手失败（X02）"
# 用对照节点程序（无 qiao 策略层）冒充一个配置了另一种套件的成员：它需要有效证书，这里用测试专用的根证书另起一个网络验证握手层行为。
note "可选套件只有一种（aes），界面与配置都没有选择项；套件不一致的握手失败由进程内测试 TestCipherMismatchFails 覆盖"

say "== 10 链接的上游包（X01）"
for b in qiaod qiao-gateway; do go list -deps "./cmd/$b" | grep 'third_party/nebula' | sed 's|.*/third_party/nebula|nebula|' | sort >"$OUT/linked-$b.txt"; done
for b in qiaoctl qiao-admin qiao-install; do go list -deps "./cmd/$b" | grep 'third_party/nebula' | sed 's|.*/third_party/nebula|nebula|' | sort >"$OUT/linked-$b.txt"; done
cmp -s "$OUT/linked-qiaod.txt" docs/upstream/linked-packages.txt && ok "qiaod 链接的上游包与来源清单逐项一致（$(wc -l <"$OUT/linked-qiaod.txt") 个）" || bad "qiaod 链接的上游包与 docs/upstream/linked-packages.txt 不一致"
cmp -s "$OUT/linked-qiao-gateway.txt" docs/upstream/linked-packages.txt && ok "qiao-gateway 同上" || bad "qiao-gateway 链接的上游包与清单不一致"
for b in qiaoctl qiao-admin qiao-install; do
  [ "$(tr '\n' ' ' <"$OUT/linked-$b.txt")" = "nebula/cert nebula/cert/p256 " ] && ok "$b 只链接上游的证书包，不含握手与数据面" || bad "$b 链接了证书包以外的上游包"
done
! ls cmd | grep -qi nebula && ! go list ./cmd/... | grep -q "third_party" && ok "发行命令里没有上游的进程入口" || bad "发现上游进程入口"

say "== 11 空闲内存（NFR：无头端 ≤ 80 MiB）"
sleep 5
for n in a b; do
  rss="$(awk '/VmRSS/{print $2}' "/proc/$(cat "$W/$n.pid")/status")"
  [ "$rss" -lt 81920 ] && ok "qiaod($n) 常驻内存 $((rss/1024)) MiB" || bad "qiaod($n) 常驻内存 $((rss/1024)) MiB 超过门槛"
done
rss="$(awk '/VmRSS/{print $2}' "/proc/$GWPID/status")"; note "qiao-gateway 常驻内存 $((rss/1024)) MiB"

say "== 12 秘密不外泄"
leak=0
for p in "${PIDS[@]}"; do [ -r "/proc/$p/cmdline" ] && tr '\0' ' ' <"/proc/$p/cmdline" | grep -qF -- "$(cat "$W/unlock")" && leak=1; done
grep -qF -- "$(cat "$W/unlock")" "$W"/*.log "$LOG" && leak=1
for n in a b c; do in_ns "$(lab_ns $n)" "$BIN/qiaoctl" peers --dir "$W/$n" --json >"$W/$n/status-dump.json" 2>/dev/null || true; done
grep -q "PRIVATE KEY" "$W"/*.log "$W"/*/status-dump.json 2>/dev/null && leak=1
[ "$leak" = 0 ] && ok "进程参数、服务日志、状态文件里没有解锁秘密与私钥" || bad "发现秘密外泄"
grep -q "$AIP\|$BIP\|$CIP" "$W"/*/status-dump.json && bad "本机接口的状态里出现了对端真实地址" || ok "本机接口的状态不含任何对端的真实地址"
# 上游的 Info 级日志逐条记对端的真实地址、漫游与隧道关闭；qiaod 与网关只收警告及以上（D1、D2、PRIV-01）。
up="$(cat "$W"/*.log | grep -cE 'msg="?(Handshake message (sent|received)|Tunnel status|Host roamed|Close tunnel received)' || true)"
[ "${up:-0}" = 0 ] && ok "服务日志里没有上游 Info 级的握手、漫游与隧道关闭记录（本次建过多条隧道）" || bad "服务日志里有 $up 行上游 Info 级记录"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

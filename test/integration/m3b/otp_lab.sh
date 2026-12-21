#!/usr/bin/env bash
# M3-B：凭动态码批准访问申请（勘误 D4、ADR 0030）。需要 root 与已启动的实验网（make lab-up）。
#
# 覆盖：B 启用后 A 带正确的码申请即生效并拿到回执；A 主动取消后 B 去掉规则；错码留待人工批准；
# 同一时间步的码不能再用；连续输错锁定该对端、不影响别的对端与人工批准、重启不解除；停用后码被忽略；
# 换绑；无人值守安装（client --otp-seed-out）。码与种子不出现在日志、事件、状态与本机库里。认证器 App 用 test/tools/totpgen 模拟。
#
# 用法：test/integration/m3b/otp_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M3-B/lab}"
mkdir -p "$OUT"
LOG="$OUT/otp_lab.txt"
: >"$LOG"
QIAOD_ARGS="--otp-peer-fails 3 --otp-peer-lock 2m"
source test/integration/lib/lab.sh
go build -o "$BIN/totpgen" ./test/tools/totpgen

# 用过的码记在 $W/used.codes（req 在子 shell 里运行，变量带不出来）：最后检查它们没有落进任何别的文件。
code() { "$BIN/totpgen" <"$W/b.otpauth"; }
wrong() { local good; good="$(code)"; local c=$(( (10#$good + 500000) % 1000000 )); printf '%06d' "$c"; }
# fresh：等到下一个时间步开头，保证接下来几秒内的码属于同一步、且此前没用过。
fresh() { sleep $(( 30 - $(date +%s) % 30 + 1 )); }
# req 节点 目的 端口 码 → 退出码；申请编号写进 $W/last.id
req() {
  local n="$1" to="$2" port="$3" c="$4"; echo "$c" >>"$W/used.codes"
  printf '%s\n' "$c" >"$W/$n.code"; chmod 600 "$W/$n.code"
  set +e; ctl "$n" request --to "$to" --port "$port" --otp-file "$W/$n.code" --json >"$W/last.out" 2>"$W/last.err"; local r=$?; set -e
  rm -f "$W/$n.code"
  python3 -c 'import json,sys
for l in open(sys.argv[1]):
    l=l.strip()
    if l.startswith("{"): print(json.loads(l).get("request_id","")); break' "$W/last.out" >"$W/last.id"
  echo $r
}
lastid() { cat "$W/last.id"; }
events() { ctl "$1" events --json | python3 -c 'import json,sys;print(sum(1 for e in json.load(sys.stdin) if e["kind"]==sys.argv[1]))' "$2"; }
# evfor 节点 种类 申请编号 → 这份申请名下这种事件的条数
evfor() { ctl "$1" events --json | python3 -c 'import json,sys;print(sum(1 for e in json.load(sys.stdin) if e["kind"]==sys.argv[1] and e.get("subject")==sys.argv[2]))' "$2" "$3"; }
# fails 节点 → 本机库里各对端“连续输错”计数之和（直接读库：只读打开）
fails() { python3 -c 'import sqlite3,sys
c=sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
print(sum(int(v) for (v,) in c.execute("SELECT v FROM meta WHERE k LIKE ?", ("otp_fail:%",))))' "$W/$1/grants.db"; }
# leakcheck 说明：用过的码与全部种子（SEEDS）不在日志、状态、事件与本机库里。
leakcheck() {
  dump_status
  mapfile -t USED < <(sort -u "$W/used.codes")
  ctl a events --json >"$W/a/events-dump.json"; ctl b events --json >"$W/b/events-dump.json"; ctl c events --json >"$W/c/events-dump.json"
  local leak=0 f c n sd
  for f in "$W"/*.qiaod.log "$W"/gw.log "$W"/signer.log "$W"/{a,b,c}/status-dump.json "$W"/{a,b,c}/events-dump.json; do
    [ -e "$f" ] || continue
    for sd in "${SEEDS[@]}"; do grep -q "$sd" "$f" && { leak=1; note "种子出现在 $f"; }; done
    for c in "${USED[@]}"; do grep -Eq "(^|[^0-9])$c([^0-9]|$)" "$f" && { leak=1; note "动态码出现在 $f"; }; done
  done
  for n in a b c; do
    strings -n 6 "$W/$n/grants.db" >"$W/$n.db.strings"
    for sd in "${SEEDS[@]}"; do grep -q "$sd" "$W/$n.db.strings" && { leak=1; note "种子出现在 $n 的本机库"; }; done
    for c in "${USED[@]}"; do grep -Eq "^$c$" "$W/$n.db.strings" && { leak=1; note "动态码出现在 $n 的本机库"; }; done
  done
  [ $leak = 0 ] && ok "$1：用过的 ${#USED[@]} 个码与 ${#SEEDS[@]} 份种子都没有出现在 qiaod、网关、签名器的日志，本机接口的状态与事件，以及三台设备的本机库里" || bad "$1：发现泄漏"
}

say "== 0 搭建：建网、网关、三台设备、状态签名器（$QIAO_BUILT）"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
cat >"$W/policy.json" <<JSON
{"rules":[
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9000},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9001},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9002},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9003},
 {"src":"${DEV[c]}","dst":"${DEV[b]}","proto":"tcp","port":9000},
 {"src":"${DEV[c]}","dst":"${DEV[b]}","proto":"tcp","port":9001},
 {"src":"${DEV[c]}","dst":"${DEV[b]}","proto":"tcp","port":9002},
 {"src":"${DEV[c]}","dst":"${DEV[b]}","proto":"tcp","port":9003},
 {"src":"${DEV[a]}","dst":"${DEV[c]}","proto":"tcp","port":9000}
]}
JSON
publish_wait "$W/policy.json" a b c >/dev/null || bad "策略没有按新版送达A、B、C"
wait_path a "${VIP[b]}" direct 20 >/dev/null || true
wait_path c "${VIP[b]}" direct 20 >/dev/null || true
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"

say "== 1 B 启用凭动态码批准"
BI=(in_ns "$B" "$BIN/qiao-install" otp)
"${BI[@]}" status --dir "$W/b" | grep -q "未启用" && ok "启用前 status 显示未启用" || bad "status 不符"
[ "$(rc "${BI[@]}" enroll --dir "$W/b" --unlock-file "$W/unlock")" != 0 ] && ok "不在终端上又没给 --seed-out 时拒绝生成（种子只显示一次）" || bad "非终端也生成了种子"
[ ! -e "$W/b/otp.key" ] && ok "被拒绝时没有留下种子文件" || bad "留下了种子文件"
"${BI[@]}" enroll --dir "$W/b" --unlock-file "$W/unlock" --seed-out "$W/b.otpauth" >"$W/enroll.out"
[ "$(stat -c %a "$W/b.otpauth")" = 600 ] && [ "$(stat -c %a "$W/b/otp.key")" = 600 ] && ok "种子文件与导出的 otpauth 地址都只有属主可读写" || bad "文件权限不对"
SEED="$(sed -n 's/.*secret=\([A-Z2-7]*\).*/\1/p' "$W/b.otpauth")"
! grep -q "$SEED" "$W/enroll.out" && ! grep -aq "$SEED" "$W/b/otp.key" && ok "给了 --seed-out 时终端输出里没有种子；落盘的种子是加密的" || bad "种子以明文出现"
[ "$(rc "${BI[@]}" enroll --dir "$W/b" --unlock-file "$W/unlock" --seed-out "$W/b2.otpauth")" != 0 ] && ok "已启用时再次 enroll 须加 --replace" || bad "静默覆盖了种子"
# 还没重启 qiaod：码不起作用。
fresh
[ "$(req a "${VIP[b]}" 9003 "$(code)")" != 0 ] && [ "$(row b in "$(lastid)" state)" = pending ] && ok "qiaod 重启前种子不生效：带正确的码申请仍只是待处理" || bad "重启前就生效了"
ID0="$(lastid)"
stop_qiaod b; start_qiaod b
grep -q "已启用凭动态码批准" "$W/b.qiaod.log" && ok "重启后 qiaod 日志写明已启用" || bad "qiaod 没有启用"
wait_path a "${VIP[b]}" direct 20 >/dev/null || true
wait_path c "${VIP[b]}" direct 20 >/dev/null || true
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 9000 & PIDS+=($!)
sleep 0.5

say "== 2 A 带正确的码申请：不必等 B 上的人点接受"
fresh
t0=$(ms)
r="$(req a "${VIP[b]}" 9000 "$(code)")"; ID="$(lastid)"
[ "$r" = 0 ] && ok "qiaoctl request --otp-file 退出码 0（$(( $(ms) - t0 )) 毫秒内对方已凭动态码批准）" || { bad "带正确的码申请失败（退出码 $r）"; cat "$W/last.err" | tee -a "$LOG"; }
[ "$(row a out "$ID" state)" = allowed ] && [ "$(row a out "$ID" effective)" = true ] && ok "A 已验证 B 的生效回执，出口放行" || bad "A 的状态是 $(row a out "$ID" state)"
[ "$(row b in "$ID" state)" = approved ] && [ "$(row b in "$ID" via)" = otp ] && [ "$(row b in "$ID" applied)" = true ] && ok "B 的入口行：已批准、已生效，批准方式记为 otp" || bad "B 的入口行不符"
row b in "$ID" stage_text | grep -q "凭动态码批准" && ok "B 的列表里写明“凭动态码批准”" || bad "B 的阶段文字没有写明"
[ "$(row b in "$ID" not_after)" = 0 ] && ok "没有另设时长上限：保持到任一方断开" || bad "截止不是永久"
[ "$(events b otp_approved)" = 1 ] && ok "B 记了一条“已凭动态码允许”的本机事件" || bad "B 没有事件"
wait_send a "${VIP[b]}" 9000 10 >/dev/null && ok "A 能访问 B 的 tcp/9000" || bad "A 访问不了 B"
[ "$(row b in "$ID0" state)" = pending ] && ok "先前那条没带上有效码的申请仍是待处理（码只用于它随附的那一份）" || bad "别的申请被连带批准"

say "== 3 A 主动断开：B 随即去掉这条规则"
ctl a request --cancel "$ID" >/dev/null
wait_row b in "$ID" state cancelled 10 && ok "B 收到取消，入口行为已取消" || bad "B 的状态是 $(row b in "$ID" state)"
[ "$(send a "${VIP[b]}" 9000 x 2 >/dev/null 2>&1; echo $?)" != 0 ] && ok "取消后 A 访问不了 B 的 tcp/9000" || bad "取消后仍能访问"

say "== 4 错码：不批准，申请留给人处理"
fresh
r="$(req a "${VIP[b]}" 9001 "$(wrong)")"; ID="$(lastid)"
[ "$r" != 0 ] && grep -q "没有凭动态码通过" "$W/last.err" && ok "错码：qiaoctl 退出码 $r，并说明申请仍在等对方处理" || bad "错码的结果不符（退出码 $r）"
[ "$(row b in "$ID" state)" = pending ] && ok "B 上这条申请是待处理" || bad "B 的状态是 $(row b in "$ID" state)"
[ "$(evfor a otp_refused "$ID")" = 1 ] && ok "A 为这份申请记了一条“没有凭动态码通过”的本机事件" || bad "A 没有事件"
approve b "$ID" >/dev/null && wait_row a out "$ID" effective true 10 && [ "$(row b in "$ID" via)" = operator ] && ok "人工批准照常可用，批准方式记为 operator" || bad "人工批准不成"

say "== 5 同一时间步的码不能再用"
fresh
CODE="$(code)"
[ "$(req a "${VIP[b]}" 9002 "$CODE")" = 0 ] && ok "第一次使用：批准" || bad "第一次使用没有批准"
r="$(req c "${VIP[b]}" 9000 "$CODE")"; IDC="$(lastid)"
[ "$r" != 0 ] && [ "$(row b in "$IDC" state)" = pending ] && ok "同一个码再用于 C 的申请：不批准" || bad "同一个码用了两次"
[ "$(events b otp_locked)" = 0 ] && ok "重放不计为输错（没有触发锁定）" || bad "重放被计为失败并锁定"

say "== 6 连续输错即锁定该对端（--otp-peer-fails 3）"
fresh
for p in 9001 9002; do req c "${VIP[b]}" $p "$(wrong)" >/dev/null; done
[ "$(events b otp_locked)" = 0 ] && ok "输错 2 次：还没有锁定" || bad "提前锁定"
req c "${VIP[b]}" 9003 "$(wrong)" >/dev/null
[ "$(events b otp_locked)" = 1 ] && ok "输错第 3 次：B 记了“动态码已锁定”的事件" || bad "没有锁定事件"
fresh
r="$(req c "${VIP[b]}" 9000 "$(code)")"; IDL="$(lastid)"
[ "$r" != 0 ] && [ "$(row b in "$IDL" state)" = pending ] && ok "锁定期间 C 带正确的码也不批准" || bad "锁定期间仍然批准"
stop_qiaod b; start_qiaod b
wait_path a "${VIP[b]}" direct 20 >/dev/null || true
wait_path c "${VIP[b]}" direct 20 >/dev/null || true
fresh
r="$(req c "${VIP[b]}" 9001 "$(code)")"
[ "$r" != 0 ] && ok "B 的 qiaod 重启后锁定仍在" || bad "重启解除了锁定"
fresh
[ "$(req a "${VIP[b]}" 9003 "$(code)")" = 0 ] && ok "锁定只针对 C：A 带正确的码照常批准" || bad "A 受到连带"
approve b "$IDL" >/dev/null && wait_row c out "$IDL" effective true 10 && ok "锁定期间人工批准 C 的申请照常可用" || bad "锁定影响了人工批准"

say "== 7 码与种子不落盘、不进日志"
SEEDS=("$SEED")
leakcheck "到这一步"

say "== 7b 对端暂时连不上：码留在内存里随重送再带，过期前送到仍然有效"
approve b "$ID0" >/dev/null 2>&1 || true   # 腾出待处理名额，与本步无关
stop_qiaod b
fresh
CODE="$(code)"
( req a "${VIP[b]}" 9000 "$CODE" >"$W/r7b" ) & RP=$!
sleep 6; start_qiaod b
wait $RP; r="$(cat "$W/r7b")"; IDR="$(lastid)"
[ "$r" = 0 ] && [ "$(row b in "$IDR" via)" = otp ] && ok "B 停了 6 秒后回来：A 的申请带着同一个码重送，B 凭它批准" || { bad "B 回来后没有凭动态码批准（退出码 $r）"; cat "$W/last.err" | tee -a "$LOG"; }
ctl a request --cancel "$IDR" >/dev/null
stop_qiaod b
fresh
t0=$(ms); r="$(req a "${VIP[b]}" 9000 "$(code)")"; IDX="$(lastid)"; dt=$(( $(ms) - t0 ))
# 时间窗卡在 qiaod 的 60 秒附近，排除 qiaoctl 自己 70 秒的等待上限：过了那个上限才返回说明 qiaod 没有丢码。
[ "$r" != 0 ] && [ $dt -ge 57000 ] && [ $dt -le 66000 ] && ok "B 一直不在：码在内存里留 60 秒后丢掉，qiaoctl 约 $(( dt / 1000 )) 秒后报告没有通过" || bad "B 不在时的结果不符（退出码 $r，$dt 毫秒）"
[ "$(evfor a otp_refused "$IDX")" = 1 ] && ok "A 为这次没送到的码记了一条“没有凭动态码通过”" || bad "A 为这份申请记了 $(evfor a otp_refused "$IDX") 条事件"
F0="$(fails b)"
start_qiaod b
wait_row b in "$IDX" state pending 20 && sleep 2 && [ "$(fails b)" = "$F0" ] && ok "B 回来后收到的是不带码的普通申请：待处理，B 没有为它记一次输错" || bad "B 的状态是 $(row b in "$IDX" state)，输错计数 $F0 → $(fails b)"
wait_path c "${VIP[b]}" direct 20 >/dev/null || true

say "== 7c 换绑：旧种子作废，新种子生效"
cp "$W/b/otp.key" "$W/b.key.before"; cp "$W/b.otpauth" "$W/b.old.otpauth"
[ "$(rc "${BI[@]}" enroll --replace --dir "$W/b" --unlock-file "$W/unlock" --seed-out "$W/b.otpauth")" != 0 ] && cmp -s "$W/b/otp.key" "$W/b.key.before" && cmp -s "$W/b.otpauth" "$W/b.old.otpauth" && [ ! -e "$W/b/otp.key.new" ] && [ ! -e "$W/b/otp.key.old" ] && ok "换绑失败（--seed-out 的文件已存在）时原来的种子文件不动" || bad "换绑失败后种子文件不对"
[ "$(rc "${BI[@]}" enroll --replace --dir "$W/b" --unlock-file "$W/unlock" --seed-out "$W/b/x.otpauth")" != 0 ] && [ ! -e "$W/b/x.otpauth" ] && cmp -s "$W/b/otp.key" "$W/b.key.before" && ok "含种子的输出文件不能放进状态目录" || bad "输出文件写进了状态目录"
rm -f "$W/b.otpauth" "$W/b.key.before"
"${BI[@]}" enroll --replace --dir "$W/b" --unlock-file "$W/unlock" --seed-out "$W/b.otpauth" >/dev/null
SEEDS+=("$(sed -n 's/.*secret=\([A-Z2-7]*\).*/\1/p' "$W/b.otpauth")")
[ "$(stat -c %a "$W/b/otp.key")" = 600 ] && [ ! -e "$W/b/otp.key.new" ] && [ ! -e "$W/b/otp.key.old" ] && ! cmp -s "$W/b.otpauth" "$W/b.old.otpauth" && ok "换绑后种子文件权限 0600，没有留下临时文件，新旧种子不同" || bad "换绑后的文件不对"
stop_qiaod b; start_qiaod b
wait_path c "${VIP[b]}" direct 20 >/dev/null || true
ctl a request --cancel "$IDX" >/dev/null   # 上一步留下的待处理申请，腾出同一端口
fresh
r="$(req a "${VIP[b]}" 9000 "$("$BIN/totpgen" <"$W/b.old.otpauth")")"; IDO="$(lastid)"
[ "$r" = 1 ] && [ "$(row b in "$IDO" state)" = pending ] && ok "旧种子算出的码不再批准：申请到了 B，只是待处理" || bad "旧种子的结果不符（退出码 $r）"
ctl a request --cancel "$IDO" >/dev/null
fresh
r="$(req a "${VIP[b]}" 9000 "$(code)")"
[ "$r" = 0 ] && [ "$(row b in "$(lastid)" via)" = otp ] && ok "新种子算出的码批准" || { bad "新种子的码没有批准（退出码 $r）"; cat "$W/last.err" | tee -a "$LOG"; }

say "== 8 停用"
"${BI[@]}" disable --dir "$W/b" >/dev/null
[ ! -e "$W/b/otp.key" ] && ok "disable 擦除了种子文件" || bad "种子文件还在"
stop_qiaod b; start_qiaod b
wait_path c "${VIP[b]}" direct 20 >/dev/null || true
[ "$(row b in "$ID" effective)" = true ] || wait_row b in "$ID" effective true 15 || true
fresh
r="$(req c "${VIP[b]}" 9002 "$(code)")"
[ "$r" != 0 ] && [ "$(row b in "$(lastid)" state)" = pending ] && ok "停用并重启后，带原种子的码申请只是待处理" || bad "停用后仍然批准"

say "== 9 无人值守安装：client --otp-seed-out（无桌面、不在终端上）"
CI=(in_ns "${NSOF[c]}" "$BIN/qiao-install" client --dir "$W/c" $(unlock_of c))
r="$(rc "${CI[@]}" --otp)"
[ "$r" != 0 ] && [ ! -e "$W/c/otp.key" ] && grep -q -- "--otp-seed-out" "$W/last.out" && grep -q -- "--otp-qr-out" "$W/last.out" && [ "$(ctl c status --json | jget device_id)" = "${DEV[c]}" ] && ok "不在终端上只给 --otp：入网不受影响，没有生成种子，并指出 --otp-qr-out、--otp-seed-out" || bad "非终端 --otp 的结果不符（退出码 $r）"
r="$(rc "${CI[@]}" --otp-seed-out "$W/c.otpauth")"
CSEED="$(sed -n 's/.*secret=\([A-Z2-7]*\).*/\1/p' "$W/c.otpauth" 2>/dev/null)"
[ "$r" = 0 ] && [ "$(stat -c %a "$W/c.otpauth")" = 600 ] && [ "$(stat -c %a "$W/c/otp.key")" = 600 ] && [ -n "$CSEED" ] && ! grep -q "$CSEED" "$W/last.out" && ok "client --otp-seed-out：种子写进仅属主可读的文件，输出里没有种子" || bad "client --otp-seed-out 的结果不符（退出码 $r）"
SEEDS+=("$CSEED"); cp "$W/c/otp.key" "$W/c.key.before"
r="$(rc "${CI[@]}" --otp-seed-out "$W/c2.otpauth")"
[ "$r" = 0 ] && [ ! -e "$W/c2.otpauth" ] && cmp -s "$W/c/otp.key" "$W/c.key.before" && ok "已启用时再次安装不换种子、不写新文件" || bad "重复安装动了种子（退出码 $r）"
stop_qiaod c; start_qiaod c
wait_path a "${VIP[c]}" direct 20 >/dev/null || true
fresh
r="$(req a "${VIP[c]}" 9000 "$("$BIN/totpgen" <"$W/c.otpauth")")"
[ "$r" = 0 ] && [ "$(row c in "$(lastid)" via)" = otp ] && ok "重启 qiaod 后，A 凭这份种子算出的码访问 C：批准" || { bad "C 没有凭动态码批准（退出码 $r）"; cat "$W/last.err" | tee -a "$LOG"; }
rm -f "$W/c.otpauth" "$W/c.key.before"
# 二维码图片：有些认证器不能手填种子。换绑并只写出图片，用独立的解码器（opencv）读回，再凭它算码。
if python3 -c 'import cv2' 2>/dev/null; then
  [ "$(rc "${CI[@]}" --otp-qr-out "$W/c.png")" = 0 ] && [ ! -e "$W/c.png" ] && ok "已启用时 client --otp-qr-out 不换种子、不写图片" || bad "重复安装写了图片"
  CO=(in_ns "${NSOF[c]}" "$BIN/qiao-install" otp enroll --replace --dir "$W/c" $(unlock_of c))
  r="$(rc "${CO[@]}" --qr-out "$W/c.png")"
  python3 -c 'import cv2,sys
t,_,_=cv2.QRCodeDetector().detectAndDecode(cv2.imread(sys.argv[1]))
print(t)' "$W/c.png" >"$W/c.otpauth" 2>/dev/null || true
  CSEED="$(sed -n 's/.*secret=\([A-Z2-7]*\).*/\1/p' "$W/c.otpauth")"
  SEEDS+=("$CSEED"); cp "$W/c.png" "$W/c.png.before"
  [ "$r" = 0 ] && [ "$(stat -c %a "$W/c.png")" = 600 ] && [ -n "$CSEED" ] && ! grep -q "$CSEED" "$W/last.out" && ok "otp enroll --qr-out：写出仅属主可读的二维码图片，解码器读得出 otpauth 地址，输出里没有种子" || bad "--qr-out 的结果不符（退出码 $r）"
  [ "$(rc "${CO[@]}" --qr-out "$W/c.png")" != 0 ] && cmp -s "$W/c.png" "$W/c.png.before" && ok "图片文件已存在时拒绝，原图不动" || bad "覆盖了已有的图片"
  ctl a request --cancel "$(lastid)" >/dev/null
  stop_qiaod c; start_qiaod c
  wait_path a "${VIP[c]}" direct 20 >/dev/null || true
  fresh
  r="$(req a "${VIP[c]}" 9000 "$("$BIN/totpgen" <"$W/c.otpauth")")"
  [ "$r" = 0 ] && [ "$(row c in "$(lastid)" via)" = otp ] && ok "凭图片里解出的种子算出的码访问 C：批准" || { bad "凭图片里的种子没有批准（退出码 $r）"; cat "$W/last.err" | tee -a "$LOG"; }
  rm -f "$W/c.png" "$W/c.png.before" "$W/c.otpauth"
else
  say "  跳过  二维码图片一步没有执行：这台机器没有 opencv 解码器（python3 -c 'import cv2'）。这一步不算通过"
fi

say "== 10 全部步骤之后再查一遍：码与种子不落盘、不进日志"
leakcheck "全部步骤之后"

say ""
say "结果：$FAILS 项未通过"
exit $(( FAILS > 0 ))

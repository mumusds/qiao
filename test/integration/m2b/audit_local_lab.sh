#!/usr/bin/env bash
# M2 收口第二批：本机授权日志、签名导出与诊断包（X04；CL-05、AUD-04、PRIV-01；T09 的本机部分）。
# 需要 root 与已启动的实验网（make lab-up）。S 管理端兼状态签名器，G 网关，A、B、C 端点；全部用编译出的命令操作。
# A 用本机自动解锁（unlock.local），诊断包的秘密扫描据此核对真实值。
#
# 核对：
#   1 断开中央（G 停机）后产生发起、接受、拒绝、取消、撤回（结束）事件：A、B 各自 qiaoctl audit 都查得到，标为“待签”
#   2 A 重启 qiaod：日志一条不少，序号不变
#   3 G 仍停机时导出：先封批签名再写出，文件 0600；在 S（管理端）的命名空间里离线验证通过，只用导出文件与带外指纹，
#     不经任何本机服务；改动一个字节、拿错指纹、换批次顺序都被拒；导出不含连接日志与密钥
#   4 G 恢复：批次传上去，日志显示“网关已收”
#   5 诊断包：只预览时不写文件；写出时只在给定目录下新建子目录（0700），文件 0600；包里没有解锁秘密、私钥、邀请码；
#     日志里混进私钥或本机解锁秘密时整包拒绝写出、什么都不留，提示里不出现秘密的值；非交互不加 --yes 不写
#   6 审计队列 80% 与 100%（G 停机）：先“即将满”，再“本地已无法记账”、新的申请被拒；满时照样能查、能导出且验证通过
#   7 网关拒收：伪造“同一序号内容不同”的批次，A 的状态、rules、事件与托盘写明拒收原因与处置；本机日志照常
#
# 用法：test/integration/m2b/audit_local_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-收口/lab}"
mkdir -p "$OUT"
LOG="$OUT/audit_local_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
UNLOCKOF[a]=local

sfield() { ctl "$1" peers --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d.get(k, "") if isinstance(d, dict) else ""
print(str(d).lower() if isinstance(d, bool) else d)' "$2" 2>/dev/null || true; }   # 节点 字段（可写 audit.full）
wait_proof() { for _ in $(seq 300); do [ "$(sfield "$1" proof_valid_until)" != 0 ] && [ -z "$(sfield "$1" proof_problem)" ] && return 0; sleep 0.2; done; return 1; }
alog() { ctl "$1" audit --json --limit 10000 "${@:2}"; }   # 节点 [筛选]：本机授权日志 JSON
# has 节点 编号 种类…：这些种类的事件都在日志里；打印缺少的
has() { alog "$1" | python3 -c 'import json,sys
d=json.load(sys.stdin); got={(e["request_id"],e["kind"]) for e in d["entries"]}
print(" ".join(k for k in sys.argv[2:] if (sys.argv[1],k) not in got))' "${@:2}"; }
# signed 节点 编号…：这些申请的事件里还没签的、已签没被网关收的、网关已收的各几条
signed() { alog "$1" | python3 -c 'import json,sys
d=json.load(sys.stdin); ids=set(sys.argv[1:]); es=[e for e in d["entries"] if e["request_id"] in ids]
print(sum(1 for e in es if not e.get("batch")), sum(1 for e in es if e.get("batch") and not e.get("acked")), sum(1 for e in es if e.get("acked")))' "${@:2}"; }
tray() { # 节点 Python 表达式（status 为状态，model 为托盘显示模型）
  ctl "$1" peers --json >"$W/tray-status.json"
  (cd desktop && python3 -c 'import json,sys
from qiao_tray import model
status=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$W/tray-status.json" "$2")
}
gwdb() { python3 - "$W/g/gateway.db" "$@" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
for r in c.execute(sys.argv[2], sys.argv[3:]): print(*r)
PY
}

say "== 0 搭建：建网、网关、三台设备、状态签名器；默认规则；A↔B 先建一条授权，让隧道直连"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
for n in a b; do wait_proof "$n" || bad "$n 没拿到状态证明"; done
for p in 9000 9001 9002 9003 9010; do ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" $p & PIDS+=($!); done
ID0="$(grant a b 9000 8h)" && ok "A→B tcp/9000 已授权" || bad "A→B tcp/9000 授权失败"
wait_path a "${VIP[b]}" direct 20 >/dev/null && ok "A 到 B 直连" || bad "A 到 B 没有直连"
for _ in $(seq 100); do [ "$(sfield a audit.unsent)" = 0 ] && break; sleep 0.2; done
note "中央在线时 A 的 tcp/9000 事件（待签 已签未收 网关已收）：$(signed a "$ID0")"

say "== 1 断开中央：G 停机后产生发起、接受、拒绝、取消、撤回事件"
stop_gw
ID1="$(request a "${DEV[b]}" 9001 --for 8h)"
wait_row b in "$ID1" state pending 15 && approve b "$ID1" --for 8h >/dev/null && wait_row a out "$ID1" effective true 15 \
  && send a "${VIP[b]}" 9001 hi 2 >/dev/null && ok "G 停机时 A 申请 B 的 tcp/9001，B 批准，连通" || bad "G 停机时申请、批准没有走通"
ID2="$(request a "${DEV[b]}" 9002 --for 1h)"
wait_row b in "$ID2" state pending 15 && [ "$(rc ctl b deny --id "$ID2")" = 0 ] && wait_row a out "$ID2" state denied 15 && ok "B 拒绝 tcp/9002，A 收到拒绝" || bad "拒绝：A 的状态 $(row a out "$ID2" state)"
ID3="$(request a "${DEV[b]}" 9003 --for 1h)"
wait_row b in "$ID3" state pending 15 && [ "$(rc ctl a request --cancel "$ID3")" = 0 ] && wait_row b in "$ID3" state cancelled 15 && ok "A 取消 tcp/9003，B 看到已取消" || bad "取消：B 的状态 $(row b in "$ID3" state)"
[ "$(rc ctl b withdraw --id "$ID1")" = 0 ] && wait_row a out "$ID1" state withdrawn 15 && ! send a "${VIP[b]}" 9001 x 2 >/dev/null 2>&1 && ok "B 撤回 tcp/9001（结束），A 收到撤回且已不通" || bad "撤回：A 的状态 $(row a out "$ID1" state)"
miss="$(has a "$ID1" request.sent grant.active grant.withdrawn)$(has a "$ID2" request.sent grant.denied)$(has a "$ID3" request.sent request.cancelled)"
[ -z "$miss" ] && ok "A 的本机日志有发起、生效、拒绝、取消、撤回" || bad "A 的本机日志缺：$miss"
miss="$(has b "$ID1" request.received grant.approved grant.applied grant.withdrawn)$(has b "$ID2" request.received grant.denied)$(has b "$ID3" request.received request.cancelled)"
[ -z "$miss" ] && ok "B 的本机日志有收到、批准、生效、拒绝、取消、撤回" || bad "B 的本机日志缺：$miss"
s="$(signed a "$ID1" "$ID2" "$ID3")"
[ "$(echo "$s" | awk '{print $2 + $3}')" = 0 ] && ok "G 停机期间的事件都是“待签”（$(echo "$s" | awk '{print $1}') 条，下次与网关同步或导出时签）" || bad "A 的待签/已签/网关已收：$s"
ctl a audit >"$OUT/audit-a-offline.txt" 2>&1 || bad "qiaoctl audit 退出码非 0"
ctl b audit >"$OUT/audit-b-offline.txt" 2>&1 || bad "B 的 qiaoctl audit 退出码非 0"
grep -q "待签" "$OUT/audit-a-offline.txt" && grep -q "撤回" "$OUT/audit-a-offline.txt" && grep -q "连接日志另见 qiaoctl connections" "$OUT/audit-a-offline.txt" \
  && ok "终端输出列出时间、方向、事件、对端、范围、期限、签名，注明连接日志另查（audit-a-offline.txt）" || bad "audit 的文字输出不对"
r="$(rc ctl a audit --kind grant. --peer "${VIP[b]}" --json)"
[ "$r" = 0 ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1])); es=d["entries"]
sys.exit(0 if es and all(e["kind"].startswith("grant.") and e["peer"]==sys.argv[2] for e in es) else 1)' "$W/last.out" "${DEV[b]}" \
  && ok "按种类（grant.）与对端（组网地址）筛选" || bad "筛选不对（退出码 $r）"
[ "$(rc ctl a audit --since 1x)" = 2 ] && [ "$(rc ctl a audit --kind 'GRANT;')" = 2 ] && [ "$(rc ctl a audit --out x)" = 2 ] && ok "筛选条件写错、选项用错子命令时退出码 2" || bad "参数错误的退出码不对"

say "== 2 A 重启 qiaod：日志不丢"
alog a | python3 -c 'import json,sys; print(json.dumps(sorted((e["seq"],e["kind"],e["request_id"]) for e in json.load(sys.stdin)["entries"])))' >"$W/before.json"
stop_qiaod a; start_qiaod a
for _ in $(seq 50); do ctl a audit --json >/dev/null 2>&1 && break; sleep 0.2; done
alog a | python3 -c 'import json,sys; print(json.dumps(sorted((e["seq"],e["kind"],e["request_id"]) for e in json.load(sys.stdin)["entries"])))' >"$W/after.json"
python3 -c 'import json,sys
b=json.load(open(sys.argv[1])); a=json.load(open(sys.argv[2]))
sys.exit(0 if b and set(map(tuple,b)) <= set(map(tuple,a)) else 1)' "$W/before.json" "$W/after.json" \
  && ok "重启前的 $(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$W/before.json") 条事件重启后都在，序号不变" || bad "重启后日志变了"

say "== 3 G 仍停机时签名导出，在 S 上离线验证"
EXP="$W/a-audit.json"
r="$(rc ctl a audit export --out "$EXP")"; cp "$W/last.out" "$OUT/audit-export-a.txt"
[ "$r" = 0 ] && grep -q "自查通过" "$OUT/audit-export-a.txt" && ok "导出成功并自查通过（audit-export-a.txt）" || bad "导出失败（退出码 $r）：$(tail -1 "$W/last.out")"
[ "$(stat -c %a "$EXP")" = 600 ] && ok "导出文件权限 0600" || bad "导出文件权限 $(stat -c %a "$EXP")"
[ "$(rc ctl a audit export --out "$EXP")" != 0 ] && [ -s "$EXP" ] && ok "目标文件已存在时拒绝导出，不覆盖" || bad "导出覆盖了已有文件"
s="$(signed a "$ID1" "$ID2" "$ID3")"
[ "$(echo "$s" | awk '{print $1}')" = 0 ] && ok "导出前已封批签名：这些事件已签（$(echo "$s" | awk '{print $2}') 条网关还没收）" || bad "导出后仍有待签：$s"
python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
assert set(d)=={"format","exported_at","note","trust","binding","batches"}, set(d)
raw=open(sys.argv[1]).read()
assert "PRIVATE KEY" not in raw and "connections" not in raw' "$EXP" && ok "导出只有格式、时间、说明、信任根、设备绑定与签名批次：不含密钥与连接日志" || bad "导出文件的字段不对"
VER=(in_ns "$S" "$BIN/qiaoctl" audit verify)
r="$(rc "${VER[@]}" "$EXP" --trust-fingerprint "$FP")"; cp "$W/last.out" "$OUT/audit-verify-s.txt"
[ "$r" = 0 ] && grep -q "验证通过" "$W/last.out" && ok "S 上离线验证通过：用管理端初始化时给出的信任根指纹（audit-verify-s.txt）" || bad "离线验证失败：$(tail -2 "$W/last.out")"
r="$(rc "${VER[@]}" "$EXP" --bootstrap "$W/g/bootstrap.json")"
[ "$r" = 0 ] && ok "用引导文件取指纹，验证同样通过" || bad "用引导文件验证失败：$(tail -1 "$W/last.out")"
python3 - "$EXP" "$W/tampered.json" "$W/swapped.json" <<'PY'
import base64, json, sys
d = json.load(open(sys.argv[1]))
t = json.loads(json.dumps(d)); i = len(t["batches"]) - 1
raw = bytearray(base64.b64decode(t["batches"][i])); raw[len(raw) // 2] ^= 1
t["batches"][i] = base64.b64encode(bytes(raw)).decode(); json.dump(t, open(sys.argv[2], "w"))
s = json.loads(json.dumps(d)); s["batches"][-1], s["batches"][-2] = s["batches"][-2], s["batches"][-1]; json.dump(s, open(sys.argv[3], "w"))
PY
r="$(rc "${VER[@]}" "$W/tampered.json" --trust-fingerprint "$FP")"
[ "$r" = 1 ] && grep -q "验签不过" "$W/last.out" && ok "改动最后一批的一个字节：拒绝（$(tail -1 "$W/last.out" | sed 's/^qiaoctl：//' | trunc 50)…）" || bad "篡改没被发现（退出码 $r）"
r="$(rc "${VER[@]}" "$W/swapped.json" --trust-fingerprint "$FP")"
[ "$r" = 1 ] && grep -q "不连续" "$W/last.out" && ok "交换最后两批的顺序：拒绝（批次序号不连续）" || bad "换序没被发现（退出码 $r）"
r="$(rc "${VER[@]}" "$EXP" --trust-fingerprint "SHA256:$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')")"
[ "$r" = 1 ] && grep -q "不一致" "$W/last.out" && ok "拿错信任根指纹：拒绝" || bad "错指纹没被拒（退出码 $r）"
[ "$(rc "${VER[@]}" "$EXP")" = 2 ] && ok "不给指纹不验证（指纹不能取自导出文件本身）" || bad "不给指纹时的退出码不对"

say "== 4 G 恢复：批次传上去"
start_gw; t0=$(ms)
for _ in $(seq 150); do [ "$(sfield a audit.unsent)" = 0 ] && break; sleep 0.2; done
s="$(signed a "$ID1" "$ID2" "$ID3")"
[ "$(echo "$s" | awk '{print $1 + $2}')" = 0 ] && ok "$(( $(ms) - t0 ))ms 后 A 的这些事件都显示“网关已收”" || bad "G 恢复后 A 的待签/已签/网关已收：$s"
n="$(gwdb "SELECT COUNT(*) FROM audit_events WHERE request_id IN (?,?,?)" "$ID1" "$ID2" "$ID3" 2>/dev/null || echo ?)"
note "网关库里这三条申请的授权事件：$n 条（A、B 两端合计）"

say "== 5 诊断包"
mkdir -p "$W/diag1" "$W/diag2" "$W/diag3"
r="$(rc ctl a diag --log "$W/a.qiaod.log")"; cp "$W/last.out" "$OUT/diag-preview.txt"
[ "$r" = 0 ] && grep -q "这只是预览" "$W/last.out" && grep -q "没有发现" "$W/last.out" && [ -z "$(ls -A "$W/diag1")" ] && ok "只预览：列出文件与说明、扫描没有发现秘密，不写文件（diag-preview.txt）" || bad "预览不对（退出码 $r）"
[ "$(rc ctl a diag --out "$W/diag1" --log "$W/a.qiaod.log" </dev/null)" = 2 ] && [ -z "$(ls -A "$W/diag1")" ] && ok "非交互时不加 --yes 不写" || bad "非交互不加 --yes 时写了或退出码不对"
r="$(rc ctl a diag --out "$W/diag1" --yes --log "$W/a.qiaod.log")"; cp "$W/last.out" "$OUT/diag-write.txt"
P="$(ls -d "$W"/diag1/qiao-diag-* 2>/dev/null | head -1)"
if [ "$r" = 0 ] && [ -n "$P" ]; then
  perms="$(stat -c %a "$P") $(stat -c %a "$P"/* | sort -u | tr '\n' ' ')"
  [ "$perms" = "700 600 " ] && ok "写在给定目录下新建的子目录：目录 0700、文件 0600" || bad "权限：$perms"
  (cd "$P" && ls -l | awk 'NR>1 {print $5, $9}') >"$OUT/diag-files.txt"
  cp "$P/summary.txt" "$OUT/diag-summary.txt"
  for f in status.json events.json doctor.json network.txt nft-guard.txt qiaod-log.txt version.txt summary.txt; do [ -s "$P/$f" ] || bad "包里缺 $f"; done
  leak=""
  grep -rqF "$(cat "$W/a/unlock.local")" "$P" && leak="$leak 解锁秘密"
  grep -rq "PRIVATE KEY" "$P" && leak="$leak 私钥"
  grep -rqF "$(cat "$W/a.invite")" "$P" && leak="$leak 邀请码"
  [ -z "$leak" ] && ok "包里没有 A 的解锁秘密、私钥、入网邀请码（diag-files.txt、diag-summary.txt）" || bad "包里有：$leak"
else bad "写诊断包失败（退出码 $r）：$(tail -1 "$W/last.out")"; fi
{ cat "$W/a.qiaod.log"; echo "-----BEGIN PRIVATE KEY-----"; echo "MC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; echo "-----END PRIVATE KEY-----"; } >"$W/bad1.log"
r="$(rc ctl a diag --out "$W/diag2" --yes --log "$W/bad1.log")"; cp "$W/last.out" "$OUT/diag-refuse-pem.txt"
[ "$r" = 1 ] && grep -q "qiaod-log.txt：PEM 私钥" "$W/last.out" && [ -z "$(ls -A "$W/diag2")" ] && ok "日志里混进 PEM 私钥：整包拒绝写出，目录里什么都没留（diag-refuse-pem.txt）" || bad "混进私钥时（退出码 $r）"
{ cat "$W/a.qiaod.log"; echo "debug value=$(cat "$W/a/unlock.local")x"; } >"$W/bad2.log"
r="$(rc ctl a diag --out "$W/diag3" --yes --log "$W/bad2.log")"; cp "$W/last.out" "$OUT/diag-refuse-unlock.txt"
[ "$r" = 1 ] && grep -q "本机解锁秘密" "$W/last.out" && ! grep -qF "$(cat "$W/a/unlock.local")" "$W/last.out" && [ -z "$(ls -A "$W/diag3")" ] \
  && ok "日志里混进本机解锁秘密（前后粘着别的字符）：按真实值找出，拒绝写出，提示里没有秘密的值" || bad "混进解锁秘密时（退出码 $r）"

say "== 6 审计队列 80% 与 100%（G 停机）"
b0="$(sfield a audit.bytes)"; max=$(( b0 * 5 / 4 + 2048 ))
stop_qiaod a; QIAOD_ARGS=(--audit-max-bytes "$max"); start_qiaod a; QIAOD_ARGS=()
wait_proof a || bad "A 重启后没拿到状态证明"
note "A 的审计队列：已用 $(sfield a audit.bytes) / $max 字节"
stop_gw
warned=""; full=""
for i in $(seq 30); do   # 轮流申请访问 B 与 C：同一对端待处理的申请有 10 条上限（UX-03）
  to="${DEV[b]}"; [ $((i % 2)) = 0 ] && to="${DEV[c]}"
  r="$(rc ctl a request --to "$to" --port $((7400 + i)))"
  [ "$(sfield a audit.warn)" = true ] && [ -z "$warned" ] && { warned=$i; ctl a peers >"$OUT/audit-peers-warn.txt" 2>&1 || true; }
  if [ "$r" != 0 ]; then full=$i; break; fi
  sleep 0.3
done
[ -n "$warned" ] && grep -q "审计队列即将满" "$OUT/audit-peers-warn.txt" && ok "第 $warned 个申请后显示“审计队列即将满”（audit-peers-warn.txt）" || bad "没有显示即将满"
[ -n "$full" ] && grep -q "审计队列已满" "$W/last.out" && ok "第 $full 个申请被拒：审计队列已满" || bad "队列没满或拒绝原因不对：$(tail -1 "$W/last.out")"
ctl a peers >"$OUT/audit-peers-full.txt" 2>&1 || true
grep -q "本地已无法记账" "$OUT/audit-peers-full.txt" && ok "peers 写明“本地已无法记账”（audit-peers-full.txt）" || bad "peers 没写本地已无法记账"
[ "$(rc ctl a audit)" = 0 ] && ok "队列满时照样能查本机日志" || bad "队列满时 audit 失败：$(tail -1 "$W/last.out")"
r="$(rc ctl a audit export --out "$W/a-audit-full.json")"
[ "$r" = 0 ] && [ "$(rc "${VER[@]}" "$W/a-audit-full.json" --trust-fingerprint "$FP")" = 0 ] && ok "队列满时照样能导出，离线验证通过" || bad "队列满时导出或验证失败：$(tail -1 "$W/last.out")"
start_gw; t0=$(ms)
for _ in $(seq 150); do [ "$(sfield a audit.full)" = false ] && break; sleep 0.2; done
[ "$(sfield a audit.full)" = false ] && ok "G 恢复后 $(( $(ms) - t0 ))ms 队列不再满" || bad "G 恢复后队列仍满"
stop_qiaod a; start_qiaod a; wait_proof a || bad "A 改回默认上限重启后没拿到状态证明"
for _ in $(seq 150); do [ "$(sfield a audit.unsent)" = 0 ] && break; sleep 0.2; done

say "== 7 网关拒收：伪造“同一序号内容不同”的批次"
stop_qiaod a
M="$(python3 - "$W/a/grants.db" <<'PY'
import hashlib, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
m, acked = c.execute("SELECT batch_seq, acked FROM audit_batches ORDER BY batch_seq DESC LIMIT 1").fetchone()
prev = c.execute("SELECT raw FROM audit_batches WHERE batch_seq = ?", (m - 1,)).fetchone()[0]
# 像是本机库丢了最后一批：下一次封批会用同一个序号签出内容不同的一批，网关已有那个序号
c.execute("DELETE FROM audit_batches WHERE batch_seq = ?", (m,))
c.execute("UPDATE audit_meta SET v = ? WHERE k = 'prev_seq'", (str(m - 1),))
c.execute("UPDATE audit_meta SET v = ? WHERE k = 'prev_digest'", (hashlib.sha256(prev).hexdigest(),))
c.commit()
print(m if acked else "")
PY
)"
[ -n "$M" ] || bad "A 的最后一批网关还没收下，造不出拒收"
start_qiaod a; wait_proof a || bad "A 重启后没拿到状态证明"
request a "${DEV[b]}" 9010 >/dev/null   # 产生一条新事件
for _ in $(seq 150); do [ -n "$(sfield a audit.rejected)" ] && break; sleep 0.2; done
rej="$(sfield a audit.rejected)"
echo "$rej" | grep -q "第 $M 批：同一序号已有内容不同的批次" && ok "A 的状态写明网关拒收：$rej" || bad "A 的 audit.rejected：“$rej”"
ctl a rules >"$OUT/audit-rules-rejected.txt" 2>&1 || true
grep -q "网关拒收本机的审计日志（第 $M 批" "$OUT/audit-rules-rejected.txt" && grep -q "请网关管理员在网站“审计”页查看拒收诊断" "$OUT/audit-rules-rejected.txt" \
  && ok "qiaoctl rules 写明拒收原因与处置（audit-rules-rejected.txt）" || bad "rules 没写拒收"
# 事件由每秒一次的探测轮记下（conditions），比状态晚至多一轮：轮询 5 秒
for _ in $(seq 25); do ctl a events >"$W/events.txt" 2>&1 || true; grep -q "网关拒收本机的审计日志" "$W/events.txt" && break; sleep 0.2; done
grep -q "网关拒收本机的审计日志" "$W/events.txt" && ok "本机事件里有“审计日志”一条：网关拒收" || bad "事件里没有拒收"
s="$(tray a '" / ".join(r[1] for r in model.footer(status)) + " | " + model.devices(status)["self"]["alert"]')"
echo "$s" | grep -q "网关拒收，留在本机重试" && echo "$s" | grep -q "同一序号已有内容不同的批次" && ok "托盘：底栏“审计日志 网关拒收，留在本机重试”，本机卡片写原因" || bad "托盘：$s"
r="$(rc ctl a audit --json)"
[ "$r" = 0 ] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if not d.get("bad") else 1)' "$W/last.out" && ok "本机日志照常可查，本机的链没有断（被拒的是与网关已存副本的冲突）" || bad "本机日志：退出码 $r"
grep -q "网关拒收审计批次" "$W/a.qiaod.log" && ok "qiaod 日志记了拒收" || bad "qiaod 日志没有拒收记录"

say ""
[ "$FAILS" = 0 ] && say "结果：全部通过" || say "结果：$FAILS 项未通过"
exit "$FAILS"

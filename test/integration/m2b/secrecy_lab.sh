#!/usr/bin/env bash
# M2-B 第 5 批：逐条真实路径的数据端、应用加密终止点、实测协商与认证方式（dev/08 第 6 节第 2 条；CRY-01～03、NET-01；
# T03、T05、T07、X02）。需要 root 与已启动的实验网（make lab-up）。S 管理端兼状态签名器，G 网关，A、B、C 端点。
#
# 协商一律从线路上读：test/integration/lib/wirekex.py 抓 TLS 的 ServerHello、SSH 双方的 KEXINIT，在隧道接口上抓的是
# 隧道解开之后的应用层握手。客户端与服务端自己的说法（ssh -vv、sshd 日志、curl -v、doctor）另记一份对照。
#
#   1 X02：可选的套件与密钥保护组合（只有一种套件；解锁文件与本机自动解锁两种保护方式，A 用后者、B 与 C 用前者，
#     互通）；命令行与配置文件里写别的组合被拒
#   2 A→B:22 真实 SSH：默认配置协商 sntrup761x25519（混合）；主机密钥按 known_hosts 核对；默认的 sshd 也接受只给经典
#     交换的客户端；sshd 只开混合交换后，只给经典交换的客户端被拒
#   3 B→C:8443 模型 API（HTTPS）：curl（OpenSSL 3.0）协商 X25519，Python（OpenSSL 3.5）协商 X25519MLKEM768；
#     服务端用 OpenSSL 配置只收混合组后 curl 被拒、Python 照常
#   4 控制通路（A→G:8443）：只提供并协商 X25519MLKEM768；GODEBUG=tlsmlkem=0 降不了；对端只给经典组时（模拟旧网关
#     或改写 TLS 的中间设备）doctor 与状态都报“TLS 协商失败”，本机不退回经典组；恢复后自动重连
#   5 网站（G:9443）：curl、Python、无头 Chromium 各自协商的结果
#   6 邮件（G→S:2525 STARTTLS）：实验网收信桩上的协商结果
#   7 T03：同一条 SSH 会话先直连、再经 G 中继；B 看到的对端身份与规则不变；G 上只看到外层字段与隧道头，
#     明文标记看不到；经中继的握手首包里发起方证书是明文（Noise IX 的性质）
#   8 T07“界面标注缺报”：A 离线时撤销 C，网站与 policy-status 标出 A 未确认新撤销名单，A 回来后自动确认
#   9 路径表：每条路径一行（数据端、终止点、实测协商、认证、是否抗“现在保存，将来解密”），未覆盖的端口逐项列出
#
# 用法：test/integration/m2b/secrecy_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-B/lab}"
mkdir -p "$OUT"
LOG="$OUT/secrecy_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
source test/integration/lib/web.sh
UNLOCKOF[a]=local   # X02：A 用本机自动解锁；B、C 用解锁文件
declare -A KXP=()
MARK="SC-PLAINTEXT-$(head -c 6 /dev/urandom | base64 | tr -d '/+=')"
HYB=sntrup761x25519-sha512@openssh.com

cleanup() {
  lab_cleanup
  for ns in "$A" "$B"; do in_ns "$ns" nft delete table inet sc_block 2>/dev/null || true; done
  in_ns "$A" nft delete table ip sc_dnat 2>/dev/null || true
}
trap cleanup EXIT

# ---------- 小工具 ----------
kx_start() { # 名称 命名空间 接口 端口：开始从线路上读这个端口的握手
  rm -f "$W/kx-$1.json"
  ip netns exec "$2" python3 "$LIB/wirekex.py" "$3" "$4" "$W/kx-$1.json" >"$W/kx-$1.out" 2>&1 & KXP[$1]=$!; PIDS+=($!)
  for _ in $(seq 50); do grep -q READY "$W/kx-$1.out" 2>/dev/null && return 0; sleep 0.1; done; return 1
}
kx_stop() { sleep 0.3; kill -TERM "${KXP[$1]}" 2>/dev/null || true; wait "${KXP[$1]}" 2>/dev/null || true; cp "$W/kx-$1.json" "$OUT/secrecy-kx-$1.json"; }
kx() { # 名称 第几条连接（从 0 起） 字段 → 值（列表用逗号连起来；没有时为“无”）
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1])); i=int(sys.argv[2])
v=d[i].get(sys.argv[3]) if i < len(d) else None
print(",".join(v) if isinstance(v, list) else ("无" if v is None else v))' "$W/kx-$1.json" "$2" "$3"; }
kx_n() { python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$W/kx-$1.json"; }
kx_all() { # 名称 字段：全部连接这个字段的不同取值
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1])); f=sys.argv[2]
vals=sorted({",".join(r[f]) if isinstance(r.get(f), list) else ("无" if r.get(f) is None else str(r[f])) for r in d})
print(" | ".join(vals))' "$W/kx-$1.json" "$2"; }
sfield() { ctl "$1" peers --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); v=d.get(sys.argv[1], "")
print(str(v).lower() if isinstance(v, bool) else v)' "$2" 2>/dev/null || true; }   # 节点 字段（本机状态：证明、同步、控制面）
wait_proof() { for _ in $(seq $(( ${2:-60} * 5 ))); do [ "$(sfield "$1" proof_valid_until)" -gt "$(date +%s)" ] 2>/dev/null && [ -z "$(sfield "$1" proof_problem)" ] && return 0; sleep 0.2; done; return 1; }
doctor_gw() { # 节点 [环境变量…]：doctor 里 gateway 一项的“状态|说明|处置”
  local n="$1"; shift
  in_ns "${NSOF[$n]}" env "$@" "$BIN/qiaoctl" doctor --dir "$W/$n" --socket "$SOCKS/$n.sock" --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); c=next(c for c in d["checks"] if c["id"]=="gateway"); print("%s|%s|%s" % (c["status"], c["detail"], c.get("fix","")))' || true
}
block_init() { for n in a b; do in_ns "${NSOF[$n]}" nft -f - <<NFT
table inet sc_block {
  set peers { type ipv4_addr; }
  chain in { type filter hook input priority -10; ip saddr @peers udp sport 4242 drop; }
}
NFT
done; }
block() { in_ns "$A" nft add element inet sc_block peers "{ $BIP }"; in_ns "$B" nft add element inet sc_block peers "{ $AIP }"; }
unblock() { in_ns "$A" nft flush set inet sc_block peers; in_ns "$B" nft flush set inet sc_block peers; }
grew() { local n0; n0=$(wc -l <"$1"); sleep "$2"; [ "$(wc -l <"$1")" -gt "$n0" ]; }
peer_view() { # 节点 对端地址：本机看到的对端身份与路径
  ctl "$1" peers --json | python3 -c 'import json,sys
p=next(p for p in json.load(sys.stdin)["peers"] if p["ip"]==sys.argv[1]); print("%s %s %s %s" % (p["device_id"], p["fingerprint"], p.get("cert_fingerprint",""), p.get("path","")))' "$2"; }
rules_of() { ctl "$1" rules --json | python3 -c 'import json,sys
d=json.load(sys.stdin); print(json.dumps(sorted(json.dumps(r, sort_keys=True) for r in d.get("rules", []))))'; }
SHOTS_OK=""
shots() { # 浏览器 路径…：无头浏览器打开页面并截图（放 pages/）
  node -e "require('playwright')" 2>/dev/null || { note "本机没有 Playwright，跳过浏览器"; return 1; }
  mkdir -p "$OUT/pages"
  local j="$1" sess r; shift
  sess="$(awk '$6=="__Host-qiao_s"{print $7}' "$W/jar.$j" 2>/dev/null || true)"
  set +e
  in_ns "$S" env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy node "$LIB/shots.js" "$URL" "$sess" "$OUT/pages" "$@" >"$W/shots.txt" 2>&1; r=$?
  set -e
  [ "$r" = 0 ]
}
policy_status() { "${GW[@]}" policy-status --dir "$W/g" --json | python3 -c 'import json,sys
for r in json.load(sys.stdin): print(r["device_id"], r["revocation"], r["ack_revocation"])'; }
rev_confirmed() { policy_status | awk -v d="$1" '$1==d {print ($3>=$2 && $2>0) ? "yes" : "no"}'; }   # 设备编号 → yes/no
rev_now() { policy_status | awk -v d="$1" '$1==d {print $2}'; }   # 设备编号 → 网关当前的撤销名单版本

# ---------- 0 搭建 ----------
say "== 0 搭建：网关与网站、三台设备（A 本机自动解锁，B、C 解锁文件）、签名器；B 上真实 sshd，C 上模型 API（HTTPS）"
lab_setup
web_setup
stop_gw; start_gw; web_wait
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
python3 - "${DEV[a]}" "${DEV[b]}" "${DEV[c]}" >"$W/policy.json" <<'PY'
import json,sys
a,b,c=sys.argv[1:4]
print(json.dumps({"rules":[{"src":a,"dst":b,"proto":"tcp","port":22},{"src":a,"dst":b,"proto":"tcp","port":7201},
  {"src":b,"dst":c,"proto":"tcp","port":8443}]}))
PY
pv() { ctl "$1" rules --json | jget policy_version; }
v="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/policy.json" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
for _ in $(seq 150); do [ "$(pv a)" = "$v" ] && [ "$(pv b)" = "$v" ] && [ "$(pv c)" = "$v" ] && wait_proof a 1 && wait_proof b 1 && wait_proof c 1 && break; sleep 0.2; done
for p in 22 7201; do grant a b $p permanent >/dev/null || bad "A→B:$p 授权失败"; done
grant b c 8443 permanent >/dev/null || bad "B→C:8443 授权失败"
chmod 755 "$W" "$BIN"
mkdir -p "$W/ssh" /run/sshd; chmod 755 "$W/ssh"
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"; ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 644 "$W/ssh/authorized_keys"
printf '%s %s\n' "${VIP[b]}" "$(cut -d' ' -f1,2 "$W/ssh/host.pub")" >"$W/ssh/known_hosts"
HOSTFP="$(ssh-keygen -lf "$W/ssh/host.pub" | awk '{print $2}')"
start_sshd() { # [sshd 选项…]
  ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
    -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no -o LogLevel=DEBUG1 "$@" 2>>"$W/sshd.log" & SSHDPID=$!; PIDS+=($!)
  for _ in $(seq 50); do in_ns "$B" ss -ltn "sport = :22" | grep -q LISTEN && return 0; sleep 0.1; done
}
start_sshd
SSHK=(in_ns "$A" ssh -i "$W/ssh/id" -o "UserKnownHostsFile=$W/ssh/known_hosts" -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=5)
TOKEN="lab-token-$(head -c 15 /dev/urandom | base64 | tr -d '/+=')"
printf '%s' "$TOKEN" >"$W/api.token"; chmod 600 "$W/api.token"
printf 'Authorization: Bearer %s\n' "$TOKEN" >"$W/api.hdr"; chmod 600 "$W/api.hdr"   # curl 从文件读令牌，不进命令行参数
start_api() { # [环境变量…]
  ip netns exec "$C" env "$@" python3 "$LIB/modelapi.py" api "${VIP[c]}" 8443 "$W/api-cert" "$W/api.token" "$W/api-access.log" 2>>"$W/api.err" & APIPID=$!; PIDS+=($!)
  for _ in $(seq 50); do [ -s "$W/api-cert/api.crt" ] && in_ns "$C" ss -ltn "sport = :8443" | grep -q LISTEN && return 0; sleep 0.1; done
}
start_api
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 7201 & PIDS+=($!)
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 7209 & PIDS+=($!)   # 有服务、没有规则：用来核对 ACL
[ "$(login adm admin@corp.test)" = "303 $URL/overview" ] || bad "管理员登录网站"
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"

# ---------- 1 X02 ----------
say "== 1 X02：可选的套件与密钥保护组合"
opts="$(for c in "qiaod --help" "qiao-install client --help" "qiao-install gateway --help" "qiao-gateway serve --help"; do "$BIN"/$c 2>&1 || true; done)"
if echo "$opts" | grep -Eiq 'cipher|suite|curve|pkcs|tpm|套件|曲线|密钥交换|chacha'; then bad "命令行里有套件或曲线的选项：$(echo "$opts" | grep -Ei 'cipher|suite|curve|pkcs|tpm|套件|曲线|密钥交换|chacha' | head -3)"
else ok "qiaod、qiao-install、qiao-gateway 的命令行没有任何套件、曲线、硬件密钥的选项（隧道固定 Noise IX · Curve25519 · AES-256-GCM）"; fi
kp="$(echo "$opts" | grep -Eo -- '-unlock-(file|local)' | sort -u | tr '\n' ' ')"
[ "$kp" = "-unlock-file -unlock-local " ] && ok "密钥保护只有两种：解锁文件（--unlock-file）与本机自动解锁（--unlock-local）" || bad "密钥保护选项：$kp"
r="$(rc "$BIN/qiaod" --cipher chachapoly)"; [ "$r" != 0 ] && grep -q "not defined" "$W/last.out" && ok "qiaod --cipher chachapoly：拒绝（退出码 $r，没有这个选项）" || bad "qiaod 接受了 --cipher（$r）"
stop_gw
cp "$W/g/gateway.json" "$W/gateway.json.orig"
python3 - "$W/g/gateway.json" <<'PY'
import json,sys
p=sys.argv[1]; c=json.load(open(p)); c["tunnel"]={"cipher":"chachapoly"}; json.dump(c, open(p,"w"), indent=2)
PY
r="$(rc timeout 10 "$BIN/qiao-gateway" serve --dir "$W/g" --unlock-file "$W/unlock")"
[ "$r" != 0 ] && [ "$r" != 124 ] && grep -q "无法使用" "$W/last.out" && ok "gateway.json 里写 tunnel.cipher：网关拒绝启动（$(grep -o '无法使用.*' "$W/last.out" | head -1 | trunc 90)）" || bad "网关带着不认识的设置启动了（$r）：$(cat "$W/last.out" | head -2)"
cp "$W/gateway.json.orig" "$W/g/gateway.json"; start_gw; web_wait
[ -s "$W/a/unlock.local" ] && ! tr '\0' ' ' </proc/"${QPID[a]}"/cmdline | grep -q unlock-file && tr '\0' ' ' </proc/"${QPID[b]}"/cmdline | grep -q unlock-file \
  && ok "A 的 qiaod 用状态目录里的本机自动解锁秘密，B 的用解锁文件" || bad "A、B 的密钥保护方式不是预期的两种"
r1="$(send a "${VIP[b]}" 7201 x 3 || true)"; [ "$r1" = "ok:x" ] && ok "两种保护方式的设备互通：A→B:7201 应答 $r1" || bad "A→B:7201：$r1"

# ---------- 2 SSH ----------
say "== 2 A→B:22 真实 SSH（OpenSSH $(ssh -V 2>&1 | cut -d, -f1 | cut -d_ -f2) 两端）"
kx_start ssh "$B" qiao0 22
r="$("${SSHK[@]}" -vv "root@${VIP[b]}" 'echo ok' 2>"$W/ssh1.err" || true)"
grep -E "kex: algorithm|Server host key|is known and matches|kex: client->server cipher|Authenticated to|Authentication succeeded" "$W/ssh1.err" | sed 's/^debug[0-9]: //' >"$OUT/secrecy-ssh-client.txt" || true
[ "$r" = ok ] && grep -q "kex: algorithm: $HYB" "$W/ssh1.err" && ok "默认配置：客户端报告密钥交换 $HYB（混合：sntrup761 + X25519）" || bad "默认配置：$r；$(grep 'kex: algorithm' "$W/ssh1.err")"
grep -q "Server host key: ssh-ed25519 $HOSTFP" "$W/ssh1.err" && grep -q "is known and matches the ED25519 host key" "$W/ssh1.err" \
  && ok "主机身份：ssh-ed25519 $HOSTFP，与 B 的主机密钥一致，按 known_hosts 核对通过（StrictHostKeyChecking=yes）" || bad "主机密钥核对：$(grep 'host key' "$W/ssh1.err" | head -2)"
TERM_SSH="$(in_ns "$B" ss -tnpH state established "( sport = :22 )" 2>/dev/null | grep -o 'users:(("[a-z-]*"' | head -1 | cut -d'"' -f2 || true)"
r="$("${SSHK[@]}" -vv -o KexAlgorithms=curve25519-sha256 "root@${VIP[b]}" 'echo ok' 2>"$W/ssh2.err" || true)"
[ "$r" = ok ] && grep -q "kex: algorithm: curve25519-sha256" "$W/ssh2.err" && ok "默认配置的 sshd 也接受只给经典交换（curve25519-sha256）的客户端：要求长期保密的服务器须自己关掉经典交换" || bad "经典客户端对默认 sshd：$r"
kill "$SSHDPID" 2>/dev/null || true; wait "$SSHDPID" 2>/dev/null || true
start_sshd -o "KexAlgorithms=$HYB"
r="$("${SSHK[@]}" -vv "root@${VIP[b]}" 'echo ok' 2>"$W/ssh3.err" || true)"
[ "$r" = ok ] && grep -q "kex: algorithm: $HYB" "$W/ssh3.err" && ok "sshd 只开 $HYB 后，默认客户端照常（$HYB）" || bad "只开混合交换后默认客户端：$r"
r="$("${SSHK[@]}" -o KexAlgorithms=curve25519-sha256 "root@${VIP[b]}" 'echo ok' 2>"$W/ssh4.err" || true)"
[ "$r" != ok ] && grep -q "no matching key exchange method found" "$W/ssh4.err" && ok "只给经典交换的客户端被拒：$(grep -o 'no matching key exchange method found.*' "$W/ssh4.err" | trunc 80)" || bad "只开混合交换后经典客户端：$r $(cat "$W/ssh4.err" | head -1)"
kx_stop ssh
[ "$(kx ssh 0 kex)" = "$HYB" ] && [ "$(kx ssh 1 kex)" = curve25519-sha256 ] && [ "$(kx ssh 2 kex)" = "$HYB" ] && [ "$(kx ssh 3 kex)" = 无 ] \
  && ok "线路上（B 的隧道口，双方 KEXINIT）算出的选择依次是 $HYB、curve25519-sha256、$HYB、无共同算法；主机密钥算法 $(kx ssh 0 host_key)，加密 $(kx ssh 0 cipher_c2s)（secrecy-kx-ssh.json）" \
  || bad "线路上的 SSH 协商：$(kx ssh 0 kex) / $(kx ssh 1 kex) / $(kx ssh 2 kex) / $(kx ssh 3 kex)"
n1="$(grep -c "kex: algorithm: $HYB" "$W/sshd.log" || true)"; n2="$(grep -c "kex: algorithm: curve25519-sha256" "$W/sshd.log" || true)"
[ "$n1" = 2 ] && [ "$n2" = 1 ] && ok "sshd 自己的日志：$HYB 两次、curve25519-sha256 一次，与线路一致" || bad "sshd 日志：混合 $n1、经典 $n2"
SSH_BANNER="$(kx ssh 0 server_banner)"

# ---------- 3 模型 API ----------
say "== 3 B→C:8443 模型 API（HTTPS，服务端是 C 上的 Python，$(in_ns "$C" python3 -c 'import ssl;print(ssl.OPENSSL_VERSION)')）"
api_curl() { in_ns "$B" curl -sv --noproxy '*' -m 5 --cacert "$W/api-cert/api.crt" -H "@$W/api.hdr" -o /dev/null -w '%{http_code}' "https://${VIP[c]}:8443/v1/models" 2>"$W/curl-api.err" || true; }
api_py() { in_ns "$B" python3 - "$W/api-cert/api.crt" "$W/api.token" "https://${VIP[c]}:8443/v1/models" <<'PY'
import ssl, sys, urllib.request
ctx = ssl.create_default_context(cafile=sys.argv[1])
op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
req = urllib.request.Request(sys.argv[3], headers={"Authorization": "Bearer " + open(sys.argv[2]).read().strip()})
try:
    print(op.open(req, timeout=5).status)
except Exception as e:
    print("失败:" + type(e).__name__)
PY
}
CURL_LIB="$(curl --version | head -1 | grep -o 'OpenSSL/[0-9.]*')"; PY_LIB="$(in_ns "$B" python3 -c 'import ssl;print(ssl.OPENSSL_VERSION)')"
kx_start api "$C" qiao0 8443
r="$(api_curl)"; cs="$(grep -o 'SSL connection using.*' "$W/curl-api.err" || true)"
[ "$r" = 200 ] && ok "curl（$CURL_LIB）：200，自报 $cs" || bad "curl 调模型 API：$r"
r="$(api_py)"; [ "$r" = 200 ] && ok "Python（$PY_LIB）：200" || bad "Python 调模型 API：$r"
TERM_API="$(in_ns "$C" ss -ltnpH "sport = :8443" | grep -o 'users:(("[a-z0-9.-]*"' | head -1 | cut -d'"' -f2 || true)"
cat >"$W/hybrid.cnf" <<'CNF'
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Groups = X25519MLKEM768
CNF
kill "$APIPID" 2>/dev/null || true; wait "$APIPID" 2>/dev/null || true
start_api "OPENSSL_CONF=$W/hybrid.cnf"
r="$(api_py)"; [ "$r" = 200 ] && ok "服务端用 OpenSSL 配置只收 X25519MLKEM768（Groups = X25519MLKEM768）后：Python 照常 200" || bad "只收混合组后 Python：$r"
r="$(api_curl)"; [ "$r" != 200 ] && ok "同一配置下 curl（只会经典组）握手失败，拿不到应答（$r）" || bad "只收混合组后 curl 仍是 $r"
kx_stop api
[ "$(kx api 0 group)" = X25519 ] && [ "$(kx api 1 group)" = X25519MLKEM768 ] && [ "$(kx api 2 group)" = X25519MLKEM768 ] && [ "$(kx api 3 group)" = 无 ] \
  && ok "线路上（C 的隧道口，ServerHello）依次是 X25519、X25519MLKEM768、X25519MLKEM768、无（curl 只提供 $(kx api 3 offered_groups | cut -d, -f1-3)…）；版本 $(kx api 1 version)，套件 $(kx api 1 suite)" \
  || bad "线路上的模型 API 协商：$(kx api 0 group) / $(kx api 1 group) / $(kx api 2 group) / $(kx api 3 group)"
grep -q "$(kx api 0 group)" <<<"$cs" && ok "curl 自报的组与线路一致" || bad "curl 自报 $cs，线路 $(kx api 0 group)"

# ---------- 4 控制通路 ----------
say "== 4 控制通路 A→G:8443（qiaod 同步与 qiaoctl doctor）"
kx_start ctl "$A" eth0 8443
d1="$(doctor_gw a)"; d2="$(doctor_gw a GODEBUG=tlsmlkem=0)"
# qiaod 的同步复用已建的长连接（空闲 30 秒才关），抓不到它的握手：重启 A 的 qiaod，让它新建一次控制连接。
stop_qiaod a; start_qiaod a
for _ in $(seq 100); do [ "$(sfield a control)" = online ] && break; sleep 0.2; done
kx_stop ctl
[ "${d1%%|*}" = pass ] && grep -q "TLS 1.3 · X25519MLKEM768" <<<"$d1" && ok "doctor：$(cut -d'|' -f2 <<<"$d1")" || bad "doctor：$d1"
grep -q "TLS 1.3 · X25519MLKEM768" <<<"$d2" && ok "GODEBUG=tlsmlkem=0 下的 doctor 照旧 X25519MLKEM768（显式的组列表不受这个开关影响，ADR 0023）" || bad "tlsmlkem=0：$d2"
[ "$(kx_all ctl offered_groups)" = X25519MLKEM768 ] && [ "$(kx_all ctl group)" = X25519MLKEM768 ] && [ "$(kx_n ctl)" -ge 3 ] \
  && ok "线路上（A 的物理口）$(kx_n ctl) 条控制连接（doctor 两次、A 的 qiaod 重启后的同步）全部只提供、也只协商 X25519MLKEM768（secrecy-kx-ctl.json）" || bad "线路上的控制通路：提供 $(kx_all ctl offered_groups)；协商 $(kx_all ctl group)；$(kx_n ctl) 条"
# 让一端降级（X02）：A 到 G:8443 的新连接被改到 A 上一个只给经典组的 TLS 服务（模拟旧网关或改写 TLS 的中间设备）。
sed 's/^Groups = .*/Groups = X25519:P-256/' "$W/hybrid.cnf" >"$W/classic.cnf"
ip netns exec "$A" env "OPENSSL_CONF=$W/classic.cnf" python3 - "$AIP" "$W/api-cert/api.crt" "$W/api-cert/api.key" 2>>"$W/fake.err" <<'PY' & FAKEPID=$!; PIDS+=($!)
import socket, ssl, sys
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[2], sys.argv[3])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], 18443)); s.listen(16)
while True:
    c, _ = s.accept()
    try:
        ctx.wrap_socket(c, server_side=True).close()
    except Exception:
        c.close()
PY
for _ in $(seq 50); do in_ns "$A" ss -ltn "sport = :18443" | grep -q LISTEN && break; sleep 0.1; done
in_ns "$A" nft -f - <<NFT
table ip sc_dnat { chain out { type nat hook output priority -100; ip daddr $GIP tcp dport 8443 dnat to $AIP:18443; }; }
NFT
kx_start dg "$A" lo 18443
d3="$(doctor_gw a)"
stop_qiaod a; start_qiaod a   # 同上：让 qiaod 新建连接，走到被改写的地址
for _ in $(seq 120); do grep -q "TLS 协商失败" <<<"$(sfield a last_sync_error)" && break; sleep 0.5; done
se="$(sfield a last_sync_error)"
kx_stop dg
[ "${d3%%|*}" = fail ] && grep -q "TLS 协商失败" <<<"$d3" && ! grep -q "不可达" <<<"$d3" && ok "对端只给经典组：doctor 报“$(cut -d'|' -f2 <<<"$d3")”；处置：$(cut -d'|' -f3 <<<"$d3")" || bad "降级时 doctor：$d3"
grep -q "TLS 协商失败" <<<"$se" && ok "qiaod 的同步同样失败、不退回经典组，状态里的原因：$(trunc 90 <<<"$se")" || bad "降级时 qiaod 的同步错误：$se"
[ "$(kx_all dg offered_groups)" = X25519MLKEM768 ] && [ "$(kx_all dg group)" = 无 ] && ok "线路上：本机只提供 X25519MLKEM768，对端没有给出 ServerHello（$(kx_n dg) 条连接）" || bad "降级时线路上：提供 $(kx_all dg offered_groups)，协商 $(kx_all dg group)"
in_ns "$A" nft delete table ip sc_dnat; kill "$FAKEPID" 2>/dev/null || true
for _ in $(seq 120); do [ "$(sfield a control)" = online ] && [ -z "$(sfield a last_sync_error)" ] && break; sleep 0.5; done
[ "$(sfield a control)" = online ] && [ -z "$(sfield a last_sync_error)" ] && ok "改回直连网关后自动恢复同步（控制面在线）" || bad "恢复后控制面：$(sfield a control) $(sfield a last_sync_error)"

# ---------- 5 网站 ----------
say "== 5 网站 G:9443（网站服务不限组，浏览器各自协商，ADR 0023）"
kx_start web "$G" eth0 9443
in_ns "$S" curl -skv --noproxy '*' -m 5 -o /dev/null "$URL/login" 2>"$W/curl-web.err" || true
in_ns "$S" python3 - "$URL/login" <<'PY' >"$W/py-web.out" 2>&1 || true
import ssl, sys, urllib.request
op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
print(op.open(sys.argv[1], timeout=5).status)
PY
if node -e "require('playwright')" 2>/dev/null; then   # 只为看浏览器的握手，截图放临时目录
  in_ns "$S" env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy node "$LIB/shots.js" "$URL" "" "$W" /login >"$W/shots-web.txt" 2>&1 && SHOTS_OK=1 || true
fi
kx_stop web
n="$(kx_n web)"
[ "$(kx web 0 group)" = X25519 ] && [ "$(kx web 1 group)" = X25519MLKEM768 ] && ok "curl（$CURL_LIB）协商 X25519；Python（$PY_LIB）协商 X25519MLKEM768" || bad "网站：curl $(kx web 0 group)，Python $(kx web 1 group)"
if [ -n "$SHOTS_OK" ]; then
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))[2:]
g={r.get("group") for r in d}
sys.exit(0 if d and g=={"X25519MLKEM768"} else 1)' "$W/kx-web.json" && ok "无头 Chromium（Playwright 自带）$(( n - 2 )) 条连接全部协商 X25519MLKEM768" || bad "Chromium：$(kx_all web group)"
fi

# ---------- 6 邮件 ----------
say "== 6 邮件 G→S:2525（STARTTLS；实验网的收信桩是 Go 写的）"
kx_start smtp "$S" eth0 2525
n0="$(mails_for admin@corp.test)"
"${GW[@]}" smtp-test "${GD[@]}" --to admin@corp.test >/dev/null 2>&1 || true
wait_mail admin@corp.test $((n0 + 1)) 10 || bad "试发的邮件没到"
kx_stop smtp
SMTP_G="$(kx smtp 0 group)"
[ "$SMTP_G" = X25519MLKEM768 ] && ok "网关的邮件客户端对收信桩协商 $SMTP_G（客户端提供 $(kx smtp 0 offered_groups)，不限组）" || bad "邮件：$SMTP_G"

# ---------- 7 T03 ----------
say "== 7 T03：同一条 SSH 会话先直连、再经 G 中继"
SSH=("${SSHK[@]}" -o ServerAliveInterval=0 "root@${VIP[b]}")
: >"$W/ssh-main.log"
( "${SSH[@]}" 'while :; do echo t; sleep 0.05; done' 2>/dev/null | python3 -u -c 'import sys,time
for l in sys.stdin: print(int(time.time()*1000), flush=True)' >>"$W/ssh-main.log" ) & PIDS+=($!)
for _ in $(seq 50); do [ "$(wc -l <"$W/ssh-main.log")" -ge 5 ] && break; sleep 0.1; done
block_init
wait_path a "${VIP[b]}" direct 20 >/dev/null || true
V1="$(peer_view b "${VIP[a]}")"; R1="$(rules_of b)"
d_ok="$(send a "${VIP[b]}" 7201 y 3 || true)"; d_no="$(send a "${VIP[b]}" 7209 y 3 || true)"
ip netns exec "$G" python3 "$LIB/nebwatch.py" eth0 4242 "$W/t03.json" "A的设备编号=${DEV[a]}" "B的设备编号=${DEV[b]}" "A的组网地址=ip:${VIP[a]}" \
  "B的组网地址=ip:${VIP[b]}" "明文标记=$MARK" >"$W/nw.out" 2>&1 & NWPID=$!; PIDS+=($!)
for _ in $(seq 50); do grep -q READY "$W/nw.out" 2>/dev/null && break; sleep 0.1; done
t0=$(ms); block
t="$(wait_path a "${VIP[b]}" relay 40 || true)"
r_ok="$(send a "${VIP[b]}" 7201 "$MARK" 5 || true)"; r_no="$(send a "${VIP[b]}" 7209 y 3 || true)"
grew "$W/ssh-main.log" 3 && ok "切断 A↔B 底层直连：约 ${t}ms 后改经 G 中继，同一个 SSH 会话继续输出" || bad "切到中继后 SSH 会话没有输出（路径 $(path a "${VIP[b]}")）"
V2="$(peer_view b "${VIP[a]}")"; R2="$(rules_of b)"
[ "${V1% *}" = "${V2% *}" ] && [ "${V1##* }" = direct ] && [ "${V2##* }" = relay ] && ok "B 看到的对端身份不变（设备编号、身份指纹、证书指纹相同），路径 direct → relay" || bad "B 看到的对端：直连时 $V1；中继时 $V2"
[ "$R1" = "$R2" ] && [ "$d_ok" = ok:y ] && [ -z "$d_no" ] && [ "$r_ok" = "ok:$MARK" ] && [ -z "$r_no" ] && ok "ACL 一致：两种路径下 A→B:7201 都通、有服务但没有规则的 A→B:7209 都不通；B 的规则列表不变" || bad "ACL：直连 $d_ok/$d_no，中继 $r_ok/$r_no，规则相同=$([ "$R1" = "$R2" ] && echo 是 || echo 否)"
sleep 1; kill -TERM "$NWPID"; wait "$NWPID" 2>/dev/null || true; cp "$W/t03.json" "$OUT/secrecy-t03-g.json"
python3 - "$W/t03.json" <<'PY' >"$W/t03.txt"
import json, sys
d = json.load(open(sys.argv[1]))
print("kinds=" + "；".join("%s %d 个（%d～%d 字节）" % (k["kind"], k["packets"], k["min_len"], k["max_len"]) for k in d["kinds"]))
print("found=" + "；".join("%s：%s" % (k, "、".join(v)) for k, v in d["found"].items()))
print("notfound=" + "、".join(d["not_found"]))
other = [k for k, v in d["found"].items() if "其他包" in v]
print("leak=" + "、".join(other))
print("relay=%d" % sum(k["packets"] for k in d["kinds"] if k["kind"].startswith("message/relay")))
PY
note "G 物理口上看到的包：$(sed -n 's/^kinds=//p' "$W/t03.txt")"
[ "$(sed -n 's/^relay=//p' "$W/t03.txt")" -gt 0 ] && grep -q "明文标记" <<<"$(sed -n 's/^notfound=//p' "$W/t03.txt")" && [ -z "$(sed -n 's/^leak=//p' "$W/t03.txt")" ] \
  && ok "G 只看到外层地址端口、包长、时刻与隧道头（类型、子类型、对端索引、计数器）；经中继的明文标记一次也没出现；设备编号与组网地址只出现在握手包里" \
  || bad "G 上：$(cat "$W/t03.txt" | tr '\n' ' ')"
note "握手包里明文可见的身份信息（Noise IX 的第一条消息带发起方证书、不加密）：$(sed -n 's/^found=//p' "$W/t03.txt")；看不到的：$(sed -n 's/^notfound=//p' "$W/t03.txt")"
unblock
wait_path a "${VIP[b]}" direct 60 >/dev/null && ok "放开后回到直连" || note "放开后还没回到直连（$(path a "${VIP[b]}")）"

# ---------- 8 T07 ----------
say "== 8 T07“界面标注缺报”：A 离线时撤销 C"
stop_qiaod a
R0="$(rev_now "${DEV[b]}")"   # 撤销之前的撤销名单版本（入网时已有一版空名单）
"${ADM[@]}" revoke "${AF[@]}" --device "${DEV[c]}" >>"$LOG" && ok "管理端撤销 C" || bad "撤销命令失败"
for _ in $(seq 120); do [ "$(rev_now "${DEV[b]}")" -gt "$R0" ] && [ "$(rev_confirmed "${DEV[b]}")" = yes ] && break; sleep 0.5; done
policy_status >"$W/ps1.txt"; "${GW[@]}" policy-status --dir "$W/g" >"$OUT/secrecy-policy-status-a-offline.txt" 2>&1 || true
[ "$(rev_now "${DEV[b]}")" -gt "$R0" ] && [ "$(rev_confirmed "${DEV[b]}")" = yes ] && [ "$(rev_confirmed "${DEV[a]}")" = no ] && ok "policy-status：撤销名单 ${R0} → $(rev_now "${DEV[b]}")，B 已签名确认，离线的 A 标“未确认”（secrecy-policy-status-a-offline.txt）" || bad "policy-status：$(cat "$W/ps1.txt" | tr '\n' ' ')"
has adm /devices "1 台未确认" && grep -q "node-a</b>（最后同步" "$W/has.html" && ok "网站“设备”页：撤销名单一栏写“1 台未确认”，列出 node-a 与它的最后同步时刻" || bad "网站没有标出缺报：$(grep -o '撤销名单版本[^<]*' "$W/has.html" | head -1)"
shots adm /devices && note "截图：pages/devices.png（A 离线时）" || true
start_qiaod a
for _ in $(seq 120); do [ "$(rev_confirmed "${DEV[a]}")" = yes ] && break; sleep 0.5; done
[ "$(rev_confirmed "${DEV[a]}")" = yes ] && has adm /devices "全部 2 台已确认" && ok "A 回来同步后自动确认，网站改为“全部 2 台已确认”" || bad "A 回来后：$(policy_status | tr '\n' ' ')"

# ---------- 9 路径表 ----------
say "== 9 路径表（secrecy-paths.txt）"
{
  echo "路径 | 数据端 | 应用加密终止点 | 实测协商（线路上读出） | 认证 | 抗“现在保存，将来解密”"
  echo "A→B:22 SSH（OpenSSH 默认配置） | B | B 上的 ${TERM_SSH:-sshd}（$SSH_BANNER） | $HYB | 主机密钥 ssh-ed25519（known_hosts 核对）+ 用户公钥（经典签名） | 是（应用层混合交换）"
  echo "A→B:22 SSH（客户端只给经典交换） | B | 同上 | curve25519-sha256；sshd 只开混合交换后被拒 | 同上 | 否：服务器须关掉经典交换"
  echo "B→C:8443 模型 API，Python 客户端 | C | C 上的 ${TERM_API:-python3}（$(in_ns "$C" python3 -c 'import ssl;print(ssl.OPENSSL_VERSION)')） | TLS 1.3 · X25519MLKEM768 | 服务端自签 P-256 证书（客户端按 CA 文件核对）+ Bearer 令牌（经典） | 是"
  echo "B→C:8443 模型 API，curl 客户端 | C | 同上 | TLS 1.3 · X25519（$CURL_LIB 没有 ML-KEM）；服务端只收混合组后被拒 | 同上 | 否"
  echo "端点/管理端 → G:8443 控制通路 | G | G 上的 qiao-gateway | TLS 1.3 · X25519MLKEM768（只提供这一组；对端不接受时报协商失败，不退回） | 网关 TLS 公钥钉选（引导文件指纹）+ 设备签名的请求（经典） | 是"
  echo "浏览器 → G:9443 网站 | G | G 上的 qiao-gateway | Chromium、Python：X25519MLKEM768；curl：X25519（网站不限组） | 网关证书 + 邮件验证码 / TOTP 登录 | 取决于浏览器"
  echo "G → S:2525 邮件（实验网） | 收信桩 | 收信桩进程 | STARTTLS · $SMTP_G（网关客户端不限组） | 服务器证书（配置的 CA）+ SMTP 口令 | 取决于邮件服务器"
  echo "A↔B、B↔C 隧道（承载以上全部业务） | 对端 qiaod | 对端 qiaod | Noise IX · Curve25519 · AES-256-GCM（固定，没有协商） | 设备证书（Ed25519 签发）+ 静态 Curve25519 | 否：经典密码"
  echo "A→B:7201 测试用明文服务 | B | 无（只有隧道） | 无应用层加密 | 无 | 否：只有经典隧道"
  echo "端点之间的控制端口 4243（申请、决定、回执） | 对端 qiaod | 对端 qiaod（对象另有 Ed25519 签名） | 只有隧道 | 设备授权密钥签名（经典） | 否"
} >"$OUT/secrecy-paths.txt"
note "未覆盖的端口：A→B:7201（明文测试服务）与端点控制端口 4243 只有经典隧道保护；B、C 上本次授权以外的端口没有业务。各部署要按 dev/14 逐项登记自己的端口"
ok "路径表写出 $(( $(wc -l <"$OUT/secrecy-paths.txt") - 1 )) 行"

say "== 收尾"
leak=""
for s in "$TOKEN" "$(cat "$W/unlock")" "$(cat "$W/a/unlock.local")" "$SMTP_PW"; do
  grep -rqaF -- "$s" "$OUT"/secrecy* "$OUT/pages" 2>/dev/null && leak=1
done
sess="$(awk '$6=="__Host-qiao_s"{print $7}' "$W/jar.adm" 2>/dev/null || true)"
[ -n "$sess" ] && grep -rqaF -- "$sess" "$OUT"/secrecy* 2>/dev/null && leak=1
[ -z "$leak" ] && ok "证据里没有 API 令牌、解锁秘密、SMTP 口令与网站会话" || bad "证据里出现了秘密"
if [ "$FAILS" = 0 ]; then say "全部通过"; else say "未通过 $FAILS 项"; fi

#!/usr/bin/env bash
# M3-A 第 8 批：出站核查（SC-04、PRIV-01、L328；发布阻断项 12、13、14、16；T11 出站、T32 端点出站）。需要 root。
#
# 从签了名的发行包装 G、S、A、B、C 五台主机，服务经 systemctl 桩起停（m3a/hosts.sh）。另加一台外网桩，
# 各主机的默认路由与 DNS 都指向它（lib/egress.sh）：试图访问公网或解析域名的包会真的发出并被记下。
# 按阶段记下每台主机从物理接口发出的、本机发起的包，逐条对照已说明的用途（lib/egress.py），对不上的即判失败。
#
# 核对：
#   0 构建与签名：同一提交构建两个版本号 rc.1、rc.2（升级阶段用；代码相同），发布者签名
#   1 对照：A 故意解析域名、访问公网地址——记录里有、外网桩也收到，证明记录有效；这一段不参与判定
#   2 安装：五台主机从签名包安装，A 装上托盘 → 没有任何外连
#   3 冷启动：管理端初始化、网关配置并试发邮件，网关与签名器经桩启动
#   4 注册：A、B、C 入网并启动 qiaod；A 上 qiao-install client --operator 把桌面账户加进操作组
#   5 正常运行：A↔B 授权与 SSH 长会话；A 往没有授权的 C 发包；A 运行 qiaoctl doctor；运行 60 秒。
#     A 只向已获准对端的候选地址发包，记录里没有 C 的地址（阻断项 13）
#   6 网站加载与登录：S 上的无头浏览器打开登录页与各管理页面；邮件验证码登录、开启动态码、动态码登录。
#     浏览器发出的请求都在本站，页面没有脚本
#   7 托盘通知：A 上以桌面账户起托盘（虚拟显示、会话总线、实验用的通知服务），B 向 A 申请，托盘发出通知
#   8 中继与切回：切断 A↔B 直连 → 自动经网关中继 → 恢复后切回直连（T32）；中继只经自有网关（阻断项 14）
#   9 崩溃：A 的 qiaod 与网关被 SIGKILL 再起来；qiaod 不在时 A 继续往 B 的组网地址发包，物理接口上没有
#     组网段的明文（阻断项 12），出站保护的计数增加
#  10 升级：五台主机升级到 rc.2
#  11 退网与卸载：C 在线退网（管理员撤销后才清理）、卸载程序
#  12 判定：每阶段每台主机的外连都对应已说明的功能，外网桩没有收到包（egress-report.txt，阻断项 16）
#  13 网站静态资源与选路选项：模板与静态文件里没有站外地址；源码、网站与托盘都没有“强制中继”的选项
#  14 秘密：证据里没有解锁秘密、SMTP 口令、动态码种子与会话
#
# 构建之后，代理环境变量都改指外网桩（http://192.0.2.254:3128），NO_PROXY 清空：哪个组件按环境变量走代理，
# 就会在记录里现出一条到外网桩的连接。实验自己的取页工具（curl、无头浏览器）显式不走代理。
#
# 用法：test/integration/m3a/egress_lab.sh [证据输出目录]
# 可选环境变量：DIST1、DIST2 指向已有的 rc.1、rc.2 构建输出（反复运行时省去构建）。
set -euo pipefail
cd "$(dirname "$0")/../../.."
REPO="$PWD"
OUT="${1:-docs/evidence/M3-A/egress}"
mkdir -p "$OUT"
LOG="$OUT/egress_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
source test/integration/lib/web.sh
source test/integration/m3a/hosts.sh
source test/integration/lib/egress.sh
go build -o "$BIN/totpgen" ./test/tools/totpgen
# 托盘不以 root 运行：用一个普通账户，由 qiao-install client --operator 建组并加进操作组。退出时删掉本实验建的账户与组。
DESK=qiaolab-desk
MADE_GROUPS=()
for g in qiao qiao-operator; do getent group "$g" >/dev/null || MADE_GROUPS+=("$g"); done
desk_cleanup() { userdel "$DESK" 2>/dev/null || true; for g in "${MADE_GROUPS[@]}"; do groupdel "$g" 2>/dev/null || true; done; }
trap 'svc_cleanup; egress_down; lab_cleanup; desk_cleanup' EXIT
desk_cleanup
useradd -M -N -s /usr/sbin/nologin "$DESK"
chmod 755 "$W"

V1=v1.0.0-rc.1
V2=v1.0.0-rc.2
HOSTS=(g s a b c)
CLIENTS=(a b c)

say "== 0 构建与签名"
if [ -n "${DIST1:-}" ]; then reuse "$DIST1" "$W/dist1"; else build "$V1" "$(git rev-parse HEAD)" "$W/dist1"; fi
if [ -n "${DIST2:-}" ]; then reuse "$DIST2" "$W/dist2"; else build "$V2" "$(git rev-parse HEAD)" "$W/dist2"; fi
for d in 1 2; do
  note "dist$d：$(python3 -c 'import json,sys;b=json.load(open(sys.argv[1]));print(b["version"]+"，提交 "+b["commit"][:12])' "$W/dist$d/BUILD-INFO.json")"
done
publisher_init
sign "$W/dist1" "$W/d1"; sign "$W/dist2" "$W/d2"
[ "$(seqof "$W/d1") $(seqof "$W/d2")" = "1 2" ] && ok "发布者签出两份清单：序号 1 $V1、序号 2 $V2" || bad "签名：$(tail -3 "$W/sign.out")"
take_installer "$W/d1" "$V1" || { bad "qiao-gateway_${V1}_${ARCH}.tar.gz 与清单不符"; exit 1; }
NI1="$NI"

say "== 1 外网桩与对照"
unset NO_PROXY no_proxy
export HTTPS_PROXY="http://$EGX_IP:3128" HTTP_PROXY="http://$EGX_IP:3128" ALL_PROXY="http://$EGX_IP:3128"
export https_proxy="$HTTPS_PROXY" http_proxy="$HTTP_PROXY" all_proxy="$ALL_PROXY"
egress_up "${HOSTS[@]}"
for h in "${HOSTS[@]}"; do
  [ "$(in_ns "${NSH[$h]}" ip route show default | awk '{print $3}')" = "$EGX_IP" ] && [ "$(in_ns "${NSH[$h]}" cat /etc/resolv.conf)" = "nameserver $EGX_IP" ] || bad "$h 的默认路由或 DNS 没指向外网桩"
done
ok "五台主机的默认路由与 DNS 都指向外网桩 $EGX_IP；代理环境变量也指向它"
in_ns "$A" timeout 4 python3 -c 'import socket
try: socket.getaddrinfo("updates.example.com", 443)
except OSError: pass' || true
in_ns "$A" curl -s --noproxy '*' --max-time 2 -o /dev/null http://203.0.113.9/ || true
egress_mark 对照
egress_list 0 a t4 | grep -qx "203.0.113.9 80" && egress_list 0 a u4 | grep -qx "$EGX_IP 53" \
  && egress_list 0 x tu | grep -qx "$AIP 203.0.113.9 tcp 80" && egress_list 0 x tu | grep -qx "$AIP $EGX_IP udp 53" \
  && ok "对照：A 解析域名（$EGX_IP udp/53）、访问 203.0.113.9 tcp/80，A 的记录与外网桩都记下了（记录有效）" || bad "对照没有被记下：$(egress_list 0 a t4; egress_list 0 a u4; egress_list 0 x tu)"

say "== 2 安装"
for h in "${HOSTS[@]}"; do
  r="$(rc in_ns "${NSH[$h]}" "$NI1" install --root "${R[$h]}" --component "${COMP[$h]}" --platform "$ARCH" --release-root-fingerprint "$RFP" "$W/d1")"
  [ "$r" = 0 ] || bad "$h 装 ${COMP[$h]}：$(tail -2 "$W/last.out")"
done
[ "$(for h in "${HOSTS[@]}"; do cur "$h"; done | sort -u)" = "releases/$V1" ] && ok "五台主机在各自的命名空间里从序号 1 的清单装上 $V1" || bad "安装：$(for h in "${HOSTS[@]}"; do cur "$h"; done | tr '\n' ' ')"
GPY=""
for p in /usr/bin/python3.12 /usr/bin/python3; do
  [ -x "$p" ] && "$p" -I -c "import gi; gi.require_version('Gtk','4.0'); from gi.repository import Gtk" 2>/dev/null && { GPY="$p"; break; }
done
TLIB="${R[a]}/usr/local/lib/qiao"
if [ -n "$GPY" ] && command -v xvfb-run >/dev/null && command -v dbus-run-session >/dev/null; then
  [ "$(rc in_ns "$A" "$(IB a qiao-install)" ui --mode tray --python "$GPY" --root "${R[a]}")" = 0 ] && [ -d "$TLIB/qiao_tray" ] \
    && ok "A 用包里的 qiao-install 装上托盘（$GPY）" || bad "装托盘：$(tail -2 "$W/last.out")"
else
  GPY=""; note "没有 GTK 4、xvfb 或 dbus：托盘阶段未执行"
fi
egress_mark 安装

say "== 3 冷启动"
make_shims
gateway_setup
sctl g start qiao-gateway.service; gw_up && ok "网关经桩按单元文件启动；网站配置后试发了一封邮件" || bad "网关没有起来：$(tail -3 "$W/svc/g.qiao-gateway.service.log")"
sctl s start qiao-signer.service
sleep 5
egress_mark 冷启动

say "== 4 注册"
for n in "${CLIENTS[@]}"; do enroll_h "$n"; done
r="$(rc in_ns "$A" "$(IB a qiao-install)" client --dir "$W/a" --unlock-file "$W/unlock" --operator "$DESK")"
id -nG "$DESK" | grep -qw qiao-operator && ok "A：qiao-install client --operator 建组并把桌面账户 $DESK 加进操作组" || bad "加操作组：退出码 $r：$(tail -2 "$W/last.out")"
for n in "${CLIENTS[@]}"; do sctl "$n" start qiaod.service; done
wait_proof a && wait_proof b && wait_proof c && ok "A、B、C 入网，qiaod 经桩启动并拿到状态证明" || bad "没有拿到状态证明"
egress_mark 注册

say "== 5 正常运行"
grant a b 22 >/dev/null && ok "A→B tcp/22 已授权" || bad "A→B 授权失败"
mkdir -p "$W/ssh" /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"; ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 600 "$W/ssh/authorized_keys"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no 2>>"$W/sshd.log" & PIDS+=($!)
SSH=(in_ns "$A" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5
  -o ServerAliveInterval=2 -o ServerAliveCountMax=15 -o LogLevel=ERROR "root@${VIP[b]}")
for _ in $(seq 30); do [ "$("${SSH[@]}" 'echo qiao-ssh-ok' 2>/dev/null)" = qiao-ssh-ok ] && break; sleep 0.5; done
( "${SSH[@]}" 'while date +%s%3N; do sleep 0.2; done' 2>/dev/null >"$W/ssh.stream" ) & SSHLONG=$!; PIDS+=($SSHLONG)
sleep 3
[ "$(wc -l <"$W/ssh.stream")" -gt 5 ] && ok "A→B 的 SSH 长会话在输出" || bad "SSH 长会话没有输出"
send a "${VIP[c]}" 22 x 1 >/dev/null 2>&1 && bad "A 没有授权却连上了 C" || ok "A 往 C 的组网地址发包（没有授权）：连不上"
ctl a doctor >"$W/doctor-a.txt" 2>&1 || true
grep -q "网关控制通路可达" "$W/doctor-a.txt" && ok "A 运行 qiaoctl doctor：核对网关可达" || bad "qiaoctl doctor：$(tail -3 "$W/doctor-a.txt")"
sleep 60
egress_mark 正常运行
P=$((${#EGX_PHASES[@]} - 1))
[ -z "$( { egress_list $P a t4; egress_list $P a u4; egress_list $P a o4; } | grep "^$CIP ")" ] \
  && ok "60 秒里 A 的物理接口上没有发往 C（$CIP）的包：只向已获准对端的候选地址探测（阻断项 13）" || bad "A 向 C 的地址发了包"

say "== 6 网站加载与登录"
SHOTS=(in_ns "$S" env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy -u ALL_PROXY -u all_proxy node "$LIB/shots.js")
r=0; "${SHOTS[@]}" "$URL" "" - /login >"$W/shots-login.txt" 2>&1 || r=$?
[ "$r" = 0 ] && ok "无头浏览器打开登录页：$(head -1 "$W/shots-login.txt")" || bad "登录页：$(cat "$W/shots-login.txt")"
[ "$(login b1 admin@corp.test | cut -d' ' -f1)" = 303 ] && ok "邮件验证码登录（网关经 SMTP 发出验证码）" || bad "邮件登录失败"
n="$(mails_for admin@corp.test)"
post b1 /account /account/totp/start >/dev/null; wait_mail admin@corp.test $((n + 1)) 10
post b1 /account /account/totp/begin "code=$(code_for admin@corp.test)" >/dev/null
SEED="$(sed -n 's/.*密钥：<code>\([A-Z2-7]*\)<\/code>.*/\1/p' "$W/resp.html")"
T="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$W/resp.html" | head -1)"
r="$("${CURL[@]}" -o "$W/resp.html" -w '%{http_code}' -b "$W/jar.b1" -c "$W/jar.b1" -H "Origin: $URL" --data-urlencode "csrf=$T" --data-urlencode "code=$(echo "$SEED" | "$BIN/totpgen")" "$URL/account/totp/confirm")"
[ "$r" = 200 ] && [ -n "$SEED" ] && ok "开启动态码（配对二维码是内联图片）" || bad "开启动态码：$r"
sleep 31   # 换一个时间步
r="$(login t1 admin@corp.test)"
r="$(post t1 /login/totp /v1/auth/totp/verify "code=$(echo "$SEED" | "$BIN/totpgen")")"
[ "$r" = "303 $URL/overview" ] && ok "邮件验证码 + 动态码登录" || bad "动态码登录：$r"
SESS="$(awk '$6=="__Host-qiao_s"{print $7}' "$W/jar.t1")"
r=0; "${SHOTS[@]}" "$URL" "$SESS" - /overview /devices /policy /audit /accounts /account /maintenance >"$W/shots.txt" 2>&1 || r=$?
cp "$W/shots-login.txt" "$OUT/web-requests.txt"; cat "$W/shots.txt" >>"$OUT/web-requests.txt"
[ "$r" = 0 ] && [ "$(grep -c ' 200 requests=' "$W/shots.txt")" = 7 ] && ok "无头浏览器打开 7 个管理页面：都是 200，请求全在本站，页面没有脚本（web-requests.txt）" || bad "管理页面：$(cat "$W/shots.txt")"
egress_mark 网站加载与登录

say "== 7 托盘通知"
if [ -n "$GPY" ]; then
  # 桌面账户的会话：会话总线、虚拟显示、实验用的通知服务（替代桌面环境自带的那个）
  mkdir -p "$W/desk"; cp "$LIB/notifyd.py" "$W/desk/"; chown "$DESK" "$W/desk"
  in_ns "$A" setpriv --reuid "$DESK" --regid "$(id -g "$DESK")" --init-groups env HOME="$W/desk" dbus-run-session -- bash -c "
    '$GPY' -I '$W/desk/notifyd.py' '$W/desk/notes.txt' &
    for i in \$(seq 50); do grep -q READY '$W/desk/notes.txt' 2>/dev/null && break; sleep 0.1; done
    GSK_RENDERER=cairo GTK_A11Y=none exec xvfb-run -a -s '-screen 0 1280x800x24' '$GPY' -I -c \"import sys; sys.path.insert(0, '$TLIB'); from qiao_tray.__main__ import main; sys.exit(main())\" --socket '$SOCKS/a.sock' --no-tray
  " >"$W/tray.out" 2>&1 & TRAYPID=$!; PIDS+=($TRAYPID); disown "$TRAYPID"   # 结束时由本脚本杀掉，不要作业提示
  sleep 5
  # 托盘进程本身：Python 解释器那一个，命令行不带 --window-only（带的是托盘起的管理窗进程）。
  # 外面的 setpriv、dbus-run-session、bash、xvfb-run 的命令行里也有这串字，不能取第一个匹配的。
  TP=""; WP=""
  for p in $(pgrep -f 'qiao_tray.__main__' || true); do
    case "$(cat "/proc/$p/comm" 2>/dev/null)" in python*) if grep -qaF -e --window-only "/proc/$p/cmdline"; then WP=$p; else TP=$p; fi ;; esac
  done
  rss() { [ -n "$1" ] && awk '/^VmRSS/{printf "%.1f MiB", $2/1024}' "/proc/$1/status" 2>/dev/null || echo 未取到; }
  [ -n "$TP" ] && [ -n "$WP" ] && ! grep -q libgtk-4 "/proc/$TP/maps" && grep -q libgtk-4 "/proc/$WP/maps" \
    && ok "托盘进程（$TP）不载入 GTK；管理窗是它起的单独进程（$WP）" || bad "托盘与管理窗进程不符：托盘 ${TP:-无}，管理窗 ${WP:-无}"
  T0=$(ms)
  RID="$(request b "${DEV[a]}" 7000)"
  wait_row a in "$RID" state pending 15 || bad "A 没收到 B 的申请"
  NOTES="$W/desk/notes.txt"
  for _ in $(seq 500); do [ "$(grep -vc READY "$NOTES" 2>/dev/null || true)" -ge 1 ] && break; sleep 0.05; done
  T1=$(ms)
  [ "$(grep -vc READY "$NOTES" 2>/dev/null || true)" -ge 1 ] && kill -0 "$TRAYPID" 2>/dev/null \
    && ok "B 向 A 申请 tcp/7000，A 上桌面账户的托盘发出通知：$(grep -v READY "$NOTES" | head -1 | cut -f1)" || bad "托盘没有发出通知：$(tail -3 "$W/tray.out")"
  # NFR-02 的桌面部分：托盘增量（托盘进程的常驻内存）与弹窗延迟（B 发出申请到通知服务收到通知）。虚拟显示里的数，真实桌面归真机
  note "托盘（进程 ${TP:-?}）：常驻内存 $(rss "$TP")；管理窗开着时它的进程另占 $(rss "$WP")，关窗即退出；B 发出申请到通知送达 $(( T1 - T0 ))ms（含申请经隧道送到 A、qiaod 推给托盘、托盘发通知）"
  kill_tree "$TRAYPID"
else
  note "托盘阶段未执行（没有 GTK 4、xvfb 或 dbus）"
fi
egress_mark 托盘通知

say "== 8 中继与切回"
in_ns "$A" nft -f - <<NFT
table inet lab_block {
  chain out { type filter hook output priority 0; ip daddr $BIP udp dport 4242 drop; }
  chain in { type filter hook input priority 0; ip saddr $BIP udp sport 4242 drop; }
}
NFT
t="$(wait_path a "${VIP[b]}" relay 40)" && ok "切断 A↔B 底层直连：A 自动经网关中继（${t}ms），没有改任何配置" || bad "没有转入中继：$(path a "${VIP[b]}")"
[ "$("${SSH[@]}" 'echo via-relay' 2>/dev/null)" = via-relay ] && ok "中继路径上新建 SSH 照常" || bad "中继路径上 SSH 不通"
in_ns "$A" nft delete table inet lab_block
t="$(wait_path a "${VIP[b]}" direct 90)" && ok "恢复直连：自动切回直连（${t}ms）" || bad "没有切回直连：$(path a "${VIP[b]}")"
egress_mark 中继与切回

say "== 9 崩溃"
D0="$(in_ns "$A" nft list table inet qiao_guard | grep -o 'packets [0-9]*' | awk '{s+=$2} END {print s+0}')"
( while :; do
    in_ns "$A" python3 -c "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.sendto(b'x',('${VIP[b]}',9999))" 2>/dev/null || true
    in_ns "$A" python3 "$LIB/tcp.py" send "${VIP[b]}" 22 x 1 >/dev/null 2>&1 || true
    sleep 0.2
  done ) & SENDER=$!; PIDS+=($SENDER); disown "$SENDER"
kill -KILL "$(pidof_unit a qiaod.service)"
sleep 6
in_ns "$A" ip link show qiao0 >/dev/null 2>&1 && bad "qiaod 被杀后隧道接口还在" || ok "A 的 qiaod 被 SIGKILL：隧道接口没了，组网段的包按默认路由会走物理接口"
D1="$(in_ns "$A" nft list table inet qiao_guard | grep -o 'packets [0-9]*' | awk '{s+=$2} END {print s+0}')"
[ "$D1" -gt "$D0" ] && ok "出站保护仍在，丢弃了 $((D1 - D0)) 个发往组网段的包（qiaod 不在期间）" || bad "出站保护计数没有增加：$D0 → $D1"
sctl a start qiaod.service; wait_proof a && ok "qiaod 经桩重启，拿到证明" || bad "qiaod 重启后没有证明"
kill_tree "$SENDER"
kill -KILL "$(pidof_unit g qiao-gateway.service)"; sleep 3
sctl g start qiao-gateway.service; gw_up && wait_proof a && ok "网关被 SIGKILL 后经桩重启，A 照常同步" || bad "网关重启后不正常"
egress_mark 崩溃

say "== 10 升级"
take_installer "$W/d2" "$V2" || { bad "qiao-gateway_${V2}_${ARCH}.tar.gz 与清单不符"; exit 1; }
NI2="$NI"
for h in "${HOSTS[@]}"; do
  extra=(); [ "${COMP[$h]}" = qiao-client ] && extra=(--socket "$SOCKS/$h.sock")
  r="$(rc in_ns "${NSH[$h]}" "$NI2" upgrade --root "${R[$h]}" --component "${COMP[$h]}" --state-dir "$W/$h" --systemctl "$W/svc/systemctl-$h" "${extra[@]}" "$W/d2")"
  cp "$W/last.out" "$W/upgrade-$h.txt"
  [ "$r" = 0 ] && grep -q "已升级：${COMP[$h]} $V1 → $V2" "$W/last.out" || bad "$h 升级：$(tail -2 "$W/last.out")"
done
[ "$(for h in "${HOSTS[@]}"; do cur "$h"; done | sort -u)" = "releases/$V2" ] && wait_proof a && wait_proof b && ok "五台主机升级到 $V2（先网关、签发端，后端点），A、B 照常拿到证明" || bad "升级后：$(for h in "${HOSTS[@]}"; do cur "$h"; done | tr '\n' ' ')"
egress_mark 升级

say "== 11 退网与卸载"
LEAVE_C=(in_ns "$C" "$NI2" leave --root "${R[c]}" --dir "$W/c" --unlock-file "$W/unlock" --systemctl "$W/svc/systemctl-c" --yes --wait-revoke 120s)
( "${LEAVE_C[@]}" >"$W/leave-c.out" 2>&1; echo $? >"$W/leave-c.rc" ) & LPID=$!; PIDS+=($LPID)
for _ in $(seq 100); do grep -q "等管理员在签发端运行" "$W/leave-c.out" 2>/dev/null && break; sleep 0.2; done
"${ADM[@]}" revoke "${AF[@]}" --device "${DEV[c]}" >"$W/revoke-c.out" 2>&1 || bad "管理员撤销 C：$(tail -2 "$W/revoke-c.out")"
for _ in $(seq 300); do [ -s "$W/leave-c.rc" ] && break; sleep 0.2; done
[ "$(cat "$W/leave-c.rc" 2>/dev/null)" = 0 ] && ok "C 在线退网：管理员撤销、C 收到签名的撤销状态后清理，退出码 0" || bad "C 退网：$(tail -3 "$W/leave-c.out")"
r="$(rc in_ns "$C" "$NI2" uninstall --yes --root "${R[c]}" --component qiao-client --state-dir "$W/c" --systemctl "$W/svc/systemctl-c")"
cp "$W/leave-c.out" "$OUT/leave-c.txt"; cp "$W/last.out" "$OUT/uninstall-c.txt"
[ "$r" = 0 ] && [ ! -e "$(IB c qiaod)" ] && [ ! -e "${R[c]}/opt/qiao" ] && ok "C 卸载程序" || bad "C 卸载：$(tail -2 "$W/last.out")"
egress_mark 退网与卸载

say "== 12 判定"
python3 - "$W/egress-rules.json" "$GIP" "$SIP" "$AIP" "$BIP" "$CIP" "$EGX_IP" "$LAB_UNDERLAY" <<'PY'
import json, sys
out, g, s, a, b, c, x, under = sys.argv[1:]
names = {g: "G", s: "S", a: "A", b: "B", c: "C", x: "外网桩"}
allow = [
    dict(host="g", proto="tcp", addr=s, port=2525, why="SMTP：登录验证码、通知与试发邮件（配置的 SMTP 目的地，WEB-04）"),
    dict(host="s", proto="tcp", addr=g, port=8443, why="控制接口：签名器推送状态，管理端批准、撤销、发布策略（可信管理端）"),
    dict(host="s", proto="tcp", addr=g, port=9443, why="网站：管理员的浏览器（含本实验取页面的 curl）"),
]
for h, me in (("a", a), ("b", b), ("c", c)):
    allow.append(dict(host=h, proto="tcp", addr=g, port=8443, why="控制接口：入网、同步状态、审计上传、退网（自有网关）"))
    allow.append(dict(host=h, proto="udp", addr=g, port=4242, why="隧道：到自有网关的会话（发现、经网关中继）"))
allow.append(dict(host="a", proto="udp", addr=b, port=4242, why="直连：已获准对端 B 的候选地址"))
allow.append(dict(host="b", proto="udp", addr=a, port=4242, why="直连：已获准对端 A 的候选地址"))
json.dump(dict(names=names, hosts={"g": "G", "s": "S", "a": "A", "b": "B", "c": "C"}, addrs={"g": g, "s": s, "a": a, "b": b, "c": c}, allow=allow,
               overlay="10.77.0.0/16", underlay=under + ".0/24", stub=x, control=["对照"]), open(out, "w"), ensure_ascii=False, indent=1)
PY
r=0; python3 -I "$LIB/egress.py" "$W/egress" "$W/egress-rules.json" >"$OUT/egress-report.txt" || r=$?
rm -rf "$OUT/raw"; cp -r "$W/egress" "$OUT/raw"; cp "$W/egress-rules.json" "$OUT/raw/rules.json"
[ "$r" = 0 ] && ok "${#EGX_PHASES[@]} 段记录（含对照）：每一处外连都对应已说明的功能，外网桩没有收到任何包（egress-report.txt）" || bad "有未说明的外连：$(grep -c '✗' "$OUT/egress-report.txt") 处，见 egress-report.txt"
[ -d /proc/sys/net/ipv6 ] && note "内核有 IPv6，但本脚本只记 IPv4" || note "本容器的内核没有 IPv6：IPv6 出站未执行，归真机"

say "== 13 网站静态资源与选路选项"
hits="$(grep -rnoE '(https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^"'"'"' )]*' web/templates web/static | grep -v 'www.w3.org/2000/svg' || true)"
[ -z "$hits" ] && ok "网站模板与静态文件里没有站外地址（内联 SVG 的命名空间 www.w3.org/2000/svg 是标识，不会请求）" || bad "网站里有站外地址：$hits"
opts="$( { "$(IB b qiaod)" -h 2>&1 || true; "$(IB b qiaoctl)" help 2>&1 || true; } | grep -iE 'relay|中继' || true)"
[ -z "$opts" ] && ok "qiaod、qiaoctl 的命令行没有与中继有关的选项" || note "命令行里与中继有关的说明：$(echo "$opts" | tr -s ' ' | tr '\n' ';')"
grep -rniE 'force[_-]?relay|always[_-]?relay|强制中继' --include=*.go --include=*.html --include=*.py cmd internal web desktop >"$W/force.txt" 2>/dev/null || true
[ ! -s "$W/force.txt" ] && ok "源码、网站与托盘都没有“强制中继”的选项（T32：同一份配置下自动选路）" || bad "发现强制中继的选项：$(head -3 "$W/force.txt")"

say "== 14 秘密"
UNLOCK="$(cat "$W/unlock")"; PUBU="$(cat "$W/pub.unlock")"
grep -rqF -e "$UNLOCK" -e "$PUBU" -e "$SMTP_PW" -e "$SEED" -e "$SESS" "$OUT" 2>/dev/null && bad "证据里有秘密（解锁秘密、SMTP 口令、动态码种子或会话）" || ok "证据里没有解锁秘密、SMTP 口令、动态码种子与会话"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

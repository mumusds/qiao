#!/usr/bin/env bash
# M2-A 第六批：邮件故障与出口（T18；WEB-04、PRIV-01）。需要 root 与已启动的实验网（make lab-up）。
# S 上跑收信桩（smtpsink）与“浏览器”，G 网关；A、B 之间有一条真实 SSH 长会话，用来确认邮件故障不影响组网。
#
# 核对：
#   1 退信：服务器永久拒收，分类为退信，不重试
#   2 慢投递但在时限内（服务器 1 秒后才应答，时限 3 秒）：送达
#   3 超过时限（服务器 5 秒后才应答）：按临时故障排队重试；验证码页提示故障、可重发或联系管理员；
#     服务器恢复后，仍在有效期内的验证码补发到，能登录
#   4 SMTP 不可达超过验证码有效期（1 分钟）再恢复：过期的那封不再投递；重新申请的验证码送达
#   5 整个故障期间 A→B 的 SSH 长会话照常读写，已登录的后台照常可用
#   6 G 主动发起的 TCP 连接只到 S:2525（nft 记录）
#   7 秘密
#
# 为省时间：网页验证码有效期取下限 1 分钟（web.code_ttl），SMTP 投递时限取 3 秒（smtp.timeout）。
#
# 用法：test/integration/m2a/mail_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/mail_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
source "$LIB/web.sh"
trap 'in_ns "$G" nft delete table inet lab_egress 2>/dev/null || true; in_ns "$G" nft delete table inet lab_block 2>/dev/null || true; lab_cleanup' EXIT

mstat() { "${GW[@]}" mail-status --dir "$W/g" --json | jget "$1"; }   # 字段 → 值
addacct() { "${GW[@]}" account add "${GD[@]}" --email "$1" --role operator >/dev/null; }
ask() { post "$1" /login /v1/auth/email/start "email=$2" >/dev/null; }  # 浏览器 邮箱：在登录页申请验证码
verify() { post "$1" /login/code /v1/auth/email/verify "code=$(code_for "$2")"; }  # 浏览器 邮箱 → “状态码 去向”
# 验证码页是否带故障横幅。先确认确实拿到了验证码页（有输入框），再看横幅里验证码页才有的那句。
codepage() { has "$1" /login/code 'name="code"'; }
banner() { grep -q "过期的不再发" "$W/has.html"; }
admin_ok() { [ "$(where adm /overview | cut -d' ' -f1)" = 200 ]; }

say "== 0 搭建：建网、网关与后台网站、收信桩、A、B、签名器；A→B 的 SSH 长会话；管理员登录后台"
lab_setup
web_setup
python3 - "$W/g/gateway.json" <<'PY'
import json,sys
p=sys.argv[1]; c=json.load(open(p))
c["web"]["code_ttl"]="1m"; c["smtp"]["timeout"]="3s"
json.dump(c,open(p,"w"),indent=2)
PY
stop_gw; start_gw; web_wait
grep -q '"timeout": "3s"' "$W/g/gateway.json" && ok "网关配置：smtp.timeout = 3s，web.code_ttl = 1m（重启后生效）" || bad "配置没写进去"
for a in m1 m2 m3 bounce; do addacct "$a@corp.test"; done
[ "$(login adm admin@corp.test | cut -d' ' -f1)" = 303 ] && admin_ok && ok "管理员已登录后台" || bad "管理员登录失败"
# G 主动发起的连接：按“目的地址 . 端口”记进集合（TCP、UDP 分开）。
in_ns "$G" nft -f - <<'NFT'
table inet lab_egress {
  set tcp_new { type ipv4_addr . inet_service; flags dynamic; }
  set udp_new { type ipv4_addr . inet_service; flags dynamic; }
  chain out {
    type filter hook output priority 0; policy accept;
    ct state new meta l4proto tcp add @tcp_new { ip daddr . tcp dport }
    ct state new meta l4proto udp add @udp_new { ip daddr . udp dport }
  }
}
NFT
enroll a; enroll b
start_qiaod a; start_qiaod b
start_signer
for _ in $(seq 150); do [ "$(ctl a rules --json | jget proof_valid_until)" != 0 ] && [ "$(ctl b rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.2; done
mkdir -p "$W/ssh" /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"; ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 600 "$W/ssh/authorized_keys"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no -o ClientAliveInterval=1 2>>"$W/sshd.log" & PIDS+=($!)
SSH=(in_ns "$A" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3
  -o ServerAliveInterval=1 -o ServerAliveCountMax=3 -o LogLevel=ERROR "root@${VIP[b]}")
grant a b 22 8h >/dev/null || bad "A→B tcp/22 授权失败"
# 长会话：每 0.2 秒往返一行（远端回显本地送去的序号），断开即退出。
"${SSH[@]}" 'while read -r l; do echo "$(date +%s%3N) $l"; done' < <(i=0; while :; do echo $i; i=$((i+1)); sleep 0.2; done) >"$W/session.log" 2>&1 &
SESS=$!; PIDS+=($SESS)
for _ in $(seq 50); do [ -s "$W/session.log" ] && break; sleep 0.2; done
[ -s "$W/session.log" ] && ok "A→B 的 SSH 长会话在往返" || bad "长会话没有输出：$(cat "$W/session.log")"
T_START="$(ms)"

say "== 1 退信"
ask b0 bounce@corp.test
sleep 3
[ "$(mails_for bounce@corp.test)" = 0 ] && [ "$(mstat last_class)" = rejected ] && [ "$(mstat pending)" = 0 ] && ok "服务器永久拒收（550）：分类为退信，不留在队列里重试" || bad "退信：mails=$(mails_for bounce@corp.test) class=$(mstat last_class) pending=$(mstat pending)"
[ "$(login adm2 admin@corp.test | cut -d' ' -f1)" = 303 ] && [ "$(mstat healthy)" = True ] && ok "之后一封正常投递成功，状态恢复正常" || bad "退信之后状态：$(mstat healthy)"

say "== 2 慢投递，但在时限内"
stop_sink; start_sink --delay 1s
t0="$(ms)"; ask b1 m1@corp.test
wait_mail m1@corp.test 1 10 && ok "服务器 1 秒后才应答（时限 3 秒）：送达，用时 $(( $(ms) - t0 )) 毫秒" || bad "慢投递没有送达"
[ "$(verify b1 m1@corp.test | cut -d' ' -f1)" = 303 ] && ok "用这封里的验证码登录成功" || bad "慢投递的验证码登录失败"

say "== 3 超过时限：排队重试，恢复后补发"
stop_sink; start_sink --delay 5s
t0="$(ms)"; ask b2 m2@corp.test
sleep 8
[ "$(mails_for m2@corp.test)" = 0 ] && [ "$(mstat last_class)" = connect ] && [ "$(mstat pending)" -ge 1 ] && ok "服务器 5 秒后才应答（时限 3 秒）：按连不上处理，留在队列里重试（pending=$(mstat pending)）" || bad "超时：mails=$(mails_for m2@corp.test) class=$(mstat last_class) pending=$(mstat pending)"
"${GW[@]}" mail-status --dir "$W/g" >"$OUT/mail-status-timeout.txt" 2>&1 || true
codepage b2 && banner && ok "验证码页提示邮件故障，可以稍后重新发送或联系管理员（截取见 mail-code-page.html）" || bad "验证码页没有故障提示"
page b2 /login/code | sed -n '/<main/,/<\/main>/p' | sed 's/name="csrf" value="[^"]*"/name="csrf" value="（略）"/' >"$OUT/mail-code-page.html"
admin_ok && ok "此时已登录的后台照常可用" || bad "后台不可用"
stop_sink; start_sink
t1="$(ms)"
wait_mail m2@corp.test 1 60 && ok "服务器恢复后，队列里的验证码补发到（恢复后 $(( $(ms) - t1 )) 毫秒；申请后共 $(( $(ms) - t0 )) 毫秒）" || bad "恢复后没有补发"
[ "$(verify b2 m2@corp.test | cut -d' ' -f1)" = 303 ] && ok "补发的验证码仍在有效期内，登录成功" || bad "补发的验证码登录失败"
ask b5 m1@corp.test; wait_mail m1@corp.test 2 10 || bad "恢复后 m1 没收到新码（$(mails_for m1@corp.test) 封；$(tail -3 "$W/gw.log" | tr '\n' ' ')）"
[ "$(mstat healthy)" = True ] && codepage b5 && ! banner && ok "投递恢复正常后，状态恢复正常，验证码页不再提示故障" || bad "恢复后：healthy=$(mstat healthy)"

say "== 4 SMTP 不可达超过验证码有效期，再恢复"
in_ns "$G" nft -f - <<NFT
table inet lab_block {
  chain out { type filter hook output priority 0; ip daddr $SIP tcp dport 2525 drop; }
}
NFT
t0="$(ms)"; ask b3 m3@corp.test
sleep 5
[ "$(mstat pending)" -ge 1 ] && [ "$(mstat last_class)" = connect ] && ok "G 到 S:2525 不通：验证码在队列里等待重试" || bad "不可达：class=$(mstat last_class) pending=$(mstat pending)"
for _ in $(seq 7); do admin_ok || bad "不可达期间后台不可用"; sleep 10; done
[ "$(mstat pending)" = 0 ] && [ "$(mstat last_class)" = expired ] && ok "过了验证码有效期（1 分钟）：队列里那封已清掉，状态记为“$(mstat last_error)”" || bad "过期后：pending=$(mstat pending) class=$(mstat last_class)"
in_ns "$G" nft delete table inet lab_block
sleep 8
[ "$(mails_for m3@corp.test)" = 0 ] && ok "恢复连通后：过期的那封没有补发" || bad "过期的验证码被投递了"
# 重发间隔是 60 秒（下限），此时已过；换一个浏览器重新开始登录。
t1="$(ms)"; ask b4 m3@corp.test
wait_mail m3@corp.test 1 15 && ok "重新申请的验证码送达（$(( $(ms) - t1 )) 毫秒）" || bad "重新申请没有送达"
[ "$(verify b4 m3@corp.test | cut -d' ' -f1)" = 303 ] && ok "用新的验证码登录成功" || bad "新的验证码登录失败"

say "== 5 组网与后台不受影响"
kill -0 "$SESS" 2>/dev/null && ok "SSH 长会话仍在" || bad "SSH 长会话已断"
awk -v t="$T_START" '$1 ~ /^[0-9]+$/ && $1>t{ if (p) { g=$1-p; if (g>m) m=g } p=$1; n++ } END{print n+0, m+0}' "$W/session.log" >"$W/gap.txt"
read -r nlines gap <"$W/gap.txt"
[ "$gap" -lt 2000 ] && ok "故障期间 SSH 会话往返 $nlines 次，最长间隔 $gap 毫秒" || bad "SSH 会话最长间隔 $gap 毫秒"
admin_ok && ok "管理员的后台会话全程可用" || bad "后台会话失效"
kill "$SESS" 2>/dev/null || true

say "== 6 G 主动发起的连接"
in_ns "$G" nft list set inet lab_egress tcp_new >"$W/tcp_new.txt"; in_ns "$G" nft list set inet lab_egress udp_new >"$W/udp_new.txt"
python3 - "$W/tcp_new.txt" "$W/udp_new.txt" >"$OUT/mail-egress.txt" <<'PY'
import re,sys
for name,p in (("TCP",sys.argv[1]),("UDP",sys.argv[2])):
    t=open(p).read()
    m=re.search(r"elements = \{([^}]*)\}",t,re.S)
    items=sorted(x.strip().replace(" . ",":") for x in m.group(1).split(",")) if m else []
    print(name + "：" + ("、".join(items) if items else "无"))
PY
tcp="$(sed -n 's/^TCP：//p' "$OUT/mail-egress.txt")"
[ "$tcp" = "$SIP:2525" ] && ok "G 主动发起的 TCP 连接只有 S:2525（mail-egress.txt）" || bad "G 的 TCP 出站：$tcp"
udp="$(sed -n 's/^UDP：//p' "$OUT/mail-egress.txt")"
note "G 主动发起的 UDP：$udp$([ "$udp" = 无 ] && echo "（网关上的隧道只应答端点发来的包）")"
in_ns "$G" nft delete table inet lab_egress

say "== 7 秘密"
leak=0
for sec in "$SMTP_PW" "$(cat "$W/unlock")" $(for a in m1 m2 m3; do code_for $a@corp.test; done); do
  grep -aqF -- "$sec" "$W/gw.log" "$W/g/gateway.json" "$LOG" "$OUT"/mail-* 2>/dev/null && { leak=1; say "    泄漏：${sec:0:2}…"; }
done
[ "$leak" = 0 ] && ok "网关日志、配置与本实验证据里没有 SMTP 口令、解锁秘密、验证码" || bad "发现秘密"

say ""
[ "$FAILS" = 0 ] && say "结果：全部通过" || say "结果：$FAILS 项未通过"
exit "$FAILS"

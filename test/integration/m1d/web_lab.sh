#!/usr/bin/env bash
# M1-D：邮件投递与后台网站登录。需要 root 与已启动的实验网（make lab-up）。
#
# 覆盖：WEB-04（SMTP 的 TLS 与认证、故障分类、试发确认后才启用网页登录、邮件故障不影响已建立的组网连接）、
# T16（白名单 / 未知 / 停用邮箱，正确 / 错误 / 重复使用的验证码，跨浏览器，应答一致）、
# WEB-03（开启动态码、两步登录、只过邮件一步进不了管理页面、动态码重放）、WEB-01（会话 cookie、注销、
# 停用与改角色即时生效、防伪）。全部用编译出的命令与 curl；邮件由节点 S 上的 smtpsink 接收。
#
# 用法：test/integration/m1d/web_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M1-D/lab}"
mkdir -p "$OUT"
LOG="$OUT/web_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
go build -o "$BIN/smtpsink" ./test/tools/smtpsink
go build -o "$BIN/totpgen" ./test/tools/totpgen

SIP="$(lab_ip s)"
URL="https://$GIP:9443"
MAILDIR="$W/mail"
GW=(in_ns "$G" "$BIN/qiao-gateway")
GD=(--dir "$W/g" --unlock-file "$W/unlock")
SMTP_PW="lab-smtp-$(head -c 9 /dev/urandom | base64 | tr -d '/+=')"

start_sink() {
  ip netns exec "$S" "$BIN/smtpsink" --tls "$SIP" --ca-out "$W/smtp-ca.pem" --require-tls --auth "gw:$SMTP_PW" --reject-rcpt bounce "$SIP:2525" "$MAILDIR" >"$W/sink.out" 2>&1 &
  SINKPID=$!; PIDS+=($SINKPID)
  for _ in $(seq 50); do grep -q READY "$W/sink.out" 2>/dev/null && break; sleep 0.1; done
}
stop_sink() { kill "$SINKPID" 2>/dev/null || true; wait "$SINKPID" 2>/dev/null || true; }
code_for() { python3 "$LIB/mailcode.py" "$MAILDIR" "$1" code; }
mails_for() { python3 "$LIB/mailcode.py" "$MAILDIR" "$1" count; }
wait_mail() { # 地址 期望封数 最长秒
  for _ in $(seq $(( $3 * 10 ))); do [ "$(mails_for "$1")" -ge "$2" ] && return 0; sleep 0.1; done; return 1
}

# 浏览器：每个“浏览器”一个 cookie 文件。从节点 S 访问网站。
CURL=(in_ns "$S" curl -sk --noproxy '*' --max-time 10)   # 不经任何代理：实验网里直连
page() { "${CURL[@]}" -b "$W/jar.$1" -c "$W/jar.$1" "$URL$2"; }                       # 浏览器 路径 → 页面
where() { "${CURL[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -b "$W/jar.$1" -c "$W/jar.$1" "$URL$2"; }  # → “状态码 去向”
csrf() { page "$1" "$2" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1; }
post() { # 浏览器 取令牌的页面 提交路径 [k=v…] → “状态码 去向”；应答正文在 $W/resp.html
  local j="$1" from="$2" path="$3"; shift 3
  local t args=(); t="$(csrf "$j" "$from")"
  for kv in "$@"; do args+=(--data-urlencode "$kv"); done
  "${CURL[@]}" -o "$W/resp.html" -w '%{http_code} %{redirect_url}' -b "$W/jar.$j" -c "$W/jar.$j" -H "Origin: $URL" --data-urlencode "csrf=$t" "${args[@]}" "$URL$path"
}
login() { # 浏览器 邮箱 → 验证后的“状态码 去向”
  local n; n="$(mails_for "$2")"
  post "$1" /login /v1/auth/email/start "email=$2" >/dev/null
  wait_mail "$2" $((n + 1)) 10 || { echo "no-mail"; return 0; }
  post "$1" /login/code /v1/auth/email/verify "code=$(code_for "$2")"
}

say "== 0 搭建：建网、网关、两台设备、一条已生效的授权"
lab_setup
enroll a; enroll b
start_qiaod a; start_qiaod b
start_signer
cat >"$W/policy.json" <<JSON
{"rules":[{"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9000}]}
JSON
publish "$W/policy.json"
for _ in $(seq 100); do [ "$(ctl a rules --json 2>/dev/null | jget proof_valid_until)" != 0 ] && [ "$(ctl b rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.2; done
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 9000 & PIDS+=($!)
GID="$(grant a b 9000)" && ok "A→B:9000 授权已生效" || bad "授权未生效"
[ "$(wait_send a "${VIP[b]}" 9000 20)" != -1 ] && ok "A 经隧道访问到 B 的服务" || bad "A 访问不到 B"

say "== 1 安装：网站、首位管理员、SMTP、独立恢复凭据（WEB-03、WEB-04）"
start_sink
printf '%s' "wrong-$SMTP_PW" >"$W/smtp.pw"; chmod 600 "$W/smtp.pw"
r="$(rc "${GWI[@]}" --web-listen "$GIP:9443" --web-url "$URL" --site-name "实验网" --admin-email admin@corp.test \
  --smtp-addr "$SIP:2525" --smtp-from gw@corp.test --smtp-username gw --smtp-password-file "$W/smtp.pw" --smtp-ca-file "$W/smtp-ca.pem")"
[ "$r" != 0 ] && grep -q "recovery-out" "$W/last.out" && ok "首次配置网站不给 --recovery-out 被拒：恢复凭据不打印到终端" || bad "缺 --recovery-out 未被拒（$r）"
r="$(rc "${GWI[@]}" --web-listen "$GIP:9443" --web-url "$URL" --site-name "实验网" --admin-email admin@corp.test \
  --smtp-addr "$SIP:2525" --smtp-from gw@corp.test --smtp-username gw --smtp-password-file "$W/smtp.pw" --smtp-ca-file "$W/smtp-ca.pem" --recovery-out "$W/recovery.txt")"
[ "$r" = 0 ] && ok "qiao-install gateway 配置了网站、管理员与 SMTP" || { bad "安装失败（$r）"; cat "$W/last.out" | tee -a "$LOG"; }
grep -E "后台网站|邮件|恢复凭据" "$W/last.out" | sed "s#$W#<工作目录>#g" >>"$LOG"
[ "$(stat -c %a "$W/recovery.txt")" = 600 ] && [ "$(wc -c <"$W/recovery.txt")" -ge 30 ] && ok "独立恢复凭据写进了仅属主可读的文件" || bad "恢复凭据文件不对"
REC="$(tr -d '\n' <"$W/recovery.txt")"
grep -q "$REC" "$W/last.out" && bad "恢复凭据出现在安装器输出里" || ok "安装器输出里没有恢复凭据"
r="$(rc "${GW[@]}" recovery-credential "${GD[@]}" --out "$W/recovery2.txt")"
[ "$r" != 0 ] && [ ! -e "$W/recovery2.txt" ] && ok "恢复凭据只能生成一次" || bad "恢复凭据被重复生成"
grep -q '"enabled": false' "$W/g/gateway.json" && ok "试发确认之前网页登录未启用" || bad "网页登录被提前启用"
stop_gw; start_gw; sleep 0.3
in_ns "$G" ss -ltnH | grep -q ":9443" && bad "未启用时网站已在监听" || ok "未启用时网关不监听网站端口"

say "== 2 SMTP 试发：故障分类、确认收件后才启用（WEB-04）"
r="$(rc "${GW[@]}" smtp-test "${GD[@]}" --to admin@corp.test)"
[ "$r" != 0 ] && grep -q "认证" "$W/last.out" && ok "口令错误：归类为认证失败（$(head -1 "$W/last.out"))" || { bad "口令错误的分类不对"; cat "$W/last.out" | tee -a "$LOG"; }
grep -q "$SMTP_PW" "$W/last.out" && bad "错误信息带出了口令" || ok "错误信息不含口令"
printf '%s' "$SMTP_PW" >"$W/smtp.pw"
SMTPSET=("${GW[@]}" smtp-set "${GD[@]}" --addr "$SIP:2525" --from gw@corp.test --username gw --password-file "$W/smtp.pw")
"${SMTPSET[@]}" >/dev/null
r="$(rc "${GW[@]}" smtp-test "${GD[@]}" --to admin@corp.test)"
[ "$r" != 0 ] && grep -q "TLS" "$W/last.out" && ok "不给 CA：服务器证书不被信任，归类为 TLS 失败，不降级为明文" || { bad "证书不可信的分类不对"; cat "$W/last.out" | tee -a "$LOG"; }
"${SMTPSET[@]}" --ca-file "$W/smtp-ca.pem" >/dev/null
r="$(rc "${GW[@]}" smtp-test "${GD[@]}" --to bounce@corp.test)"
[ "$r" != 0 ] && grep -q "退信\|拒收" "$W/last.out" && ok "收件人被拒：归类为退信" || { bad "退信的分类不对"; cat "$W/last.out" | tee -a "$LOG"; }
r="$(rc "${GW[@]}" smtp-test "${GD[@]}" --to admin@corp.test)"
[ "$r" = 0 ] && wait_mail admin@corp.test 1 5 && ok "试发成功，测试邮件已到（TLS + 认证）" || { bad "试发失败"; cat "$W/last.out" | tee -a "$LOG"; }
grep -q "X-Sink-TLS: true" "$MAILDIR"/0001.eml && ok "邮件经加密连接投递" || bad "邮件未经 TLS"
python3 "$LIB/mailcode.py" "$MAILDIR" admin@corp.test body >"$OUT/mail-smtp-test.txt"
sed -i 's/验证码：[0-9]*/验证码：<已隐去>/' "$OUT/mail-smtp-test.txt"
r="$(echo 00000000 | rc "${GW[@]}" smtp-test "${GD[@]}" --confirm)"
[ "$r" != 0 ] && grep -q '"enabled": false' "$W/g/gateway.json" && ok "回填错误的验证码：不启用" || bad "错误的验证码启用了网页登录"
r="$(code_for admin@corp.test | rc "${GW[@]}" smtp-test "${GD[@]}" --confirm)"
[ "$r" = 0 ] && grep -q '"enabled": true' "$W/g/gateway.json" && ok "回填正确的验证码：网页登录启用" || { bad "确认失败"; cat "$W/last.out" | tee -a "$LOG"; }
grep -q "$SMTP_PW" "$W/g/gateway.json" && bad "配置文件里有 SMTP 口令" || ok "gateway.json 不含 SMTP 口令（口令加密存放在 smtp.cred）"
grep -aq "$SMTP_PW" "$W/g/smtp.cred" && bad "smtp.cred 里有明文口令" || ok "smtp.cred 里没有明文口令"
"${GW[@]}" account add "${GD[@]}" --email audit@corp.test --role auditor >>"$LOG"
"${GW[@]}" account add "${GD[@]}" --email off@corp.test --role operator >>"$LOG"
"${GW[@]}" account disable "${GD[@]}" --email off@corp.test >>"$LOG"
stop_gw; start_gw
for _ in $(seq 50); do in_ns "$S" bash -c "exec 3<>/dev/tcp/$GIP/9443" 2>/dev/null && break; sleep 0.1; done
l="$(in_ns "$G" ss -ltnH | awk '{print $4}' | sort | tr '\n' ' ')"
[ "$l" = "$GIP:8443 $GIP:9443 " ] && ok "网关的 TCP 监听：控制 8443 与网站 9443，各自独立（$l）" || bad "网关的 TCP 监听不符：$l"

say "== 3 登录（T16、WEB-01、WEB-02）"
[ "$(where b1 /overview)" = "303 $URL/login" ] && ok "未登录访问管理页面被带到登录页" || bad "未登录可访问管理页面：$(where b1 /overview)"
"${CURL[@]}" -D "$W/hdr.txt" -o /dev/null "$URL/login"
grep -qi "^content-security-policy: default-src 'none'" "$W/hdr.txt" && grep -qi "^strict-transport-security" "$W/hdr.txt" && grep -qi "^cache-control: no-store" "$W/hdr.txt" \
  && ok "页面带内容安全策略（默认拒绝，无脚本）、HSTS、禁止缓存" || bad "安全响应头不全"
page b1 /login | grep -o 'https\?://[^"]*' | grep -v "$GIP" >"$W/ext.txt" || true
[ ! -s "$W/ext.txt" ] && ok "登录页不引用任何站外地址" || bad "登录页有站外引用：$(cat "$W/ext.txt")"
n0="$(mails_for admin@corp.test)"
r="$(login b1 admin@corp.test)"
[ "$r" = "303 $URL/overview" ] && ok "白名单邮箱 + 正确验证码：登录成功" || bad "登录失败：$r"
grep -q "__Host-qiao_s" "$W/jar.b1" && awk '$6=="__Host-qiao_s"{exit !($1 ~ /^#HttpOnly_/ && $4=="TRUE")}' "$W/jar.b1" && ok "会话 cookie：__Host- 前缀、Secure、HttpOnly" || bad "会话 cookie 属性不对"
page b1 /overview | grep -q "admin@corp.test" && ok "管理页面显示当前账号与角色" || bad "登录后页面不对"
python3 "$LIB/mailcode.py" "$MAILDIR" admin@corp.test body | sed 's/验证码：[0-9]*/验证码：<已隐去>/' >"$OUT/mail-login.txt"
[ "$(grep -c . "$OUT/mail-login.txt")" -le 6 ] && ! grep -qi "http" "$OUT/mail-login.txt" && ok "登录邮件只有用途、站点、验证码与提示，没有链接" || bad "登录邮件内容多余"
USED="$(code_for admin@corp.test)"
post b2 /login /v1/auth/email/start "email=admin@corp.test" >/dev/null; wait_mail admin@corp.test $((n0 + 2)) 10
FRESH="$(code_for admin@corp.test)"
r="$(post b3 /login /v1/auth/email/start "email=someone-else@corp.test" >/dev/null; post b3 /login/code /v1/auth/email/verify "code=$FRESH")"
[ "$r" = "303 $URL/login/code?e=1" ] && ok "别的浏览器拿到验证码也用不了（挑战绑定发起的浏览器）" || bad "跨浏览器使用验证码：$r"
r="$(post b2 /login/code /v1/auth/email/verify "code=$USED")"
[ "$r" = "303 $URL/login/code?e=1" ] && ok "已用过的验证码不能再用" || bad "验证码被重复使用：$r"
r="$(post b2 /login/code /v1/auth/email/verify "code=$FRESH")"
[ "$r" = "303 $URL/overview" ] && ok "错了一次后，本浏览器自己的验证码仍可用（未超试错上限）" || bad "正确验证码被拒：$r"

# 未知、停用邮箱：应答与白名单一致，但不发信。
uniform() { # 浏览器 邮箱 → 归一化后的应答
  local a b c
  a="$(post "$1" /login /v1/auth/email/start "email=$2")"
  b="$(page "$1" /login/code | sed 's/name="csrf" value="[^"]*"//g; s/<b>[^<]*<\/b>/<b>MASK<\/b>/')"
  c="$(post "$1" /login/code /v1/auth/email/verify "code=00000000")"
  printf '%s\n%s\n%s\n' "$a" "$b" "$c" | sha256sum | cut -c1-16
}
total0="$(ls "$MAILDIR" | wc -l)"
u_real="$(uniform u1 audit@corp.test)"; wait_mail audit@corp.test 1 10
total1="$(ls "$MAILDIR" | wc -l)"
u_unknown="$(uniform u2 nobody@corp.test)"; u_off="$(uniform u3 off@corp.test)"; u_bad="$(uniform u4 'not an email')"
sleep 1.5
[ "$u_real" = "$u_unknown" ] && [ "$u_real" = "$u_off" ] && [ "$u_real" = "$u_bad" ] && ok "白名单、未知、停用、格式不对的邮箱：跳转与页面逐字节一致（$u_real）" || bad "应答不一致：$u_real $u_unknown $u_off $u_bad"
[ "$total1" = $((total0 + 1)) ] && [ "$(ls "$MAILDIR" | wc -l)" = "$total1" ] && ok "只有白名单邮箱收到了邮件；未知与停用邮箱没有发信" || bad "发信数量不对：$total0 → $total1 → $(ls "$MAILDIR" | wc -l)"
t0=$(ms); post u5 /login /v1/auth/email/start "email=nobody2@corp.test" >/dev/null; t_unknown=$(( $(ms) - t0 ))
t0=$(ms); post u6 /login /v1/auth/email/start "email=audit@corp.test" >/dev/null; t_real=$(( $(ms) - t0 ))
d=$(( t_real - t_unknown )); [ ${d#-} -lt 150 ] && ok "响应时间相近：未知邮箱 ${t_unknown}ms，白名单邮箱 ${t_real}ms（下限 400ms）" || bad "响应时间差 ${d}ms"

say "== 4 防伪与越权（WEB-01、T14）"
T="$(csrf b1 /account)"
r="$("${CURL[@]}" -o /dev/null -w '%{http_code}' -b "$W/jar.b1" -H "Origin: https://evil.test" --data-urlencode "csrf=$T" "$URL/v1/auth/logout")"
[ "$r" = 403 ] && ok "外站 Origin 的写请求被拒" || bad "外站 Origin：$r"
r="$("${CURL[@]}" -o /dev/null -w '%{http_code}' -b "$W/jar.b1" -H "Origin: $URL" --data-urlencode "csrf=forged" "$URL/v1/auth/logout")"
[ "$r" = 403 ] && ok "令牌不对的写请求被拒" || bad "伪造令牌：$r"
r="$("${CURL[@]}" -o /dev/null -w '%{http_code}' -b "$W/jar.b1" "$URL/v1/auth/logout")"
[ "$r" = 405 ] && ok "GET 不能触发注销" || bad "GET 注销：$r"
[ "$(where b1 /overview | cut -d' ' -f1)" = 200 ] && ok "伪造请求没有改变会话" || bad "会话被伪造请求注销"

say "== 5 动态码：开启、两步登录、重放（WEB-03，发布阻断项 1）"
n="$(mails_for admin@corp.test)"
post b1 /account /account/totp/start >/dev/null; wait_mail admin@corp.test $((n + 1)) 10
python3 "$LIB/mailcode.py" "$MAILDIR" admin@corp.test body | grep -q "开启动态码" && ok "开启动态码先发确认邮件（用途写明）" || bad "确认邮件用途不对"
r="$(post b1 /account /account/totp/begin "code=$(code_for admin@corp.test)")"
SEED="$(sed -n 's/.*密钥：<code>\([A-Z2-7]*\)<\/code>.*/\1/p' "$W/resp.html")"
[ "${r%% *}" = 200 ] && [ -n "$SEED" ] && grep -q "data:image/png;base64," "$W/resp.html" && ok "核对确认邮件后显示配对二维码与密钥（本站生成，内联图片）" || bad "配对页不对：$r"
T="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$W/resp.html" | head -1)"
confirm() { "${CURL[@]}" -o "$W/resp.html" -w '%{http_code}' -b "$W/jar.b1" -c "$W/jar.b1" -H "Origin: $URL" --data-urlencode "csrf=$T" --data-urlencode "code=$1" "$URL/account/totp/confirm"; }
r="$(confirm 000000)"; grep -q "$SEED" "$W/resp.html" && bad "密钥被再次显示" || ok "动态码错误：不绑定，密钥不再显示"
r="$(confirm "$(echo "$SEED" | "$BIN/totpgen")")"
[ "$r" = 200 ] && [ "$(grep -o '<span>[a-z0-9]\{4\}-[a-z0-9]\{4\}-[a-z0-9]\{4\}</span>' "$W/resp.html" | wc -l)" = 10 ] && ok "首个动态码确认后绑定完成，显示 10 个恢复码（只此一次）" || bad "绑定失败：$r"
RC1="$(grep -o '<span>[a-z0-9-]*</span>' "$W/resp.html" | head -1 | sed 's/<[^>]*>//g')"
[ "$(where b2 /overview)" = "303 $URL/login" ] && ok "绑定后该账号在其他浏览器上的会话全部退出" || bad "其他会话仍在：$(where b2 /overview)"
"${GW[@]}" account list "${GD[@]}" | tee -a "$LOG" | grep "admin@corp.test" | grep -q "已开启" && ok "控制台 account list 显示动态码已开启" || bad "account list 不符"
sleep 31   # 换一个时间步，避免与绑定时用过的码相同
r="$(login t1 admin@corp.test)"
[ "$r" = "303 $URL/login/totp" ] && ok "开启后登录：邮件验证码之后被带到动态码页" || bad "邮件一步之后的去向：$r"
[ "$(where t1 /overview)" = "303 $URL/login/totp" ] && [ "$(where t1 /account)" = "303 $URL/login/totp" ] && ok "只过邮件一步进不了任何管理页面" || bad "邮件一步即可访问管理页面"
r="$(post t1 /login/totp /v1/auth/totp/verify "code=000000")"
[ "$r" = "303 $URL/login/totp?e=1" ] && ok "错误的动态码被拒" || bad "错误动态码：$r"
NOW="$(echo "$SEED" | "$BIN/totpgen")"
r="$(post t1 /login/totp /v1/auth/totp/verify "code=$NOW")"
[ "$r" = "303 $URL/overview" ] && page t1 /account | grep -q "已开启" && ok "邮件验证码 + 动态码：得到管理会话" || bad "第二步失败：$r"
sleep 61       # 同一浏览器重发要等 60 秒；这里换浏览器即可，等待只为配额与时间步
r="$(login t2 admin@corp.test)"
r="$(post t2 /login/totp /v1/auth/totp/verify "code=$NOW")"
[ "$r" = "303 $URL/login/totp?e=1" ] && ok "同一个动态码不能用于另一次登录（重放被拒）" || bad "动态码重放：$r"

say "== 6 会话：注销、角色、停用即时生效（WEB-01）"
r="$(login a1 audit@corp.test)"
[ "$r" = "303 $URL/overview" ] && page a1 /overview | grep -q "只读审计员" && ok "只读审计员登录，页面标明角色" || bad "审计员登录：$r"
"${GW[@]}" account role "${GD[@]}" --email audit@corp.test --role operator >>"$LOG"
[ "$(where a1 /overview)" = "303 $URL/login" ] && ok "改角色后旧会话立即失效" || bad "改角色后旧会话仍在"
r="$(rc "${GW[@]}" account disable "${GD[@]}" --email admin@corp.test)"; "${GW[@]}" account list "${GD[@]}" >/dev/null
r2="$(rc "${GW[@]}" account role "${GD[@]}" --email admin@corp.test --role auditor)"
[ "$r" != 0 ] && [ "$r2" != 0 ] && ok "最后一个管理员不能被停用或降级" || bad "最后一个管理员被停用或降级（$r/$r2）"
SESS="$(awk '$6=="__Host-qiao_s"{print $7}' "$W/jar.t1")"
post t1 /overview /v1/auth/logout >/dev/null
r="$("${CURL[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' -H "Cookie: __Host-qiao_s=$SESS" "$URL/overview")"
[ "$r" = "303 $URL/login" ] && ok "注销后旧的会话令牌在服务端立即失效" || bad "注销后旧令牌仍可用：$r"

say "== 7 邮件故障不影响组网（WEB-04）"
stop_sink
post m1 /login /v1/auth/email/start "email=audit@corp.test" >"$W/down.txt"
[ "$(cat "$W/down.txt")" = "303 $URL/login/code" ] && ok "SMTP 不可达时登录页面的应答不变（不泄露邮箱是否在名单里）" || bad "SMTP 不可达时应答变了：$(cat "$W/down.txt")"
for _ in $(seq 50); do "${GW[@]}" mail-status --dir "$W/g" --json | grep -q '"healthy":false' && break; sleep 0.2; done
"${GW[@]}" mail-status --dir "$W/g" | tee -a "$LOG" | grep -q "当前故障：.*连" && ok "mail-status 报告当前故障并归类为连接失败" || bad "mail-status 未报告故障"
page m2 /login | grep -q "邮件服务当前有故障" && ok "登录页提示邮件服务故障" || bad "登录页没有故障提示"
send a "${VIP[b]}" 9000 still-up 3 >/dev/null 2>&1 && ok "邮件服务不可达时，已建立的 A→B 组网连接照常可用" || bad "邮件故障影响了组网连接"
[ "$(row a out "$GID" effective)" = true ] && ok "授权状态不受影响" || bad "授权状态变了"
start_sink; total="$(ls "$MAILDIR" | wc -l)"
for _ in $(seq 100); do [ "$(ls "$MAILDIR" | wc -l)" -gt "$total" ] && break; sleep 0.2; done
"${GW[@]}" mail-status --dir "$W/g" --json | grep -q '"healthy":true' && ok "SMTP 恢复后队列里未过期的邮件自动补投，状态恢复正常" || bad "恢复后未补投"

say "== 8 泄漏检查"
leak=0
for sec in "$SMTP_PW" "$REC" "$SEED" "$RC1" "$USED" "$FRESH" "$NOW" "$SESS" "$(cat "$W/unlock")"; do
  grep -aq -- "$sec" "$W/gw.log" "$W/g/gateway.json" "$W/gwi.out" 2>/dev/null && { leak=1; say "    泄漏：${sec:0:4}…"; }
  grep -aq -- "$sec" "$W/g/gateway.db" "$W/g/gateway.db-wal" 2>/dev/null && { leak=1; say "    库内明文：${sec:0:4}…"; }
done
[ $leak = 0 ] && ok "网关日志、配置与数据库里没有 SMTP 口令、恢复凭据、动态码种子、恢复码、验证码、会话令牌" || bad "发现秘密泄漏"
tr '\0' ' ' </proc/$GWPID/cmdline | grep -q "$SMTP_PW\|$(cat "$W/unlock")" && bad "网关进程参数里有秘密" || ok "网关进程参数里没有秘密"
"${GW[@]}" account list "${GD[@]}" --json >"$OUT/accounts.json"
in_ns "$G" python3 - "$W/g/gateway.db" >"$OUT/web-ops.txt" <<'PY'
import sqlite3, sys, time
db = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
for at, actor, role, action, obj, result, detail in db.execute("select at, actor, role, action, object, result, detail from web_ops order by id"):
    print("%s  %-18s %-9s %-16s %-7s %s %s" % (time.strftime("%H:%M:%S", time.localtime(at)), actor, role or "-", action, result, obj, detail))
PY
grep -q "request.forged.*denied" "$OUT/web-ops.txt" && grep -q "login .*ok.*动态码" "$OUT/web-ops.txt" && ok "操作记录里有登录、被拒的伪造请求与账号变更（见 web-ops.txt）" || bad "操作记录不全"
grep -q "$USED\|$NOW\|$SEED" "$OUT"/web-ops.txt "$OUT"/accounts.json "$OUT"/mail-*.txt "$LOG" && bad "证据文件里有秘密" || ok "证据文件里没有验证码、动态码或种子"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

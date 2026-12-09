#!/usr/bin/env bash
# M2-A 第四批：网页账号恢复（T17、WEB-03；ADR 0021）。需要 root 与已启动的实验网（make lab-up）。
# 只用网关 G 与节点 S（收信桩与“浏览器”）；不涉及设备与隧道。全部用编译出的命令与 curl。
#
# 核对：
#   1 开启动态码，得到 10 个恢复码
#   2 更换认证器：只有邮件码、动态码错都不行；新认证器确认后旧种子与旧恢复码作废，其他会话退出，通知本人
#   3 丢了认证器：邮件码之后用恢复码进入受限恢复会话（进不了管理页面）；同一枚码两个浏览器同时提交只成功一次；
#     换绑完成后旧会话、旧恢复码作废，用过的码不能再用；通知本人
#   4 重新生成恢复码；关闭动态码——只有邮件码关不掉
#   5 更换邮箱：新旧两个地址各一码；改完后通知原地址，原地址收不到登录码
#   6 两者都丢：网关控制台凭独立恢复凭据清除动态码与会话、同时改邮箱；凭据只能用一次，用后可重新生成；留痕并通知
#   7 留痕与秘密：操作记录有中文名；库、日志、证据里没有种子、恢复码、恢复凭据、验证码；通知邮件不含任何码
#
# 发信配额（同一地址 15 分钟 5 封）记在网关内存里，重启即清零。这里为省时间在阶段之间重启网关；
# 配额本身由 internal/gateway/auth 的单元测试覆盖。动态码每个时间步只能用一次，脚本交替用当前码与下一步的码，
# 必要时等过一个时间步。
#
# 用法：test/integration/m2a/account_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/account_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
go build -o "$BIN/totpgen" ./test/tools/totpgen
source "$LIB/web.sh"

# 同一种子每个时间步只能用一次。规则：新种子的首码用当前码；之后用“下一步”的码；再用之前先 new_step。
now_code() { echo "$1" | "$BIN/totpgen"; }                 # 种子 → 当前时间步的码
next_code() { echo "$1" | "$BIN/totpgen" --next; }         # 种子 → 下一时间步的码（在允许的偏差内）
mails() { python3 "$LIB/mailcode.py" "$MAILDIR" "$1" all 2>/dev/null || true; }   # 地址 → 全部正文
notices() { mails "$1" | python3 -c 'import sys
for b in sys.stdin.read().split("\n----\n"):
    if "变更：" in b: print(b.strip()); print("----")'; }  # 地址 → 全部账号安全通知
new_step() { local s=$(( $(date +%s) / 30 )); while [ $(( $(date +%s) / 30 )) -eq "$s" ]; do sleep 0.5; done; }
seed_of() { sed -n 's/.*密钥：<code>\([A-Z2-7]*\)<\/code>.*/\1/p' "$W/resp.html"; }
codes_of() { grep -o '<span>[a-z0-9]\{4\}-[a-z0-9]\{4\}-[a-z0-9]\{4\}</span>' "$W/resp.html" | sed 's/<[^>]*>//g'; }
confirm() { # 浏览器 动态码：在刚拿到的配对页上提交新认证器的首码 → 状态码；结果页在 $W/resp.html
  local t; t="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$W/resp.html" | head -1)"
  "${CURL[@]}" -o "$W/resp.html" -w '%{http_code}' -b "$W/jar.$1" -c "$W/jar.$1" -H "Origin: $URL" --data-urlencode "csrf=$t" --data-urlencode "code=$2" "$URL/account/totp/confirm"
}
start_op() { # 浏览器 操作 [k=v…]：发出确认邮件并等它到 → 页面在 $W/resp.html
  local j="$1" op="$2" to; shift 2
  to="$(acct_of "$j")"; local n; n="$(mails_for "$to")"
  post "$j" "/account/op/$op" "/account/op/$op/start" "$@" >/dev/null
  wait_mail "$to" $((n + 1)) 10
}
acct_of() { sed -n 's/.*<div class="who"><span>\([^<]*\)<\/span>.*/\1/p' <(page "$1" /account) | head -1; }
notice_wait() { # 地址 文字：等一封含这段文字的通知
  for _ in $(seq 100); do notices "$1" >"$W/notices.txt"; grep -q "$2" "$W/notices.txt" && return 0; sleep 0.1; done; return 1
}
fresh_quota() { stop_gw; start_gw; web_wait; }
SHOTS=0
shots() { # 浏览器 路径…：无头浏览器打开这些页面（无站外请求、无脚本、400px 不横向溢出），截图放 pages/
  node -e "require('playwright')" 2>/dev/null || { note "本机没有 Playwright，跳过浏览器检查"; return 0; }
  mkdir -p "$OUT/pages"
  local j="$1" sess r; shift
  sess="$(awk '$6=="__Host-qiao_s"{print $7}' "$W/jar.$j")"
  set +e
  in_ns "$S" env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy node "$LIB/shots.js" "$URL" "$sess" "$OUT/pages" "$@" >"$W/shots.txt" 2>&1; r=$?
  set -e
  cat "$W/shots.txt" >>"$LOG"
  [ "$r" = 0 ] && [ "$(grep -c ' 200 ' "$W/shots.txt")" = $# ] && ok "无头浏览器打开 $# 个页面：只请求本站、没有脚本（截图见 pages/）" || bad "浏览器检查（$r）：$(cat "$W/shots.txt")"
  grep -q "overflow=true" "$W/shots.txt" && bad "窄窗（400px）下横向溢出：$(grep 'overflow=true' "$W/shots.txt" | cut -d' ' -f1 | tr '\n' ' ')" || ok "窄窗（400px）下这些页面没有横向溢出"
}
acct_line() { "${GW[@]}" account list "${GD[@]}" | grep "$1" || true; }

say "== 0 搭建：网关、网站、首位管理员 admin@corp.test、SMTP、独立恢复凭据"
lab_setup
web_setup
"${GW[@]}" account add "${GD[@]}" --email ops@corp.test --role operator >>"$LOG"
stop_gw; start_gw; web_wait
REC="$(tr -d '\n' <"$W/recovery.txt")"
[ -n "$REC" ] && ok "网站已启用，独立恢复凭据在仅属主可读的文件里" || bad "搭建不全"

say "== 1 开启动态码"
r="$(login b1 admin@corp.test)"
[ "$r" = "303 $URL/overview" ] && ok "admin@corp.test 用邮件验证码登录" || bad "登录：$r"
n="$(mails_for admin@corp.test)"
post b1 /account /account/totp/start >/dev/null; wait_mail admin@corp.test $((n + 1)) 10
post b1 /account /account/totp/begin "code=$(code_for admin@corp.test)" >/dev/null
SEED1="$(seed_of)"
r="$(confirm b1 "$(now_code "$SEED1")")"
mapfile -t RC1 < <(codes_of)
[ "$r" = 200 ] && [ "${#RC1[@]}" = 10 ] && ok "开启动态码：显示 10 个恢复码（只此一次）" || bad "开启失败：$r ${#RC1[@]}"
notice_wait admin@corp.test "开启了动态码" && ok "开启后给本人发了账号安全通知" || bad "没有开启通知"
has b1 /account "还有 10 个" && has b1 /account 'href="/account/op/rebind"' && ! has b1 /account "后续版本" \
  && ok "账号安全页：已开启、恢复码余量、更换认证器 / 重新生成恢复码 / 关闭动态码入口" || bad "账号安全页不对"
page b1 /account | sed 's/name="csrf" value="[^"]*"/name="csrf" value="（已隐去）"/' >"$OUT/account-page.html"

say "== 2 更换认证器（T17）"
r="$(login b2 admin@corp.test)"
r="$(post b2 /login/totp /v1/auth/totp/verify "code=$(next_code "$SEED1")")"
[ "$r" = "303 $URL/overview" ] && ok "另一个浏览器 b2 用邮件码 + 动态码登录" || bad "b2 登录：$r"
start_op b1 rebind
python3 "$LIB/mailcode.py" "$MAILDIR" admin@corp.test body | grep -q "用途：更换认证器" && ok "确认邮件写明用途“更换认证器”" || bad "确认邮件的用途不对"
shots b1 /account /account/op/rebind /account/op/codes /account/op/disable /account/op/email
MAIL="$(code_for admin@corp.test)"
post b1 /account/op/rebind /account/op/rebind/confirm "code=$MAIL" >/dev/null
grep -q "不正确" "$W/resp.html" && [ -z "$(seed_of)" ] && ok "只有邮件验证码：不给新的配对资料" || bad "只凭邮件码就开始了换绑"
post b1 /account/op/rebind /account/op/rebind/confirm "code=$MAIL" "totp=000000" >/dev/null
grep -q "不正确" "$W/resp.html" && [ -z "$(seed_of)" ] && ok "动态码错误：不给新的配对资料" || bad "动态码错误也开始了换绑"
new_step
post b1 /account/op/rebind /account/op/rebind/confirm "code=$MAIL" "totp=$(next_code "$SEED1")" >/dev/null
SEED2="$(seed_of)"
[ -n "$SEED2" ] && [ "$SEED2" != "$SEED1" ] && ok "邮件码 + 当前动态码：显示新认证器的二维码与密钥" || bad "没有到配对页"
[ "$(where b2 /overview)" = "200 " ] && ok "新认证器确认之前，其他会话照常（旧认证器仍有效）" || bad "确认前其他会话就被作废"
r="$(confirm b1 "$(now_code "$SEED2")")"
mapfile -t RC2 < <(codes_of)
[ "$r" = 200 ] && grep -q "认证器已更换" "$W/resp.html" && [ "${#RC2[@]}" = 10 ] && ok "新认证器首码确认：换绑完成，显示 10 个新恢复码" || bad "换绑确认：$r"
[ "$(where b1 /overview)" = "200 " ] && ok "当前浏览器换发了会话令牌，继续可用" || bad "当前浏览器被登出：$(where b1 /overview)"
[ "$(where b2 /overview)" = "303 $URL/login" ] && ok "其他浏览器的会话已退出" || bad "其他会话仍在：$(where b2 /overview)"
notice_wait admin@corp.test "更换了认证器" && ok "通知本人：更换了认证器" || bad "没有换绑通知"
r="$(login b3 admin@corp.test)"
r="$(post b3 /login/totp /v1/auth/totp/verify "code=$(next_code "$SEED1")")"
[ "$r" = "303 $URL/login/totp?e=1" ] && ok "旧认证器的动态码不再被接受" || bad "旧种子仍能登录：$r"
r="$(post b3 /login/recover /v1/auth/recover "code=${RC1[0]}")"
[ "$r" = "303 $URL/login/recover?e=1" ] && ok "换绑前的旧恢复码不再被接受" || bad "旧恢复码仍能用：$r"
r="$(post b3 /login/totp /v1/auth/totp/verify "code=$(next_code "$SEED2")")"
[ "$r" = "303 $URL/overview" ] && ok "新认证器的动态码可以登录" || bad "新种子登录：$r"

say "== 3 丢了认证器：用恢复码（WEB-03、T17）"
fresh_quota
r="$(login c1 admin@corp.test)"; r2="$(login c2 admin@corp.test)"
[ "$r" = "303 $URL/login/totp" ] && [ "$r2" = "303 $URL/login/totp" ] && ok "两个浏览器 c1、c2 都过了邮件码，停在动态码页" || bad "登录：$r / $r2"
has c1 /login/totp 'href="/login/recover"' && ok "动态码页有“用恢复码”入口" || bad "没有恢复码入口"
tc1="$(csrf c1 /login/recover)"; tc2="$(csrf c2 /login/recover)"
sub() { "${CURL[@]}" -o "$W/race.$1.html" -w '%{http_code} %{redirect_url}' -b "$W/jar.$1" -c "$W/jar.$1" -H "Origin: $URL" --data-urlencode "csrf=$2" --data-urlencode "code=${RC2[0]}" "$URL/v1/auth/recover"; }
sub c1 "$tc1" >"$W/race.c1" & p1=$!
sub c2 "$tc2" >"$W/race.c2" & p2=$!
wait "$p1" "$p2" || true
wins="$(grep -l '^200' "$W/race.c1" "$W/race.c2" | wc -l)"
[ "$wins" = 1 ] && ok "同一枚恢复码两个浏览器同时提交：只成功一次（$(cat "$W/race.c1") / $(cat "$W/race.c2")）" || bad "同时提交成功了 $wins 次"
W1=c1; grep -q '^200' "$W/race.c1" || W1=c2
cp "$W/race.$W1.html" "$W/resp.html"; cp "$W/resp.html" "$W/setup3.html"   # 下面的 post 会改写 resp.html
SEED3="$(seed_of)"
[ -n "$SEED3" ] && ok "恢复码通过：直接显示新认证器的配对资料" || bad "恢复码通过后没有配对页"
notice_wait admin@corp.test "用了一枚恢复码" && ok "通知本人：用了一枚恢复码（附剩余枚数）" || bad "没有用恢复码的通知"
[ "$(where $W1 /overview)" = "303 $URL/login/recover" ] && [ "$(where $W1 /account)" = "303 $URL/login/recover" ] && [ "$(where $W1 /account/op/disable)" = "303 $URL/login/recover" ] \
  && ok "受限恢复会话进不了任何管理页面，也到不了账号安全操作" || bad "受限恢复会话能访问管理页面"
r="$(post $W1 /login/recover /account/op/disable/start)"
[ "$r" = "303 $URL/login/recover" ] && ok "受限恢复会话不能发起关闭动态码" || bad "受限恢复会话发起了操作：$r"
[ "$(where b1 /overview)" = "200 " ] && ok "换绑完成之前，原有会话照常" || bad "进入恢复时就作废了原有会话"
cp "$W/setup3.html" "$W/resp.html"
r="$(confirm $W1 "$(now_code "$SEED3")")"
mapfile -t RC3 < <(codes_of)
[ "$r" = 200 ] && grep -q "认证器已更换" "$W/resp.html" && [ "${#RC3[@]}" = 10 ] && ok "在恢复会话里确认新认证器：得到管理会话与 10 个新恢复码" || bad "恢复中确认：$r"
[ "$(where $W1 /overview)" = "200 " ] && ok "恢复完成后是管理会话" || bad "恢复后访问总览：$(where $W1 /overview)"
[ "$(where b1 /overview)" = "303 $URL/login" ] && [ "$(where b3 /overview)" = "303 $URL/login" ] && ok "恢复完成后，原有会话全部退出" || bad "原有会话仍在"
notice_wait admin@corp.test "用恢复码更换了认证器" && ok "通知本人：用恢复码更换了认证器" || bad "没有恢复完成的通知"
r="$(login c3 admin@corp.test)"
shots c3 /login/totp /login/recover
r="$(post c3 /login/recover /v1/auth/recover "code=${RC2[0]}")"
r2="$(post c3 /login/recover /v1/auth/recover "code=${RC2[1]}")"
[ "$r" = "303 $URL/login/recover?e=1" ] && [ "$r2" = "303 $URL/login/recover?e=1" ] && ok "用过的恢复码、换绑前没用过的恢复码都不能再用" || bad "旧恢复码：$r / $r2"
r="$(post c3 /login/totp /v1/auth/totp/verify "code=$(now_code "$SEED2")")"
[ "$r" = "303 $URL/login/totp?e=1" ] && ok "丢失的那个认证器（换绑前的种子）不再被接受" || bad "旧种子：$r"

say "== 4 重新生成恢复码；关闭动态码（T17）"
start_op $W1 codes
post $W1 /account/op/codes /account/op/codes/confirm "code=$(code_for admin@corp.test)" "totp=$(next_code "$SEED3")" >/dev/null
mapfile -t RC4 < <(codes_of)
grep -q "恢复码已重新生成" "$W/resp.html" && [ "${#RC4[@]}" = 10 ] && ok "邮件码 + 动态码：重新生成 10 个恢复码" || bad "重新生成恢复码失败"
notice_wait admin@corp.test "重新生成了恢复码" && ok "通知本人：重新生成了恢复码" || bad "没有通知"
fresh_quota
start_op $W1 disable
MAIL="$(code_for admin@corp.test)"
post $W1 /account/op/disable /account/op/disable/confirm "code=$MAIL" >/dev/null
grep -q "不正确" "$W/resp.html" && acct_line admin@corp.test | grep -q "已开启" && ok "只有邮件验证码：关不掉已开启的动态码" || bad "只凭邮件码就关掉了"
post $W1 /account/op/disable /account/op/disable/confirm "code=$MAIL" "totp=${RC4[0]}" >/dev/null
grep -q "不正确" "$W/resp.html" && acct_line admin@corp.test | grep -q "已开启" && ok "恢复码不能代替当前动态码去关闭" || bad "恢复码代替动态码关掉了"
new_step
post $W1 /account/op/disable /account/op/disable/confirm "code=$MAIL" "totp=$(next_code "$SEED3")" >/dev/null
grep -q "动态码已关闭" "$W/resp.html" && acct_line admin@corp.test | grep -q "未开启" && ok "邮件码 + 当前动态码：关闭；控制台 account list 显示未开启" || bad "关闭失败"
notice_wait admin@corp.test "关闭了动态码" && ok "通知本人：关闭了动态码" || bad "没有关闭通知"
[ "$(where $W1 /overview)" = "200 " ] && ok "关闭后当前浏览器换发令牌，继续可用" || bad "关闭后被登出"

say "== 5 更换登录邮箱（WEB-03）"
fresh_quota
nb="$(mails_for boss@corp.test)"; na="$(mails_for admin@corp.test)"
post $W1 /account/op/email /account/op/email/start "email=boss@corp.test" >/dev/null
wait_mail boss@corp.test $((nb + 1)) 10 && wait_mail admin@corp.test $((na + 1)) 10 && ok "原地址与新地址各收到一封确认邮件" || bad "确认邮件没到齐"
grep -q "新地址收到的验证码" "$W/resp.html" && ok "页面要求两个码" || bad "页面不对"
OLDC="$(code_for admin@corp.test)"; NEWC="$(code_for boss@corp.test)"
post $W1 /account/op/email /account/op/email/confirm "email=boss@corp.test" "code=$OLDC" >/dev/null
grep -q "不正确" "$W/resp.html" && ok "只有原地址的码：不改" || bad "只凭原地址的码就改了"
post $W1 /account/op/email /account/op/email/confirm "email=boss@corp.test" "code=$OLDC" "code_new=$NEWC" >/dev/null
grep -q "登录邮箱已改为 boss@corp.test" "$W/resp.html" && acct_line boss@corp.test | grep -q "管理员" && ok "两个码都对：登录邮箱改为 boss@corp.test，角色不变" || bad "更换邮箱失败"
notice_wait admin@corp.test "登录邮箱已改为" && ok "通知原地址：登录邮箱已改（新地址打了掩码）" || bad "原地址没收到通知"
na="$(mails_for admin@corp.test)"
post z1 /login /v1/auth/email/start "email=admin@corp.test" >/dev/null; sleep 2
[ "$(mails_for admin@corp.test)" = "$na" ] && ok "之后原地址收不到登录码（页面照常显示“已发出”）" || bad "原地址还能收到登录码"
r="$(login z2 boss@corp.test)"
[ "$r" = "303 $URL/overview" ] && ok "新地址可以登录" || bad "新地址登录：$r"

say "== 6 两者都丢：控制台与独立恢复凭据（WEB-03）"
r="$(login o1 ops@corp.test)"
n="$(mails_for ops@corp.test)"
post o1 /account /account/totp/start >/dev/null; wait_mail ops@corp.test $((n + 1)) 10
post o1 /account /account/totp/begin "code=$(code_for ops@corp.test)" >/dev/null
SEED5="$(seed_of)"
r="$(confirm o1 "$(now_code "$SEED5")")"
mapfile -t RC5 < <(codes_of)
[ "$r" = 200 ] && ok "ops@corp.test 开启动态码" || bad "ops 开启：$r"
notice_wait ops@corp.test "开启了动态码" || true
r="$(login o2 ops@corp.test)"
[ "$r" = "303 $URL/login/totp" ] && [ "$(where o2 /overview)" = "303 $URL/login/totp" ] && ok "只有邮箱访问权：停在动态码页，进不了管理页面" || bad "只凭邮件进去了：$r"
printf 'not-the-credential\n' >"$W/wrong.cred"; chmod 600 "$W/wrong.cred"
r="$(rc "${GW[@]}" account recover "${GD[@]}" --email ops@corp.test --credential-file "$W/wrong.cred")"
[ "$r" != 0 ] && acct_line ops@corp.test | grep -q "已开启" && ok "错误的恢复凭据被拒，账号不变（$(head -1 "$W/last.out")）" || bad "错误凭据：$r"
r="$(rc "${GW[@]}" account recover "${GD[@]}" --email ops@corp.test --credential-file "$W/recovery.txt" --new-email ops2@corp.test)"
sed "s#$W#<工作目录>#g" "$W/last.out" >>"$LOG"
[ "$r" = 0 ] && acct_line ops2@corp.test | grep -q "未开启" && [ -z "$(acct_line ops@corp.test)" ] && ok "凭独立恢复凭据：清除动态码、改登录邮箱为 ops2@corp.test" || bad "控制台恢复：$r"
grep -q "重新生成" "$W/last.out" && ok "输出提示凭据已用掉、须重新生成" || bad "没有重新生成的提示"
[ "$(where o1 /overview)" = "303 $URL/login" ] && ok "该账号的全部会话已退出" || bad "会话仍在"
notice_wait ops@corp.test "独立恢复凭据" && notice_wait ops2@corp.test "独立恢复凭据" && ok "原地址与新地址都收到通知" || bad "没有通知"
r="$(rc "${GW[@]}" account recover "${GD[@]}" --email ops2@corp.test --credential-file "$W/recovery.txt")"
[ "$r" != 0 ] && ok "同一份恢复凭据不能用第二次" || bad "恢复凭据用了两次"
r="$(rc "${GW[@]}" recovery-credential "${GD[@]}" --out "$W/recovery2.txt")"
[ "$r" = 0 ] && [ "$(stat -c %a "$W/recovery2.txt")" = 600 ] && ok "用掉之后可以重新生成一份（仅属主可读的新文件）" || bad "重新生成：$r"
r="$(login o3 ops2@corp.test)"
[ "$r" = "303 $URL/overview" ] && ok "恢复后用新邮箱 + 邮件验证码登录（应再开启动态码）" || bad "恢复后登录：$r"
notices ops2@corp.test >"$OUT/account-mail-notice.txt"

say "== 7 留痕与秘密"
has z2 /audit "控制台恢复账号" && has z2 /audit "用恢复码更换认证器" && has z2 /audit "登录（恢复码）" && has z2 /audit "关闭动态码" && has z2 /audit "更换登录邮箱" && has z2 /audit "更换认证器" \
  && ok "操作记录页有这些操作的中文名：更换认证器、登录（恢复码）、用恢复码更换认证器、关闭动态码、更换登录邮箱、控制台恢复账号" || bad "操作记录不全"
has z2 /audit "生成独立恢复凭据" && ok "重新生成独立恢复凭据也留了痕" || bad "生成恢复凭据没有留痕"
for a in admin@corp.test boss@corp.test ops@corp.test ops2@corp.test; do notices "$a"; done >"$W/all-notices.txt"
printf '%s\n' "${RC1[@]}" "${RC2[@]}" "${RC3[@]}" "${RC4[@]}" "${RC5[@]}" | grep -v '^$' >"$W/rc.txt" || true  # 空行当模式会匹配一切
[ -s "$W/all-notices.txt" ] && ! grep -q "验证码：[0-9]" "$W/all-notices.txt" && ! grep -qFf "$W/rc.txt" "$W/all-notices.txt" \
  && ok "通知邮件（$(grep -c '^----$' "$W/all-notices.txt") 封）不含任何验证码或恢复码" || bad "通知邮件里有码"
: >"$W/codes.txt"
for f in "$MAILDIR"/*.eml; do python3 -c 'import email,sys,re
m=email.message_from_bytes(open(sys.argv[1],"rb").read())
b=m.get_payload(decode=True).decode("utf-8")
for c in re.findall(r"验证码：(\d+)", b): print(c)' "$f"; done >>"$W/codes.txt"
printf '%s\n' "$SEED1" "$SEED2" "$SEED3" "$SEED5" "${RC1[@]}" "${RC2[@]}" "${RC3[@]}" "${RC4[@]}" "${RC5[@]}" "$REC" "$(tr -d '\n' <"$W/recovery2.txt")" >>"$W/secrets.txt"
sort -u "$W/codes.txt" >>"$W/secrets.txt"
leak="$(python3 - "$W/secrets.txt" "$W/g" "$W/gw.log" "$OUT" <<'PY'
import os, sys
secs = [s.strip() for s in open(sys.argv[1]) if len(s.strip()) >= 6]
hits = []
for root in sys.argv[2:]:
    paths = [root] if os.path.isfile(root) else [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
    for p in paths:
        try: data = open(p, "rb").read()
        except OSError: continue
        for s in secs:
            if s.encode() in data: hits.append(p)
print(len(secs), " ".join(sorted(set(hits))))
PY
)"
[ -z "${leak#* }" ] && ok "网关目录（库及其日志文件）、网关日志、证据目录里没有种子、恢复码、恢复凭据与验证码（查了 ${leak%% *} 项）" || bad "有秘密落盘：${leak#* }"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

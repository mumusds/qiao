# 后台网站实验的公共部分：收信桩、带 cookie 的“浏览器”、登录。须在 lab.sh 之后 source。
go build -o "$BIN/smtpsink" ./test/tools/smtpsink
SIP="$(lab_ip s)"
URL="https://$GIP:9443"
MAILDIR="$W/mail"
GW=(in_ns "$G" "$BIN/qiao-gateway")
GD=(--dir "$W/g" --unlock-file "$W/unlock")
SMTP_PW="lab-smtp-$(head -c 9 /dev/urandom | base64 | tr -d '/+=')"

start_sink() { # [附加选项，如 --delay 5s]
  ip netns exec "$S" "$BIN/smtpsink" --tls "$SIP" --ca-out "$W/smtp-ca.pem" --require-tls --auth "gw:$SMTP_PW" --reject-rcpt bounce "$@" "$SIP:2525" "$MAILDIR" >"$W/sink.out" 2>&1 &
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
# has：页面里是否有这段文字。先整页存下再查：grep -q 提前退出会让上游 curl 收到 SIGPIPE，在 pipefail 下整条管道算失败。
has() { page "$1" "$2" >"$W/has.html"; grep -q "$3" "$W/has.html"; }   # 浏览器 路径 正则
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

# web_setup：配置网站、首位管理员（admin@corp.test）与 SMTP，试发并确认后启用，重启网关。
# 各步的细节检查在 m1d/web_lab.sh；这里只求搭好。
web_setup() {
  start_sink
  printf '%s' "$SMTP_PW" >"$W/smtp.pw"; chmod 600 "$W/smtp.pw"
  "${GWI[@]}" --web-listen "$GIP:9443" --web-url "$URL" --site-name "实验网" --admin-email admin@corp.test \
    --smtp-addr "$SIP:2525" --smtp-from gw@corp.test --smtp-username gw --smtp-password-file "$W/smtp.pw" --smtp-ca-file "$W/smtp-ca.pem" --recovery-out "$W/recovery.txt" >"$W/gwi-web.out"
  "${GW[@]}" smtp-test "${GD[@]}" --to admin@corp.test >/dev/null
  wait_mail admin@corp.test 1 10
  code_for admin@corp.test | "${GW[@]}" smtp-test "${GD[@]}" --confirm >/dev/null
}
web_wait() { for _ in $(seq 50); do in_ns "$S" bash -c "exec 3<>/dev/tcp/$GIP/9443" 2>/dev/null && break; sleep 0.1; done; }

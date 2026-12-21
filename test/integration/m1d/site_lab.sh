#!/usr/bin/env bash
# M1-D：后台网站的页面、策略草稿与成员目录。需要 root 与已启动的实验网（make lab-up）。
#
# 覆盖：GW-03 / X03（两人同时提交草稿只有一份被接受并看到差异；qiao-admin 核对差异后签署；
# 一台离线、一台应用失败、一台正常时页面分别显示已发布 / 已送达 / 已生效）、WEB-04 / T14（只读角色
# 改策略被拒并留痕）、T19 的显示部分（名称、组网地址、身份指纹与证书指纹）、ADR 0008 / X05（成员目录与
# 开关、在线状态不写“离线”）、GW-01（入网接口按来源限速）、规格 5.3（页面无站外请求、无脚本）。
# 登录与邮件的细节在 web_lab.sh。
#
# 用法：test/integration/m1d/site_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M1-D/lab}"
mkdir -p "$OUT"
LOG="$OUT/site_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
source "$LIB/web.sh"

STALE=8   # presence.stale_after（秒）：实验里同步间隔 3 秒，取略小于 3 倍以缩短等待
ctld() { in_ns "$C" "$BIN/qiaoctl" "$1" --dir "$W/d" --socket "$SOCKS/d.sock" "${@:2}"; }
# cell：页面 表格里设备名所在行的第 N 个单元格（去标签）。
cell() { python3 -c 'import re,sys,html
page=sys.stdin.read()
for row in re.findall(r"<tr>(.*?)</tr>", page, re.S):
    if "<b>%s</b>" % sys.argv[1] in row:
        tds=re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
        print(html.unescape(re.sub(r"\s+"," ",re.sub(r"<[^>]+>"," ",tds[int(sys.argv[2])]))).strip()); break' "$1" "$2"; }
state() { page adm /policy | cell "node-$1" 3; }            # 节点 → “已生效”一列
wait_state() { for _ in $(seq $(( $3 * 5 ))); do state "$1" | grep -q "$2" && return 0; sleep 0.2; done; return 1; }  # 节点 期望 最长秒
peers() { ctl "$1" peers --json | python3 -c 'import json,sys
print(" ".join(sorted("%s/%s/%s/%s" % (p.get("name","?"), "有规则" if p["related"] else "仅目录", p.get("online","-"), p["fingerprint"][:8]) for p in json.load(sys.stdin)["peers"])))'; }
start_b() { QIAOD_ARGS+=(--drill-fail-file "$W/b-broken"); start_qiaod b; unset "QIAOD_ARGS[-1]" "QIAOD_ARGS[-1]"; }  # B 带演练开关：文件存在时规则下发按失败处理
gwconf() { python3 - "$W/g/gateway.json" "$@" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p))
for kv in sys.argv[2:]:
    k, v = kv.split("=", 1); a, b = k.split(".")
    d.setdefault(a, {})[b] = json.loads(v)
json.dump(d, open(p, "w"), ensure_ascii=False, indent=2)
PY
}

say "== 0 搭建：建网、三台设备、策略版本 1、网站与三个角色的账号"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_b; start_qiaod c
start_signer
cat >"$W/policy.json" <<JSON
{"rules":[{"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9000,"max":"8h"}]}
JSON
publish "$W/policy.json"
web_setup
gwconf "presence.stale_after=\"${STALE}s\""
"${GW[@]}" account add "${GD[@]}" --email op@corp.test --role operator >>"$LOG"
"${GW[@]}" account add "${GD[@]}" --email ro@corp.test --role auditor >>"$LOG"
stop_gw; start_gw; web_wait
r1="$(login adm admin@corp.test)"; r2="$(login op op@corp.test)"; r3="$(login ro ro@corp.test)"
[ "$r1$r2$r3" = "303 $URL/overview303 $URL/overview303 $URL/overview" ] && ok "管理员、受限操作者、只读审计员分别登录" || bad "登录：$r1 / $r2 / $r3"
for n in a b c; do wait_state "$n" "已生效" 30 || true; done
V1="$(in_ns "$G" "$BIN/qiao-gateway" policy-status --dir "$W/g" --json | jget 0.published)"; V2=$((V1 + 1))
note "当前发布的策略是版本 $V1（入网与发布都会推进版本）"

say "== 1 设备页：名称、地址、两种指纹、在线状态、入网申请只读（T19、GW-01）"
FPA="$(ctl a status --json | jget fingerprint)"
page adm /devices >"$W/devices.html"
grep -q "<b>node-a</b>" "$W/devices.html" && grep -q "${VIP[a]}" "$W/devices.html" && grep -q "$FPA" "$W/devices.html" && ok "设备页显示名称、组网地址与完整身份指纹（与设备本机 qiaoctl status 的指纹一致）" || bad "设备页缺内容"
cf="$(cell node-a 3 <"$W/devices.html")"
[ -n "$cf" ] && [ "$cf" != "$FPA" ] && ok "证书指纹单列显示，与身份指纹不同" || bad "证书指纹：$cf"
cell node-a 5 <"$W/devices.html" | grep -q "近期在线" && ok "在线状态“近期在线”，并标明是网关记录（$(cell node-a 5 <"$W/devices.html")）" || bad "在线状态：$(cell node-a 5 <"$W/devices.html")"
page adm "/devices?q=node-b" >"$W/q.html"
grep -q "<b>node-b</b>" "$W/q.html" && ! grep -q "<b>node-a</b>" "$W/q.html" && ok "按名称查找" || bad "按名称查找"
has adm "/devices?q=${VIP[c]}" "<b>node-c</b>" && ok "按组网地址查找" || bad "按地址查找"
page adm "/devices?q=${FPA:0:10}" >"$W/q.html"
grep -q "<b>node-a</b>" "$W/q.html" && ! grep -q "<b>node-b</b>" "$W/q.html" && ok "按指纹开头查找" || bad "按指纹查找"
in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/d.invite" >/dev/null
r="$(rc in_ns "$C" "$BIN/qiao-install" client --dir "$W/d" --unlock-file "$W/unlock" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$W/d.invite" --name "node-d")"
FPD="$( (ctld status --json || true) | jget fingerprint)"
page adm /devices >"$W/devices.html"
[ "$r" = 3 ] && grep -q "<b>node-d</b>" "$W/devices.html" && grep -q "$FPD" "$W/devices.html" && grep -q "网站不能批准入网" "$W/devices.html" && ok "待审批的入网申请只读展示（名称、候选地址、完整指纹），并写明批准在 qiao-admin" || bad "入网申请展示（$r）"
grep -q 'action="/devices\|approve' "$W/devices.html" && ! grep -q "qiao-admin approve" "$W/devices.html" && bad "设备页有批准入口" || ok "设备页没有任何批准或修改入口"
page adm /overview >"$W/overview.html"
grep -q "待审批的入网申请</span><b>1</b>" "$W/overview.html" && ok "总览显示 1 条待审批入网申请" || bad "总览的待审批数"

say "== 2 三态：初始全部生效（GW-03）"
for n in a b c; do s="$(state "$n")"; echo "$s" | grep -q "已生效" && ok "node-$n：$s" || bad "node-$n：$s"; done
page adm /policy >"$W/policy1.html"
grep -q "node-a.*node-b\|tcp/9000" "$W/policy1.html" && grep -q "最长 8 小时" "$W/policy1.html" && ok "策略页显示当前版本的规则与上限时长" || bad "策略页规则"

say "== 3 草稿：并发提交、差异、签署、三态（X03、WEB-04、T14）"
stop_qiaod c; touch "$W/b-broken"
wait_state b "应用失败" 30 && note "C 已停止（离线）；B 的规则下发被注入失败，B 已对版本 $V1 签名上报未应用" || bad "注入失败后 B 未上报：$(state b)"
D1='{"rules":[{"src":"node-a","dst":"node-b","proto":"tcp","port":9000,"max":"8h"},{"src":"node-a","dst":"node-b","proto":"tcp","port":9001,"max":"1h"}]}'
D2='{"rules":[{"src":"node-a","dst":"node-b","proto":"tcp","port":9000,"max":"8h"},{"src":"node-b","dst":"node-a","proto":"udp","port":5353}]}'   # 两份草稿都不涉及 C：谁先到都不改变 C 与别人的关系
page adm /policy >"$W/p-adm.html"; page op /policy >"$W/p-op.html"
H1="$(sed -n 's/.*name="head" value="\([^"]*\)".*/\1/p' "$W/p-adm.html" | head -1)"; H2="$(sed -n 's/.*name="head" value="\([^"]*\)".*/\1/p' "$W/p-op.html" | head -1)"
[ "$H1" = "$V1:0" ] && [ "$H2" = "$V1:0" ] && ok "两人打开页面时看到的是同一状态（版本 $V1，没有待处理草稿）" || bad "页面状态：$H1 / $H2"
sub() { # 浏览器 页面文件 状态 正文 说明 → “状态码 去向”，应答在 $W/resp.<浏览器>.html
  local t; t="$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' "$2" | head -1)"
  "${CURL[@]}" -o "$W/resp.$1.html" -w '%{http_code} %{redirect_url}' -b "$W/jar.$1" -H "Origin: $URL" --data-urlencode "csrf=$t" --data-urlencode "head=$3" --data-urlencode "body=$4" --data-urlencode "note=$5" "$URL/policy/drafts"
}
sub adm "$W/p-adm.html" "$H1" "$D1" "开发机要用 9001" >"$W/r.adm" & p1=$!
sub op "$W/p-op.html" "$H2" "$D2" "B 要向 A 发 5353" >"$W/r.op" & p2=$!
wait $p1 $p2
ra="$(cat "$W/r.adm")"; ro_="$(cat "$W/r.op")"
if [ "${ra%% *}" = 303 ] && [ "${ro_%% *}" = 409 ]; then WIN=adm; LOSE=op; LBODY="$D2"; elif [ "${ra%% *}" = 409 ] && [ "${ro_%% *}" = 303 ]; then WIN=op; LOSE=adm; LBODY="$D1"; else WIN=""; fi
[ -n "$WIN" ] && ok "同时提交：一份被接受（$WIN），另一份得到 409（$LOSE）" || bad "并发提交的结果：$ra / $ro_"
grep -q "没有保存" "$W/resp.$LOSE.html" && grep -q "^- \|^+ " "$W/resp.$LOSE.html" && ok "被拒的一方看到对方是谁以及两份内容的差异" || bad "冲突页没有差异"
python3 -c 'import re,sys,html
m=re.search(r"<pre class=\"diff\">(.*?)</pre>", open(sys.argv[1]).read(), re.S); print(html.unescape(m.group(1)).strip())' "$W/resp.$LOSE.html" | tee "$OUT/draft-conflict.txt" >>"$LOG"
H3="$(sed -n 's/.*name="head" value="\([^"]*\)".*/\1/p' "$W/resp.$LOSE.html" | head -1)"
grep -q "9001\|5353" "$W/resp.$LOSE.html" && [ "$H3" = "$V1:1" ] && ok "冲突页保留了提交者的内容，并把基线换成最新状态（$H3）" || bad "冲突页的表单：$H3"
"${ADM[@]}" policy drafts "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --json >"$W/drafts.json"
[ "$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["drafts"]))' "$W/drafts.json")" = 1 ] && ok "网关上只保存了一份草稿" || bad "草稿数不对"
r="$(sub "$LOSE" "$W/resp.$LOSE.html" "$H3" "$LBODY" "看过草稿 1 后仍然需要")"
[ "$r" = "303 $URL/policy?submitted=2" ] && ok "看过差异后基于新状态重新提交：成为草稿 2" || bad "重新提交：$r"
r="$(post ro /account /policy/drafts "head=$V1:2" "body=$D1")"
[ "${r%% *}" = 403 ] && ok "只读审计员提交草稿被拒（403）" || bad "只读审计员提交草稿：$r"
r="$(post ro /account /policy/drafts/1/withdraw)"
[ "${r%% *}" = 403 ] && ok "只读审计员撤回草稿被拒（403）" || bad "只读审计员撤回：$r"
[ "$(where ro /accounts | cut -d' ' -f1)" = 403 ] && [ "$(where op /accounts | cut -d' ' -f1)" = 403 ] && [ "$(where adm /accounts | cut -d' ' -f1)" = 200 ] && ok "账号管理只有管理员能进" || bad "账号管理的角色限制"
state a | grep -q "已生效" || bad "提交草稿改变了 node-a 的状态"
for _ in 1 2 3; do page adm /policy >"$W/p-now.html" && [ -s "$W/p-now.html" ] && break; sleep 0.5; done
grep -q "当前发布的策略：版本 $V1<" "$W/p-now.html" && ! grep -q "tcp/9001</td>\|udp/5353</td>" "$W/p-now.html" && ok "草稿不改变已发布的策略：仍是版本 $V1，规则未变" || bad "草稿影响了已发布策略"

"${ADM[@]}" policy drafts "${AF[@]}" --bootstrap "$W/g/bootstrap.json" | tee -a "$LOG" | grep -q "待处理" && ok "qiao-admin policy drafts 列出待签署的草稿" || bad "policy drafts"
"${ADM[@]}" policy show "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id 1 | tee "$OUT/draft-show.txt" >>"$LOG"
grep -q "^ *+ node-[ab] → node-[ab]  " "$OUT/draft-show.txt" && ok "qiao-admin policy show 显示草稿与已发布策略的差异" || bad "policy show 无差异"
r="$(rc "${ADM[@]}" policy sign "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id 1 </dev/null)"
[ "$r" != 0 ] && ok "非交互签署不带 --yes 被拒（$(tail -1 "$W/last.out")）" || bad "非交互签署未要求确认"
r="$(rc "${ADM[@]}" policy sign "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id 1 --yes)"
[ "$r" = 0 ] && ok "qiao-admin policy sign --id 1：签署并发布为版本 $V2" || { bad "签署失败（$r）"; cat "$W/last.out" | tee -a "$LOG"; }
cat "$W/last.out" >>"$LOG"
r="$(rc "${ADM[@]}" policy sign "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id 2 --yes)"
[ "$r" != 0 ] && ok "草稿 2 的基线已不是当前版本：拒绝签署（$(tail -1 "$W/last.out")）" || bad "过时的草稿被签署"
for _ in $(seq 50); do has adm /policy/drafts/2 "不能再签署" && break; sleep 0.2; done   # 状态签名器为新版本出证明后，网关才把它算作已发布
has adm /policy/drafts/2 "不能再签署" && ok "网站把草稿 2 标为已过时" || bad "网站未标过时"
r="$(rc "${ADM[@]}" policy reject "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id 2 --reason "基线已变，请重提")"
[ "$r" = 0 ] && has adm /policy "基线已变，请重提" && ok "qiao-admin policy reject 的原因显示在网站上" || bad "拒绝草稿（$r）"

wait_state a "已生效" 30 && state a | grep -q "版本 $V2" && ok "node-a（正常）：$(state a)" || bad "node-a：$(state a)"
wait_state b "应用失败" 30 && state b | grep -q "版本 $V2" && ok "node-b（规则下发失败）：$(state b)" || bad "node-b：$(state b)"
state b | grep -q "设备报告的原因" && ok "失败原因取自设备签名的确认，原样显示" || bad "没有失败原因"
sc="$(state c)"; dc="$(page adm /policy | cell node-c 2)"
echo "$sc" | grep -q "未送达" && echo "$dc" | grep -q "版本 $V1.*不是当前版本" && ok "node-c（离线）：已送达一列停在“$dc”，状态“$sc”" || bad "node-c：$dc / $sc"
has adm /policy "当前发布的策略：版本 $V2<" && ok "三态分列：已发布=版本 $V2；已送达=网关记录；已生效=设备签名确认" || bad "已发布版本"
in_ns "$G" "$BIN/qiao-gateway" policy-status --dir "$W/g" | tee -a "$LOG" >/dev/null
sleep $((STALE + 1))
page adm /devices >"$W/devices.html"
cell node-c 5 <"$W/devices.html" | grep -q "状态陈旧" && ! grep -q "离线" "$W/devices.html" && ok "C 停止 ${STALE} 秒后显示“状态陈旧”（$(cell node-c 5 <"$W/devices.html")），页面不出现“离线”" || bad "C 的在线状态：$(cell node-c 5 <"$W/devices.html")"
has adm /overview "失败 1" && has adm /overview "签名报告当前策略应用失败" && ok "总览给出应用失败的告警" || bad "总览没有失败告警"
rm -f "$W/b-broken"
wait_state b "已生效" 40 && ok "B 的故障排除后自行重试并签名确认生效：$(state b)" || bad "B 未恢复：$(state b)"
start_qiaod c
wait_state c "已生效" 40 && ok "C 回来后取得版本 $V2 并确认生效：$(state c)" || bad "C 未恢复：$(state c)"
page adm /audit >"$W/audit.html"
grep -q "策略版本 $V2" "$W/audit.html" && grep -q "签署并发布草稿" "$W/audit.html" && grep -q "退回草稿" "$W/audit.html" && grep -q "越权访问" "$W/audit.html" && grep -q "没有连接记录" "$W/audit.html" \
  && ok "审计页：操作记录含草稿提交、越权、签署发布与拒绝；写明这里没有连接记录" || bad "审计页内容不全"
[ "$(where ro /audit | cut -d' ' -f1)" = 200 ] && ok "只读审计员可以查看审计页" || bad "只读审计员看不了审计页"

say "== 4 成员目录与在线状态（ADR 0008、X05、T23）"
for _ in $(seq 50); do peers c | grep -q "node-a/仅目录/online" && break; sleep 0.2; done
pc="$(peers c)"; pa="$(peers a)"
echo "$pc" | grep -q "node-a/仅目录/online" && echo "$pc" | grep -q "node-b/仅目录/online" && ok "目录开启：C（与谁都没有规则）看到 A、B 的已验签名称、指纹与在线提示（$pc）" || bad "C 的目录：$pc"
echo "$pa" | grep -q "node-b/有规则" && echo "$pa" | grep -q "node-c/仅目录" && ok "A 区分“有规则的对端”与“仅目录条目”（$pa）" || bad "A 的目录：$pa"
ctl c peers --json >"$W/c-peers.json"; ctl c rules --json >"$W/c-rules.json" 2>/dev/null || true
# 按字段核对，不在整份 JSON 里搜端口号的子串：指纹与时间戳里的数字会误中（rc.8 回归撞上过一次）。
cp "$W/c-peers.json" "$W/c-rules.json" "$OUT/" 2>/dev/null || true
python3 - "$W/c-peers.json" "$W/c-rules.json" <<'PY' && ok "C 看不到 A–B 之间的规则或授权关系（规则、授权各列表为空，目录条目都不是有规则的对端）" || bad "C 能看到 A–B 之间的规则"
import json,sys
p=json.load(open(sys.argv[1])); r=json.load(open(sys.argv[2]))
lists=[d.get(k) for d in (p,r) for k in ("central_rules","inbound","outbound")]
sys.exit(0 if all(x==[] for x in lists) and all(e.get("related") is False for e in p.get("peers",[])) and len(p.get("peers",[]))==2 else 1)
PY
grep -q "$AIP\|$BIP" "$W/c-peers.json" && bad "目录条目带了真实地址" || ok "目录条目不含 A、B 的真实地址"
stop_qiaod b
for _ in $(seq $(( (STALE + 12) * 5 ))); do peers c | grep -q "node-b/仅目录/stale" && break; sleep 0.2; done
peers c | grep -q "node-b/仅目录/stale" && ok "B 停止后，C 上显示 B“状态陈旧”（来源：网关上报），不写离线" || bad "C 上 B 的状态：$(peers c)"
ctl c peers 2>/dev/null | tee -a "$LOG" >/dev/null || true
start_b
gwconf "directory.visible_to_members=false"
stop_gw; start_gw; web_wait
for _ in $(seq 100); do [ -z "$(peers c)" ] && break; sleep 0.2; done
[ -z "$(peers c)" ] && ok "关闭目录后 C 看不到任何无关设备" || bad "关闭目录后 C 仍看到：$(peers c)"
for _ in $(seq 50); do peers a | grep -q "node-c" || break; sleep 0.2; done
pa="$(peers a)"
echo "$pa" | grep -q "node-b/有规则" && ! echo "$pa" | grep -q "node-c" && ok "关闭目录后 A 只看到与自己有规则的 B（$pa）" || bad "关闭目录后 A 看到：$pa"
login adm2 admin@corp.test >/dev/null
has adm2 /overview "成员目录对端点<b>不可见</b>" && ok "总览写明成员目录当前对端点不可见" || bad "总览的目录说明"

say "== 5 入网接口按来源限速（GW-01）"
codes=""
# 控制通路只收混合组，curl 不行（ADR 0023），改用 Python
for i in $(seq 13); do codes="$codes $(in_ns "$S" python3 "$LIB/ctlpost.py" "https://$GIP:8443/v1/enroll" '{"invite":"AAAAAAAAAAAAAAAAAAAAAAAAAA","request":"AA=="}' "$W/enroll.$i")"; done
n429="$(echo "$codes" | tr ' ' '\n' | grep -c 429 || true)"
first10="$(echo $codes | cut -d' ' -f1-10)"
! echo "$first10" | grep -q 429 && [ "$n429" = 3 ] && grep -q "rate_limited" "$W/enroll.13" && ok "同一来源一分钟内第 11 次起返回 429 rate_limited（$codes ）" || bad "限速：$codes"
r="$(in_ns "$A" python3 "$LIB/ctlpost.py" "https://$GIP:8443/v1/enroll" '{"invite":"AAAAAAAAAAAAAAAAAAAAAAAAAA","request":"AA=="}')"
[ "$r" != 429 ] && ok "别的来源不受影响（$r）" || bad "限速误伤了别的来源"
grep -q "入网申请被限速" "$W/gw.log" && ok "网关日志记下了被限速的来源" || bad "限速未进日志"

say "== 6 浏览器检查：无站外请求、无脚本，截图（规格 5.3、PRIV-01）"
if node -e "require('playwright')" 2>/dev/null; then
  mkdir -p "$OUT/pages"
  SESS="$(awk '$6=="__Host-qiao_s"{print $7}' "$W/jar.adm2")"
  set +e
  in_ns "$S" env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy node "$LIB/shots.js" "$URL" "$SESS" "$OUT/pages" /overview /devices /policy /policy/drafts/1 /audit /accounts /account >"$W/shots.txt" 2>&1; r=$?
  set -e
  cat "$W/shots.txt" >>"$LOG"
  [ "$r" = 0 ] && [ "$(grep -c ' 200 ' "$W/shots.txt")" = 7 ] && ok "无头浏览器打开 7 个页面：全部请求都发往本站，页面里没有脚本（截图见 pages/）" || bad "浏览器检查（$r）：$(cat "$W/shots.txt")"
  grep -q "overflow=true" "$W/shots.txt" && bad "窄窗（400px）下有页面出现横向滚动：$(grep 'overflow=true' "$W/shots.txt" | cut -d' ' -f1 | tr '\n' ' ')" || ok "窄窗（400px）下各页没有横向溢出"
  in_ns "$S" env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy node "$LIB/shots.js" "$URL" "" "$OUT/pages" /login >>"$LOG" 2>&1 || bad "登录页检查"
else
  note "本机没有 Playwright，跳过浏览器检查"
fi

say "== 7 泄漏检查"
leak=0
for sec in "$SMTP_PW" "$(cat "$W/recovery.txt")" "$(awk '$6=="__Host-qiao_s"{print $7}' "$W/jar.adm2")" "$(cat "$W/unlock")"; do
  grep -aq -- "$sec" "$W/gw.log" "$OUT"/site_lab.txt "$OUT"/draft-*.txt 2>/dev/null && { leak=1; say "    泄漏：${sec:0:4}…"; }
done
[ $leak = 0 ] && ok "网关日志与证据文件里没有口令、恢复凭据或会话令牌" || bad "发现秘密泄漏"
in_ns "$G" python3 - "$W/g/gateway.db" >"$OUT/site-ops.txt" <<'PY'
import sqlite3, sys, time
db = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
for at, actor, role, action, obj, result, detail in db.execute("select at, actor, role, action, object, result, detail from web_ops order by id"):
    print("%s  %-18s %-9s %-22s %-7s %s %s" % (time.strftime("%H:%M:%S", time.localtime(at)), actor, role or "-", action, result, obj, detail))
PY

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

#!/usr/bin/env bash
# M2-A 第六批：首次使用的三项任务（T25；UX-05、NFR-01）中能脚本化的部分。需要 root 与已启动的实验网（make lab-up）。
#
# 规格 T25 要观察首次使用者完成三项任务：安装注册、仅允许 A→B TCP 22、找到并关闭该授权，桌面与纯命令行各一遍，
# 记总耗时、误点和重试，审批、解锁、投递的等待单独统计。真人观察这里做不了，记“未执行”。
# 本脚本用真实命令把三项任务各走一遍：
#   命令行一遍用 qiaoctl，批准在伪终端里显示卡片、输入 yes；
#   桌面一遍用托盘自己的接口客户端与显示逻辑（tray_ops.py，代替点击；窗口本身见 tray_lab 的界面冒烟）。
# 两台设备各由一个普通账户操作（A：qiaolab-ua，B：qiaolab-ub），安装时用 --operator 把他们加进操作组。
# 耗时按 NFR-01 分四类：预备工作（管理员）、人工审批（这里由脚本代替，真人耗时未测）、投递等待、纯操作。
#
# 用法：test/integration/m2a/firstuse_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M2-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/firstuse_lab.txt"
: >"$LOG"
RG=qiaolab-fu-read; OG=qiaolab-fu-op
QIAOD_ARGS="--read-group $RG --operator-group $OG"
source test/integration/lib/lab.sh
UA=qiaolab-ua; UB=qiaolab-ub
users_cleanup() { for u in $UA $UB; do userdel "$u" 2>/dev/null || true; done; groupdel "$RG" 2>/dev/null || true; groupdel "$OG" 2>/dev/null || true; }
trap 'lab_cleanup; users_cleanup' EXIT
users_cleanup

asu() { local u="$1" n="$2"; shift 2; in_ns "${NSOF[$n]}" setpriv --reuid "$u" --regid "$(id -g "$u")" --init-groups "$@"; }   # 账户 节点 命令…
uctl() { local u="$1" n="$2" cmd="$3"; shift 3; asu "$u" "$n" "$BIN/qiaoctl" "$cmd" --dir "$W/$n" --socket "$SOCKS/$n.sock" "$@"; }
TLIB="$W/ui/usr/local/lib/qiao"
tops() { local u="$1" n="$2"; shift 2; asu "$u" "$n" python3 -I "$PWD/$LIB/tray_ops.py" "$TLIB" "$SOCKS/$n.sock" "$@"; }
reach() { in_ns "${NSOF[$1]}" timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; }   # 节点 目的 端口：TCP 连得上就算通
sshb() { asu "$UA" a ssh -i "$W/ua/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 -o LogLevel=ERROR "$UB@${VIP[b]}" "$@"; }

# 计时：每一步记“路径、类别、说明、毫秒”。类别：预备 / 审批 / 投递 / 操作。
TIMING="$W/timing.tsv"; : >"$TIMING"; PATHNAME=""
step() { # 类别 说明 命令… ：执行并记时，输出留在 $W/last.out，返回命令的退出码
  local cat="$1" what="$2" t0 r; shift 2; t0="$(ms)"
  set +e; "$@" >"$W/last.out" 2>&1; r=$?; set -e
  printf '%s\t%s\t%s\t%s\n' "$PATHNAME" "$cat" "$what" "$(( $(ms) - t0 ))" >>"$TIMING"; return $r
}
wait_proof() { for _ in $(seq 150); do [ "$(ctl "$1" rules --json | jget proof_valid_until)" != 0 ] && return 0; sleep 0.2; done; return 1; }
until_ok() { for _ in $(seq $(( $1 * 10 ))); do "${@:2}" && return 0; sleep 0.1; done; return 1; }   # 最长秒 条件…

say "== 0 准备：网关与签发端（管理员已完成的部分）、两个普通账户"
lab_setup
start_signer
for u in $UA $UB; do mkdir -p "$W/${u#qiaolab-}"; useradd -M -N -d "$W/${u#qiaolab-}" -s /bin/bash "$u"; usermod -p '*' "$u"; chown "$u" "$W/${u#qiaolab-}"; done
chmod 755 "$W" "$BIN"
! id -nG "$UA" | grep -qw "$OG" && ok "安装之前：$UA、$UB 不在任何 qiao 组里" || bad "账户已经在组里"
# 托盘的 Python 模块（安装与图形部分见 m1d/tray_lab.sh；这里只用它的接口客户端与显示逻辑）。
mkdir -p "$TLIB"; cp -r desktop/qiao_tray "$TLIB/"; rm -rf "$TLIB/qiao_tray/tests" "$TLIB/qiao_tray/__pycache__"; chmod -R a+rX "$W/ui"

say "== 1 安装注册（命令行；桌面用的是同一个安装器，--ui 的选择见 tray_lab 第 1 步）"
PATHNAME=install
inst() { local n="$1" u="$2"; shift 2; in_ns "${NSOF[$n]}" "$BIN/qiao-install" client --dir "$W/$n" --unlock-file "$W/unlock" --bootstrap "$W/g/bootstrap.json" \
  --trust-fingerprint "$FP" --invite-file "$W/$n.invite" --name "node-$n" --operator "$u" --read-group "$RG" --operator-group "$OG" "$@"; }
for n in a b; do
  u=$UA; [ $n = b ] && u=$UB
  step 预备 "$n：管理员生成邀请（引导文件与信任根指纹已由管理员带外给出）" in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/$n.invite" || bad "生成邀请"
  r=0; step 操作 "$n：运行安装器提交入网申请" inst $n $u || r=$?
  [ $r = 3 ] && grep -q "本机指纹" "$W/last.out" && grep -q "已把账户 $u 加进 $OG" "$W/last.out" && ok "$n：申请已提交，屏幕上给出本机指纹；$u 已加进 $OG" || bad "$n 提交：$r $(cat "$W/last.out")"
  [ $n = a ] && grep -q "已建 $RG、$OG" "$W/last.out" && ok "安装器建了读取组与操作组（ADR 0012）" || true
  st="$(ctl $n status --json || true)"
  step 审批 "$n：管理员核对指纹并批准入网" "${ADM[@]}" approve "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id "$(echo "$st" | jget enrollment_id)" --fingerprint "$(echo "$st" | jget fingerprint)" || bad "批准入网"
  step 操作 "$n：再次运行同一条安装命令领取身份" inst $n $u && grep -q "本机已入网" "$W/last.out" && grep -q "已在 $OG 里" "$W/last.out" && ok "$n：已入网；再次运行不重复加组" || bad "$n 领取：$(cat "$W/last.out")"
  st="$(ctl $n status --json)"; DEV[$n]="$(echo "$st" | jget device_id)"; VIP[$n]="$(echo "$st" | jget virtual_ip)"
  step 操作 "$n：启动本机服务" start_qiaod $n
  step 投递 "$n：本机服务从网关取得签名状态" wait_proof $n || bad "$n 没取得状态证明"
done
# 向导路径（OPS-01、规格 L224）：C 用交互向导入网，伪终端代替真人作答。计的是程序与等待的耗时，真人读题、作答的时间未测。
PATHNAME=wizard
steps() { local f="$W/$1.script"; shift; : >"$f"; while [ $# -gt 0 ]; do printf '%s\t%s\n' "$1" "$2" >>"$f"; shift 2; done; }
drive() { local n="$1"; shift; python3 "$LIB/ptydrive.py" "$W/$n.script" "$OUT/firstuse-wizard-$n.txt" -- "$@"; }
step 预备 "c：管理员生成邀请" in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/c.invite" || bad "生成邀请"
steps c1 "引导文件路径" "$W/g/bootstrap.json" "信任根指纹" "$FP" "邀请码文件" "" "邀请码（输入时不显示）" "$(cat "$W/c.invite")" "设备名称" "" \
  "选择 [1]" "1" "解锁秘密文件路径" "$W/unlock" "选择 [1]" "" "加进操作组的本机账户" "" "启用凭动态码批准" "" "确认执行" "yes"
r=0; step 操作 "c：运行向导（只给 --dir）逐项回答、确认后提交入网申请" drive c1 ip netns exec "$C" "$BIN/qiao-install" client --dir "$W/c" || r=$?
Q="$(cut -f2 "$W/c1.script" | grep -c .)"; D="$(cut -f2 "$W/c1.script" | grep -c '^$')"
[ $r = 3 ] && grep -q "本机指纹" "$OUT/firstuse-wizard-c1.txt" && ok "c：向导提交申请（退出码 3）：共回答 $(( Q + D )) 次，其中 $D 次直接回车接受默认值" || bad "c 向导提交：$r $(tail -3 "$OUT/firstuse-wizard-c1.txt")"
st="$(in_ns "$C" "$BIN/qiaoctl" status --dir "$W/c" --json || true)"
step 审批 "c：管理员核对指纹并批准入网" "${ADM[@]}" approve "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id "$(echo "$st" | jget enrollment_id)" --fingerprint "$(echo "$st" | jget fingerprint)" || bad "批准入网"
steps c2 "从断点继续" "" "确认执行" "yes"
r=0; step 操作 "c：再运行向导，回车续上、确认后领取身份" drive c2 ip netns exec "$C" "$BIN/qiao-install" client --dir "$W/c" || r=$?
[ $r = 0 ] && grep -q "本机已入网" "$OUT/firstuse-wizard-c2.txt" && ok "c：批准后再运行向导，只需回车续上并确认一次，领取身份（退出码 0）" || bad "c 向导领取：$r $(tail -3 "$OUT/firstuse-wizard-c2.txt")"

id -nG "$UA" | grep -qw "$OG" && [ "$(rc uctl "$UA" a in)" = 0 ] && ok "$UA 用 qiaoctl 查看本机两栏：可以（组成员关系当场生效，不用重新登录）" || bad "$UA 查看：$(cat "$W/last.out")"

# 中央策略：只有 A→B tcp/22（管理员的预备工作）。B 上另有 80 端口的服务、A 上有 22 端口的服务，用来确认“仅允许”。
PATHNAME=policy
cat >"$W/policy.json" <<JSON
{"rules":[{"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":22,"max":"8h"}]}
JSON
pv() { ctl "$1" rules --json | jget policy_version; }
v0="$(pv a)"
step 预备 "管理员发布中央策略（只有 A→B tcp/22）" publish "$W/policy.json" || bad "发布策略"
step 投递 "两台设备按新策略执行" until_ok 30 eval '[ "$(pv a)" != "$v0" ] && [ "$(pv a)" = "$(pv b)" ]' || bad "策略没送达"
mkdir -p /run/sshd "$W/ssh"
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"; asu "$UA" a ssh-keygen -q -t ed25519 -N '' -f "$W/ua/id"
cp "$W/ua/id.pub" "$W/ssh/authorized_keys"; chmod 644 "$W/ssh/authorized_keys"; chmod 755 "$W/ssh"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no 2>>"$W/sshd.log" & PIDS+=($!)
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 80 & PIDS+=($!)
ip netns exec "$A" python3 "$LIB/tcp.py" serve "${VIP[a]}" 22 & PIDS+=($!)
for _ in $(seq 50); do in_ns "$B" ss -ltn "sport = :22" | grep -q LISTEN && break; sleep 0.1; done
[ "$(sshb true >/dev/null 2>&1; echo $?)" != 0 ] && ok "授权之前：A 连不上 B 的 SSH" || bad "未授权即可 SSH"

only22() { # 授权生效时：A→B 只有 22 通，反方向与别的端口都不通
  ! reach a "${VIP[b]}" 80 && ! reach b "${VIP[a]}" 22 && [ "$(rc uctl "$UA" a request --to node-b --port 80)" != 0 ]
}

say "== 2 命令行：仅允许 A→B TCP 22，再找到并关闭"
PATHNAME=cli
step 操作 "A：qiaoctl request --to node-b --port 22（按名字选设备）" uctl "$UA" a request --to node-b --port 22 --json || bad "A 申请失败：$(cat "$W/last.out")"
ID="$(jget request_id <"$W/last.out")"
step 投递 "申请送达 B" wait_row b in "$ID" state pending 15 || bad "申请没送达 B"
step 操作 "B：qiaoctl in 查看待处理" uctl "$UB" b in --filter pending || true
grep -q "node-a" "$W/last.out" && grep -q "${VIP[a]}" "$W/last.out" && ok "B 的入口栏列出这条待处理申请：来源 node-a、${VIP[a]}" || bad "B 的入口栏：$(cat "$W/last.out")"
cp "$W/last.out" "$OUT/firstuse-cli-in.txt"
# 交互批准：伪终端里先显示卡片，再输入 yes。
tty_approve() { printf 'yes\n' | asu "$UB" b script -qec "$BIN/qiaoctl approve --dir $W/b --socket $SOCKS/b.sock --id $1" /dev/null; }
step 审批 "B：qiaoctl approve --id（核对卡片后输入 yes）" tty_approve "$ID" || bad "交互批准失败：$(cat "$W/last.out")"
tr -d '\r' <"$W/last.out" | sed 's/\x1b\[[0-9;]*m//g' >"$OUT/firstuse-cli-approve.txt"
fpa="$(ctl a status --json | jget fingerprint)"
grep -q "node-a" "$OUT/firstuse-cli-approve.txt" && grep -q "${VIP[a]}" "$OUT/firstuse-cli-approve.txt" && grep -q "22" "$OUT/firstuse-cli-approve.txt" && grep -q "SSH" "$OUT/firstuse-cli-approve.txt" && grep -qF "${fpa:0:16}" <(tr -d ' \n' <"$OUT/firstuse-cli-approve.txt") \
  && ok "批准前的卡片写明来源名称 node-a、地址 ${VIP[a]}、服务 SSH（tcp/22）与完整指纹（firstuse-cli-approve.txt）" || bad "卡片内容不全"
step 投递 "生效回执送回 A" wait_row a out "$ID" effective true 15 || bad "A 没收到生效回执"
step 操作 "A：ssh 登录 B" sshb true && ok "A 以 $UA 经 SSH 登录 B" || bad "A SSH 失败：$(cat "$W/last.out")"
only22 && ok "仅允许：A→B:80（有服务）、B→A:22（有服务）都不通；A 申请 B:80 被中央策略拒绝" || bad "超出 A→B tcp/22 的访问"
step 操作 "B：qiaoctl in --filter allowed 找到这条授权" uctl "$UB" b in --filter allowed || true
grep -q "$ID" "$W/last.out" && ok "B 在入口栏的“已允许”里找到它" || bad "B 找不到：$(cat "$W/last.out")"
step 操作 "B：qiaoctl withdraw --id 关闭" uctl "$UB" b withdraw --id "$ID" || bad "撤回失败：$(cat "$W/last.out")"
until_ok 5 eval '! reach a "${VIP[b]}" 22' && ok "关闭后 A 连不上 B:22" || bad "关闭后仍能连"   # 不计时：探测被丢弃时耗的是探测自己的超时

say "== 3 桌面（托盘的接口客户端与显示逻辑）：同样三步"
PATHNAME=tray
step 操作 "A：托盘“申请访问”，选 node-b、tcp 22、8 小时" tops "$UA" a request node-b tcp 22 8h || bad "托盘申请失败：$(cat "$W/last.out")"
ID2="$(tail -1 "$W/last.out")"
step 投递 "申请送达 B" wait_row b in "$ID2" state pending 15 || bad "申请没送达 B"
step 操作 "B：托盘打开这张卡片" tops "$UB" b card "$ID2" || true
python3 - "$W/last.out" "${VIP[a]}" "$fpa" >"$OUT/firstuse-tray-card.txt" <<'PY' && ok "托盘卡片写明来源 node-a、${VIP[a]}、服务与完整指纹（firstuse-tray-card.txt）" || bad "托盘卡片：$(cat "$W/last.out")"
import json,sys
c=json.load(open(sys.argv[1])); t=json.dumps(c,ensure_ascii=False)
print(json.dumps(c,ensure_ascii=False,indent=1))
sys.exit(0 if "node-a" in t and sys.argv[2] in t and "SSH" in t and sys.argv[3] in t.replace(" ","").replace("\\n","") else 1)
PY
step 审批 "B：托盘卡片上点“批准”（8 小时）" tops "$UB" b approve "$ID2" 8h || bad "托盘批准失败：$(cat "$W/last.out")"
step 投递 "生效回执送回 A" wait_row a out "$ID2" effective true 15 || bad "A 没收到生效回执"
step 操作 "A：ssh 登录 B" sshb true && ok "A 经 SSH 登录 B" || bad "A SSH 失败"
only22 && ok "仅允许：同上，别的方向与端口都不通" || bad "超出 A→B tcp/22 的访问"
step 操作 "A：托盘两栏搜索 node-b" tops "$UA" a find node-b || true
python3 - "$W/last.out" "$ID2" <<'PY' && ok "A 在托盘里搜 node-b：找到这条已允许的出口，按钮有“不再需要”" || bad "托盘搜索：$(cat "$W/last.out")"
import json,sys
rows=[r for r in json.load(open(sys.argv[1])) if r["id"]==sys.argv[2]]
sys.exit(0 if rows and rows[0]["direction"]=="out" and "cancel" in rows[0]["actions"] else 1)
PY
step 操作 "A：点“不再需要”" tops "$UA" a op "$ID2" cancel || bad "取消失败：$(cat "$W/last.out")"
until_ok 5 eval '! reach a "${VIP[b]}" 22' && ok "关闭后 A 连不上 B:22" || bad "关闭后仍能连"   # 不计时：探测被丢弃时耗的是探测自己的超时
wait_row b in "$ID2" state cancelled 15 && ok "B 那边记为源端取消" || bad "B：$(row b in "$ID2" state)"

say "== 4 桌面故障（T21）：托盘崩溃、注销、本机服务重启"
GPY=""
for p in /usr/bin/python3 /usr/bin/python3.12; do
  [ -x "$p" ] && "$p" -I -c "import gi; gi.require_version('Gtk','4.0'); from gi.repository import Gtk" 2>/dev/null && { GPY="$p"; break; }
done
if [ -n "$GPY" ] && command -v xvfb-run >/dev/null && command -v dbus-run-session >/dev/null; then
  # 真实的托盘进程：$UA 的图形会话（虚拟显示 + 会话总线）里运行，连 A 的本机接口。
  tray_up() {
    in_ns "$A" setpriv --reuid "$UA" --regid "$(id -g "$UA")" --init-groups env HOME="$W/ua" GSK_RENDERER=cairo GTK_A11Y=none PYTHONDONTWRITEBYTECODE=1 \
      dbus-run-session -- xvfb-run -a -s "-screen 0 1280x800x24" "$GPY" -I -c "import sys; sys.path.insert(0, '$TLIB'); from qiao_tray.__main__ import main; sys.exit(main())" \
      --socket "$SOCKS/a.sock" >>"$W/tray-gui.log" 2>&1 &
    PIDS+=($!)
  }
  # 托盘本身：外层的 dbus-run-session、xvfb-run 命令行里也有这串；托盘起的管理窗进程带 --window-only，也不算
  traypid() { local p; for p in $(pgrep -u "$UA" -f "^$GPY -I -c .*qiao_tray.__main__"); do grep -qaF -e --window-only "/proc/$p/cmdline" 2>/dev/null || { echo "$p"; return; }; done; }
  linked() { # 托盘进程与 pid 为 $1 的 qiaod 之间有已建立的本机接口连接
    local t; t="$(traypid)"; [ -n "$t" ] || return 1
    in_ns "$A" ss -xpnH | python3 -c '
import re,sys
tray,qd=sys.argv[1],sys.argv[2]; own={}; peer={}
for l in sys.stdin:
    f=l.split()
    if len(f)<8 or f[1]!="ESTAB": continue
    pids=set(re.findall(r"pid=(\d+)",l)); own[f[5]]=pids; peer[f[5]]=f[7]
sys.exit(0 if any(tray in p and qd in own.get(peer[i],()) for i,p in own.items()) else 1)' "$t" "$1"
  }
  # 一条有效授权，和一条以 root 运行的 SSH 长会话（不属于桌面用户，注销不会带走它）。
  ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/rid"; cat "$W/ssh/rid.pub" >>"$W/ssh/authorized_keys"
  ID3="$(grant a b 22 8h)" || bad "A→B tcp/22 授权失败"
  in_ns "$A" ssh -i "$W/ssh/rid" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 -o ServerAliveInterval=1 -o ServerAliveCountMax=15 -o LogLevel=ERROR \
    "root@${VIP[b]}" 'while read -r l; do echo "$(date +%s%3N) $l"; done' < <(i=0; while :; do echo $i; i=$((i+1)); sleep 0.2; done) >"$W/t21.log" 2>&1 &
  SESS=$!; PIDS+=($SESS)
  until_ok 10 test -s "$W/t21.log" || bad "长会话没有输出"
  gap() { awk -v a="$1" '$1 ~ /^[0-9]+$/ && $1>=a { if (p) { g=$1-p; if (g>m) m=g } p=$1 } END{print m+0}' "$W/t21.log"; }   # 自某时刻起的最长间隔（毫秒）
  tray_up
  until_ok 30 linked "${QPID[a]}" && ok "$UA 的图形会话里起了真实托盘，连着 A 的本机服务" || bad "托盘没连上：$(tail -3 "$W/tray-gui.log")"
  t="$(ms)"; kill -9 "$(traypid)"; sleep 3
  [ -z "$(traypid)" ] && kill -0 "$SESS" 2>/dev/null && [ "$(gap "$t")" -lt 1500 ] && [ "$(row a out "$ID3" effective)" = true ] \
    && ok "托盘被强行杀掉：SSH 长会话照常往返（其间最长间隔 $(gap "$t") 毫秒），授权仍生效" || bad "托盘崩溃后：会话 $(kill -0 "$SESS" 2>/dev/null && echo 在 || echo 断)，间隔 $(gap "$t")"
  [ "$(rc ctl a out --filter allowed)" = 0 ] && grep -q "$ID3" "$W/last.out" && ok "托盘不在时用 qiaoctl 照样能查（CLI 补查）" || bad "qiaoctl 查不到"
  tray_up; until_ok 30 linked "${QPID[a]}" || bad "托盘重开后没连上"
  t="$(ms)"; pkill -TERM -u "$UA" || true; sleep 2; pkill -KILL -u "$UA" || true; sleep 1
  ! pgrep -u "$UA" >/dev/null && kill -0 "$SESS" 2>/dev/null && [ "$(gap "$t")" -lt 1500 ] && [ "$(row a out "$ID3" effective)" = true ] \
    && ok "注销（$UA 的全部进程被结束，含图形会话）：组网照常，SSH 长会话不受影响（最长间隔 $(gap "$t") 毫秒）" || bad "注销后：会话 $(kill -0 "$SESS" 2>/dev/null && echo 在 || echo 断)，间隔 $(gap "$t")"
  tray_up; until_ok 30 linked "${QPID[a]}" || bad "再次登录后托盘没连上"
  old="${QPID[a]}"; t="$(ms)"; stop_qiaod a; start_qiaod a
  until_ok 30 linked "${QPID[a]}" && ok "A 的本机服务重启（进程 $old → ${QPID[a]}）：托盘自己重连上，用时约 $(( ($(ms) - t) / 1000 )) 秒，不用重开" || bad "qiaod 重启后托盘没有重连"
  wait_row a out "$ID3" effective true 30 && ok "重启后授权仍生效（来自本机库，不需要重新批准）" || bad "重启后授权：$(row a out "$ID3" stage)"
  if kill -0 "$SESS" 2>/dev/null; then note "qiaod 重启期间 SSH 长会话没断，最长间隔 $(gap "$t") 毫秒"
  else note "qiaod 重启时 SSH 长会话断了（隧道重建期间超过 15 秒无应答）"; fi
  kill "$SESS" 2>/dev/null || true; pkill -KILL -u "$UA" || true
  note "虚拟显示不等于真实桌面：托盘宿主、气泡、锁屏、随登录自动启动待内网真机验证"
else
  note "没有 GTK 4、xvfb 或 dbus：跳过桌面故障一节。托盘图形部分待内网真机验证"
fi

say "== 5 耗时（NFR-01 的四类；毫秒）"
python3 - "$TIMING" >"$OUT/firstuse-timing.txt" <<'PY'
import sys,collections
rows=[l.rstrip("\n").split("\t") for l in open(sys.argv[1]) if l.strip()]
names={"install":"安装注册（A、B 各一台，参数方式）","wizard":"安装注册（C 一台，交互向导）","policy":"中央策略","cli":"命令行：允许 A→B tcp/22，再找到并关闭","tray":"桌面：同上"}
cats=["预备","审批","投递","操作"]
for p in ["install","wizard","policy","cli","tray"]:
    rs=[r for r in rows if r[0]==p]
    print("## "+names[p]); print()
    print("| 类别 | 步骤 | 毫秒 |"); print("|---|---|---|")
    for r in rs: print("| %s | %s | %s |"%(r[1],r[2],r[3]))
    s=collections.Counter()
    for r in rs: s[r[1]]+=int(r[3])
    print(); print("小计：" + "，".join("%s %d"%(c,s[c]) for c in cats) + "；合计 %d"%sum(s.values())); print()
tot=collections.Counter()
for r in rows: tot[r[1]]+=int(r[3])
print("## 全部"); print()
print("，".join("%s %d 毫秒"%(c,tot[c]) for c in cats) + "；端到端合计 %d 毫秒"%sum(tot.values()))
print()
print("“审批”一类由脚本代替真人，只是命令本身的耗时；真人阅读卡片、核对指纹的时间未测。")
PY
cat "$OUT/firstuse-timing.txt" | tail -4 | tee -a "$LOG"
note "真人观察（误点、重试、能否说出客户端、IP 与服务、真人耗时）未执行：须在内网真机上找首次使用者做，结果另行记录"

say "== 6 秘密"
grep -rqF -- "$(cat "$W/unlock")" "$OUT"/firstuse-* "$LOG" "$W"/*.qiaod.log 2>/dev/null && bad "证据或日志里有解锁秘密" || ok "证据与日志里没有解锁秘密"
grep -rqF -- "$(cat "$W/c.invite")" "$OUT"/firstuse-* "$LOG" 2>/dev/null && bad "向导记录里有邀请码" || ok "向导的屏幕记录里没有隐藏输入的邀请码"

say ""
[ "$FAILS" = 0 ] && say "结果：全部通过" || say "结果：$FAILS 项未通过"
exit "$FAILS"

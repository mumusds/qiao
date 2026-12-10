#!/usr/bin/env bash
# M1-D：桌面托盘与命令行排版。需要 root 与已启动的实验网（make lab-up）。
#
# 覆盖：OPS-03 / CL-03（托盘与 qiaoctl 共用本机受限接口，权限由 qiaod 按 OS 账户判定）、
# T21（锁屏气泡不含对方、端口，也不提供操作）、T22（拿旧卡片批准被拒）、T19 / T27（阶段与来源分开显示）、
# UX-02（卡片上的完整指纹与真实身份一致）、qiao-install --ui。
# 托盘的图形部分在虚拟显示里建窗并截图（有 GTK 4、xvfb、dbus 时）；真实桌面上的托盘宿主、气泡与锁屏行为
# 这里验证不了，登记为待内网真机验证。
#
# 用法：test/integration/m1d/tray_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M1-D/lab}"
mkdir -p "$OUT/tray"
LOG="$OUT/tray_lab.txt"
: >"$LOG"
RG=qiaolab-read; OG=qiaolab-op
QIAOD_ARGS="--read-group $RG --operator-group $OG"
source test/integration/lib/lab.sh

xc() { set +e; "$@" >"$W/last.out" 2>"$W/last.err"; local r=$?; set -e; echo $r; }
users_cleanup() { for u in qiaolab-biz qiaolab-view qiaolab-oper; do userdel "$u" 2>/dev/null || true; done; groupdel "$RG" 2>/dev/null || true; groupdel "$OG" 2>/dev/null || true; }
trap 'lab_cleanup; users_cleanup' EXIT
users_cleanup
groupadd "$RG"; groupadd "$OG"
useradd -M -N -s /usr/sbin/nologin qiaolab-biz
useradd -M -N -s /usr/sbin/nologin -G "$RG" qiaolab-view
useradd -M -N -s /usr/sbin/nologin -G "$OG" qiaolab-oper
chmod 755 "$W" "$BIN"

# 带 GTK 4 绑定的系统解释器（发行版默认是 /usr/bin/python3；开发容器里可能是别的小版本）。
GPY=""
for p in /usr/bin/python3 /usr/bin/python3.12; do
  [ -x "$p" ] && "$p" -I -c "import gi; gi.require_version('Gtk','4.0'); from gi.repository import Gtk" 2>/dev/null && { GPY="$p"; break; }
done
UI="$W/ui"; TLIB="$UI/usr/local/lib/qiao"
as() { local u="$1"; shift; setpriv --reuid "$u" --regid "$(id -g "$u")" --init-groups "$@"; }
# 托盘入口与启动器脚本相同：隔离模式、只从安装目录载入模块。
TRAY=(python3 -I -c "import sys; sys.path.insert(0, '$TLIB'); from qiao_tray.__main__ import main; sys.exit(main())")
tray() { local u="$1" n="$2"; shift 2; in_ns "${NSOF[$n]}" setpriv --reuid "$u" --regid "$(id -g "$u")" --init-groups "${TRAY[@]}" --socket "$SOCKS/$n.sock" "$@"; }
tops() { local u="$1" n="$2"; shift 2; in_ns "${NSOF[$n]}" setpriv --reuid "$u" --regid "$(id -g "$u")" --init-groups python3 -I "$PWD/$LIB/tray_ops.py" "$TLIB" "$SOCKS/$n.sock" "$@"; }

say "== 0 搭建：建网、网关、三台设备、状态签名器"
lab_setup
enroll a; enroll b; enroll c
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
cat >"$W/policy.json" <<JSON
{"rules":[
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":22,"max":"8h"},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":9000}
]}
JSON
publish "$W/policy.json"
for _ in $(seq 100); do [ "$(ctl a rules --json 2>/dev/null | jget proof_valid_until)" != 0 ] && [ "$(ctl b rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.2; done
wait_path a "${VIP[b]}" direct 20 >/dev/null || true
ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" 9000 & PIDS+=($!)

say "== 1 安装器选择操作界面（qiao-install --ui）"
[ "$(xc "$BIN/qiao-install" client --ui gui)" = 2 ] && ok "--ui 的值不合法：拒绝（退出码 2），不做任何事" || bad "非法的 --ui 没有被拒"
[ "$(xc "$BIN/qiao-install" ui --mode tray --python /nonexistent/python3 --root "$W/ui-none")" != 0 ] && [ ! -e "$W/ui-none/usr" ] && ok "--mode tray 而解释器不可用：报错，不留下半套文件" || bad "缺依赖时仍然安装了"
[ "$(xc "$BIN/qiao-install" ui --mode auto --python /nonexistent/python3 --root "$W/ui-none")" = 0 ] && grep -q "没有安装托盘" "$W/last.out" && [ ! -e "$W/ui-none/usr" ] && ok "--mode auto 而没有 GTK 4：跳过托盘并说明原因，只用 qiaoctl（无头机）" || bad "auto 模式缺依赖时行为不对"
if [ -n "$GPY" ]; then
  [ "$(xc "$BIN/qiao-install" ui --mode tray --python "$GPY" --root "$UI")" = 0 ] && ok "有 GTK 4（$GPY）：托盘装入暂存根" || { bad "安装托盘失败"; cat "$W/last.err" >>"$LOG"; }
  (cd "$UI" && find . \( -type f -o -type l \) | sort) >"$OUT/tray/installed-files.txt"
  [ -x "$UI/usr/local/bin/qiao-tray" ] && [ "$(readlink "$UI/etc/systemd/user/graphical-session.target.wants/qiao-tray.service")" = ../qiao-tray.service ] && [ -f "$UI/usr/local/share/applications/qiao-tray.desktop" ] \
    && ok "装了启动器、用户服务单元（对图形会话启用）与应用菜单项；安装时没有图形会话也不影响以后的会话" || bad "安装的文件不全"
  ! grep -rq "tests\|__pycache__" "$OUT/tray/installed-files.txt" && ! find "$UI" -perm /022 -type f | grep -q . && ok "不安装测试代码；装下的文件别人不可写" || bad "安装内容或权限不对"
else
  note "这台机器没有带 GTK 4 的系统 Python：直接用源码目录里的托盘模块继续（不影响接口与显示逻辑的验证）"
  mkdir -p "$TLIB"; cp -r desktop/qiao_tray "$TLIB/"
fi
chmod -R a+rX "$UI"

say "== 2 托盘与 qiaoctl 读的是同一份状态（OPS-03、CL-03）"
ID="$(request a "${VIP[b]}" 22 --for 8h)"
wait_row b in "$ID" state pending 15 || bad "B 没有收到申请"
tray qiaolab-oper b --dump --dump-locked no >"$OUT/tray/dump-b-unlocked.txt"
tray qiaolab-oper b --dump --dump-locked yes >"$OUT/tray/dump-b-locked.txt"
grep -q "^托盘：有待处理" "$OUT/tray/dump-b-unlocked.txt" && grep -q "$ID .*\[待本机处理\].*查看并处理" "$OUT/tray/dump-b-unlocked.txt" && ok "B 的托盘：图标为“有待处理”，入口一行“待本机处理”，唯一的操作是“查看并处理”" || bad "托盘状态不符"
[ "$(ctl b in --json | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["stage_text"])')" = "待本机处理" ] && ok "与 qiaoctl in 显示的阶段文字相同（同一接口、同一字段）" || bad "两个界面的阶段文字不同"
tray qiaolab-oper a --dump >"$OUT/tray/dump-a.txt"
grep -q "$ID .*\[已送达 · 待对端批准\]" "$OUT/tray/dump-a.txt" && grep -q "网关隧道：已连接.*〔本机观察〕" "$OUT/tray/dump-a.txt" && ok "A 的托盘：出口一行注明在等对端；底部状态各带来源" || bad "A 的托盘内容不符"
! grep -q "离线" "$OUT"/tray/dump-*.txt && ok "托盘文字里没有“离线”" || bad "出现了“离线”"

say "== 3 锁屏时的气泡不含细节（T21、OPS-04）"
L="$(grep '^气泡' "$OUT/tray/dump-b-locked.txt" || true)"; U="$(grep '^气泡' "$OUT/tray/dump-b-unlocked.txt" || true)"
echo "$U" | grep -q "node-a 申请访问 tcp/22" && ok "解锁时：气泡写明谁申请访问哪个端口，点击进入详情" || bad "解锁时的气泡：$U"
[ -n "$L" ] && ! echo "$L" | grep -q "node-a\|tcp\|22\|${VIP[a]}\|$ID" && echo "$L" | grep -q "有待处理的组网事件" && ok "锁屏时：只有“有待处理的组网事件”，没有对方名称、地址、端口与申请编号" || bad "锁屏气泡泄漏了细节：$L"
! echo "$L$U" | grep -q "允许\|批准" && ok "两种气泡都不提供放行操作" || bad "气泡里出现了放行字样"

say "== 4 卡片上的身份与真实身份一致（UX-02）"
AFP="$(ctl a peers --json | jget self.fingerprint)"; BFP="$(ctl b peers --json | jget self.fingerprint)"
tops qiaolab-oper b card "$ID" >"$OUT/tray/card-b.json"
python3 - "$OUT/tray/card-b.json" "$AFP" "$BFP" "${VIP[a]}" "${VIP[b]}" <<'PY' && ok "卡片：来源是 A 的完整身份指纹与组网地址，目的是本机；范围 SSH · tcp/22；可选时长不超过中央上限 8 小时" || bad "卡片内容不符"
import json, sys
c = json.load(open(sys.argv[1]))
assert c["source"]["fingerprint"] == sys.argv[2] and c["destination"]["fingerprint"] == sys.argv[3], c
assert c["source"]["ip"] == sys.argv[4] and c["destination"]["ip"] == sys.argv[5]
assert c["scope"] == "SSH · tcp/22" and c["durations"] == ["1h", "8h"] and c["default"] == "8h" and c["can_decide"], c
assert len(c["digest"]) == 64 and c["revision"] >= 1
PY

say "== 5 权限由 qiaod 判定，托盘绕不过去（CL-03、T24）"
[ "$(xc tray qiaolab-biz b --dump)" = 5 ] && ! grep -q "$ID\|node-a" "$W/last.out" && ok "业务账户启动托盘：被拒（退出码 5），看不到任何申请" || bad "业务账户能看到托盘内容"
[ "$(xc tray qiaolab-view b --dump)" = 0 ] && grep -q "调用者角色：只读" "$W/last.out" && grep -q "$ID" "$W/last.out" && ok "只读账户：能看，界面标明只读" || bad "只读账户的托盘不符"
[ "$(xc tops qiaolab-view b approve "$ID" 1h)" = 5 ] && [ "$(xc tops qiaolab-view b op "$ID" deny)" = 5 ] && [ "$(row b in "$ID" state)" = pending ] && ok "只读账户经托盘的接口批准、拒绝：qiaod 返回无权限，状态不变" || bad "只读账户的操作没有被拒"
[ "$(xc tops qiaolab-oper b approve "$ID" permanent)" = 2 ] && [ "$(xc tops qiaolab-oper b approve "$ID" 24h)" = 2 ] && [ "$(row b in "$ID" state)" = pending ] && ok "超过中央上限的时长：界面不给选，也不会发出" || bad "超限的时长被接受"

say "== 6 批准的就是卡片上那一份（T22）"
[ "$(xc tops qiaolab-oper b approve "$ID" 1h -1)" = 6 ] && [ "$(row b in "$ID" state)" = pending ] && ok "拿旧修订的卡片批准：qiaod 拒绝（申请已变化），没有放行" || bad "旧卡片的批准被接受"
[ "$(xc ctl a request --edit "$ID" --port 9000 --for 8h)" = 0 ] && wait_row b in "$ID" port 9000 15 || bad "A 修改申请失败"
tops qiaolab-oper b card "$ID" >"$W/card2.json"
[ "$(jget scope <"$W/card2.json")" = "tcp/9000" ] && ok "A 把申请改成 tcp/9000：卡片显示新的范围与新的修订" || bad "卡片没有跟上修改"
[ "$(xc tops qiaolab-oper b approve "$ID" 1h)" = 0 ] && wait_row a out "$ID" stage allowed 15 && ok "操作组账户按当前卡片批准 1 小时：A 收到回执，显示已允许" || { bad "批准失败"; cat "$W/last.err" >>"$LOG"; }
wait_send a "${VIP[b]}" 9000 10 >/dev/null && ok "数据面随即放行：A 连上 B 的 tcp/9000" || bad "批准后数据不通"
tray qiaolab-oper b --dump >"$OUT/tray/dump-b-allowed.txt"; tray qiaolab-oper a --dump >"$OUT/tray/dump-a-allowed.txt"
grep -q "^托盘：已连接" "$OUT/tray/dump-b-allowed.txt" && grep -q "$ID .*〔本机已生效〕.*立即阻断" "$OUT/tray/dump-b-allowed.txt" && grep -q "$ID .*〔对端签名〕" "$OUT/tray/dump-a-allowed.txt" \
  && ok "批准后：B 的图标回到“已连接”，这一行来源是“本机已生效”；A 的同一行来源是“对端签名”" || bad "批准后的显示不符"

say "== 7 立即阻断与服务未运行"
[ "$(xc tops qiaolab-oper b op "$ID" withdraw)" = 0 ] && ok "操作组账户经托盘的接口立即阻断" || bad "阻断失败"
sleep 0.3; [ "$(xc send a "${VIP[b]}" 9000 x 1)" != 0 ] && ok "阻断后 A 立刻连不上" || bad "阻断后仍然连通"
for _ in $(seq 100); do [ "$(row a out "$ID" stage)" != allowed ] && break; sleep 0.1; done
[ "$(row a out "$ID" stage)" != allowed ] && ok "A 的绿勾随之消失" || bad "A 仍显示已允许"
stop_qiaod b
[ "$(xc tray qiaolab-oper b --dump)" = 7 ] && grep -q "^托盘：未连接" "$W/last.out" && grep -q "不放行" "$W/last.out" && ! grep -q "$ID" "$W/last.out" && ok "B 的 qiaod 停止：托盘显示未连接并说明此时不放行任何访问，不显示旧数据" || bad "服务停止时托盘显示不对"
start_qiaod b

say "== 8 终端排版（只在终端上启用）"
tty_run() { script -qec "$*" /dev/null | tr -d '\r'; }
ID2="$(request a "${VIP[b]}" 22 --for 8h)"; wait_row b in "$ID2" state pending 15 || bad "第二条申请未到"
tty_run "ip netns exec $B $BIN/qiaoctl in --dir $W/b --socket $SOCKS/b.sock" >"$W/tty-in.raw"
tty_run "ip netns exec $B $BIN/qiaoctl show --id $ID2 --dir $W/b --socket $SOCKS/b.sock" >"$W/tty-card.raw"
sed 's/\x1b\[[0-9;]*m//g' "$W/tty-in.raw" >"$OUT/tty-in.txt"; sed 's/\x1b\[[0-9;]*m//g' "$W/tty-card.raw" >"$OUT/tty-card.txt"
grep -q $'\x1b\\[' "$W/tty-in.raw" && grep -q "编号 .*来源 .*地址 .*范围 .*状态 .*期限" "$OUT/tty-in.txt" && grep -q "$ID2 .*tcp/22 .*待本机处理" "$OUT/tty-in.txt" && ok "在终端上：两栏带表头、对齐、上色" || bad "终端排版不符"
grep -q "访问申请 $ID2 · 修订" "$OUT/tty-card.txt" && grep -q "$AFP" "$OUT/tty-card.txt" && grep -q "$BFP" "$OUT/tty-card.txt" && ok "在终端上：卡片带边线，双方指纹整行显示不截断" || bad "终端卡片不符"
ctl b in >"$W/pipe-in.txt"; ! grep -q $'\x1b' "$W/pipe-in.txt" && grep -q "入口策略 · 谁可访问我（待处理 1）" "$W/pipe-in.txt" && ok "经管道输出：没有颜色，格式与以前相同（脚本可继续解析）" || bad "管道输出变了"
[ "$(NO_COLOR=1 tty_run "ip netns exec $B env NO_COLOR=1 $BIN/qiaoctl in --dir $W/b --socket $SOCKS/b.sock" | grep -c $'\x1b\\[' || true)" = 0 ] && ok "设置 NO_COLOR 时终端上也不上色" || bad "NO_COLOR 没有生效"

say "== 9 界面冒烟（虚拟显示）"
if [ -n "$GPY" ] && command -v xvfb-run >/dev/null && command -v dbus-run-session >/dev/null; then
  (cd desktop && GSK_RENDERER=cairo GTK_A11Y=none PYTHONDONTWRITEBYTECODE=1 timeout 120 dbus-run-session -- xvfb-run -a -s "-screen 0 1600x1200x24" "$GPY" -m qiao_tray.tests.gui_smoke "$OLDPWD/$OUT/tray") >"$W/gui.out" 2>&1 && g=0 || g=$?
  grep "通过" "$W/gui.out" | sed 's/^/  /' >>"$LOG" || true
  [ "$g" = 0 ] && ok "在虚拟显示里建出管理窗、批准卡片、申请窗口并截图；经会话总线读回托盘图标与菜单（示例数据，截图在 tray/）" || { bad "界面冒烟未通过"; tail -5 "$W/gui.out" >>"$LOG"; }
  note "虚拟显示不等于真实桌面：托盘宿主、气泡、锁屏判断、随会话启动待内网真机验证"
else
  note "没有 GTK 4、xvfb 或 dbus：跳过界面冒烟。托盘图形部分待内网真机验证"
fi

say "== 10 泄漏检查"
leak=0
grep -rq "PRIVATE KEY" "$OUT/tray" "$OUT"/tty-*.txt "$W"/*.log 2>/dev/null && leak=1
grep -rq "$(cat "$W/unlock")" "$OUT/tray" "$OUT"/tty-*.txt "$W"/*.log 2>/dev/null && leak=1
[ $leak = 0 ] && ok "托盘输出、终端输出与日志里没有私钥或解锁秘密" || bad "发现秘密泄漏"
grep -rq "$AIP\|$BIP\|$CIP" "$OUT"/tray/*.txt "$OUT"/tray/*.json && bad "托盘输出里出现了对端真实地址" || ok "托盘输出不含任何对端的真实地址"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

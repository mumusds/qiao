#!/usr/bin/env bash
# M3-A 第 7 批：升级、回退、退网与开机保护（T13；L341、L343、CL-06、L140、L152；ADR 0028）。需要 root。
#
# 主机：G 网关、S 签发端（管理端兼状态签名器）、A、B 端点。每台主机一个安装根 $W/root-<主机>，程序全部从签了名的
# 发行包装上。服务由 systemctl 桩起停：桩读安装根里的单元文件，按 ExecStart 与 ConditionPathExists 起程序，
# 路径换成实验网目录，再加上实验网参数（监听地址、同步间隔、本机接口套接字）。真机 systemd 的行为
# （Restart=、LoadCredential、开机顺序、enable 的效果）归真机验证。
#
# 核对：
#   0 构建旧版本 v0.9.0（第 4C 批之后的提交，配同一打包脚本）与候选版 v1.0.0-rc.1；发布者签三份清单：
#     序号 1 = v0.9.0，序号 2 = rc.1，序号 3 = v0.9.0（合法回退）。升级用的 qiao-install 从核对过的候选版包里取出
#   1 用 v0.9.0 搭网：四台主机从包安装；A、B 入网，A→B tcp/22、B→A tcp/7000、A→B tcp/7001 授权；B 上真实 sshd，
#     A→B 的 SSH 长会话
#   2 先网关后端点滚动升级到 rc.1，每段记下 SSH 长会话在 A 一侧收到输出的最长间隔。升级中断（T13）三种：
#     G 新网关起来后安装器被 SIGKILL；新网关还在时管理员发布新策略，A、B 收到；然后签名器停下、新网关也被 SIGKILL
#       （掉电式），库已迁到新版本；再运行先回退——升级前的网关在当前库上起不来，才用快照换回——再升级成功；
#       换回快照的网关只有中断前的旧状态，同步时给到 A、B，A、B 拒收（重放老策略），签名器起来后照常；
#     A 新 qiaod 起来后安装器被 SIGKILL，新 qiaod 照常运行；期间 A 在本机撤回 B→A tcp/7000（本地拒绝），管理员发布
#       新策略、A 收到更新的证明；
#       再运行：新版本健康，继续完成而不回退，本地拒绝仍在，证明序号不倒退；
#     B 同样被杀，期间 B 撤回 A→B tcp/7001、收到又一版策略，然后新 qiaod 崩溃；再运行：回到 v0.9.0，旧 qiaod 在当前状态上正常，
#       不换回快照，本地拒绝仍在，证明序号不倒退；之后 B 正常升级；
#     S 升级；A 先给另一个平台的包：自检不过，不停服务、什么都不改，也不留解开的目录
#   3 版本上报与开机保护：网站设备页显示两台设备的版本；A 写出 guard.nft，nft -c 核对通过；升级新增的
#     qiao-guard.service 设为开机启动；qiaod 停着时保护表仍在；清掉规则表（模拟重启）后单元装回保护，qiaod 还没起
#   4 低于本机高水位（序号 1）拒绝，不停服务
#   5 合法回退：B 回到 v0.9.0（序号 3），设备页对 B 改为“程序版本未上报”，A→B 照常；
#     G 回到 v0.9.0：旧网关拒绝新库，健康检查不过 → 自动回到 rc.1，rc.1 在当前库上正常，不换回快照，本机高水位不前进
#   6 备份读回核验与维护页：版本、发布根指纹与已装清单序号、最近一次备份核验通过
#   7 退网（先撤销，再删密钥，CL-06）：A 在线退网，只等 5 秒 → 停了 qiaod、保护仍在、密钥与状态保留，退出码 3；
#     网站“待撤销”、qiao-admin pending 列出；A 再次退网并等撤销 → 管理员撤销 → A 收到签名的撤销状态后才撤保护、
#     擦除密钥；A 的旧状态副本连不上；卸载 A 的程序
#   8 B 先卸载程序（状态还在：留下 qiao-guard.service 并提示），再离线退网（网关不可达）→ 退出码 3，
#     提示与本机说明文件都写明待远端撤销
#   9 秘密
#
# 用法：test/integration/m3a/upgrade_lab.sh [证据输出目录]
# 可选环境变量：OLD_DIST、NEW_DIST 指向已有的发行构建输出（反复运行时省去构建）；OLD_COMMIT 旧版本的提交。
# 不给时在临时克隆里构建：旧版本取 OLD_COMMIT，候选版取 HEAD（工作区未提交的改动不在其中）。
set -euo pipefail
cd "$(dirname "$0")/../../.."
REPO="$PWD"
OUT="${1:-docs/evidence/M3-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/upgrade_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
source test/integration/lib/web.sh

OLD_V=v0.9.0
NEW_V=v1.0.0-rc.1
OLD_COMMIT="${OLD_COMMIT:-43bac46160c2b2e92070c8e9b9cf1f863c9233be}"
ARCH="linux-$(go env GOARCH)"
OTHER_ARCH=linux-arm64; [ "$ARCH" = linux-arm64 ] && OTHER_ARCH=linux-amd64
declare -A R NSH=([g]="$G" [s]="$S" [a]="$A" [b]="$B") COMP=([g]=qiao-gateway [s]=qiao-admin [a]=qiao-client [b]=qiao-client)
for h in g s a b; do R[$h]="$W/root-$h"; done
IB() { echo "${R[$1]}/usr/local/bin/$2"; }                      # 主机 程序 → 装好的程序（经 current 链到当前版本）
sctl() { "$W/svc/systemctl-$1" "${@:2}"; }                      # 主机 动作 单元：经桩操作服务
pidof_unit() { cat "$W/svc/$1.$2.pid" 2>/dev/null || true; }    # 主机 单元 → 桩记下的进程号
ctl() { local n="$1"; shift; local cmd="$1"; shift; in_ns "${NSH[$n]}" "$(IB "$n" qiaoctl)" "$cmd" --dir "$W/$n" --socket "$SOCKS/$n.sock" "$@"; }
problem() { ctl "$1" rules --json | jget proof_problem; }
wait_proof() { # 节点：等到有有效的状态证明（本机接口答不上来不算）
  local v
  for _ in $(seq 150); do
    v="$(ctl "$1" rules --json 2>/dev/null | jget proof_valid_until 2>/dev/null || true)"
    [ -n "$v" ] && [ "$v" != 0 ] && [ -z "$(problem "$1" 2>/dev/null || echo x)" ] && return 0; sleep 0.2
  done; return 1
}
schema() { python3 -c 'import sqlite3,sys;print(sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute("select max(version) from schema_migrations").fetchone()[0])' "$1"; }
seqof() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["sequence"])' "$1/release.json"; }
hw() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["state"]["sequence"])' "${R[$1]}/var/lib/qiao/installed/trust.json"; }  # 主机 → 本机高水位
cur() { readlink "${R[$1]}/opt/qiao/${COMP[$1]}/current"; }
gw_up() { for _ in $(seq 100); do in_ns "$S" bash -c "exec 3<>/dev/tcp/$GIP/8443" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
calls() { cat "$W/svc/$1.calls" 2>/dev/null | cut -d' ' -f2- || true; }   # 主机 → 桩收到的调用（不带时刻）
mark() { : >"$W/svc/$1.calls"; }                                         # 清空调用记录
cnt() { grep -oF -- "$1" "$W/page.html" | wc -l; }                          # 刚取的页面里某段文字出现几次
VERSTR="程序 <span class=\"mono nowrap\">$NEW_V</span>"

svc_cleanup() { for f in "$W"/svc/*.pid; do [ -f "$f" ] && kill_tree "$(cat "$f")"; done 2>/dev/null || true; }
trap 'svc_cleanup; lab_cleanup' EXIT

say "== 0 构建与签名"
build() { # 版本 提交 输出目录 [old：给旧提交配上当前的打包脚本]
  local v="$1" c="$2" out="$3" src="$W/src-$1"
  git clone -q "$REPO" "$src"
  git -C "$src" checkout -q "$c"
  if [ "${4:-}" = old ]; then
    git -C "$REPO" archive HEAD scripts/release | tar -x -C "$src"
    # 旧版本的客户端还没有开机保护单元
    python3 - "$src/scripts/release/relkit/main.go" <<'EOF'
import sys
p = sys.argv[1]; s = open(p).read()
old = 'units: []string{"qiaod.service", "qiao-guard.service"}'
assert s.count(old) == 1
open(p, "w").write(s.replace(old, 'units: []string{"qiaod.service"}').replace("（qiaod 与 qiao-guard.service）", "（qiaod）"))
EOF
    git -C "$src" add -A
    git -C "$src" -c user.name=lab -c user.email=lab@lab.invalid commit -qm "实验：给第 4C 批之后的提交配上发行构建脚本"
  fi
  (cd "$src" && RELEASE_VERSION="$v" RELEASE_OUT="$out" scripts/release/build.sh) >"$W/build-$v.log" 2>&1 || { tail -20 "$W/build-$v.log"; bad "构建 $v 失败"; exit 1; }
}
reuse() { cp -a "$1" "$2"; rm -rf "$2/roots" "$2"/release.json* "$2/allowed_signers"; }
if [ -n "${OLD_DIST:-}" ]; then reuse "$OLD_DIST" "$W/dist-old"; note "旧版本用给出的构建输出"; else build "$OLD_V" "$OLD_COMMIT" "$W/dist-old" old; note "旧版本 $OLD_V 构建自 ${OLD_COMMIT:0:12}（配当前的打包脚本，客户端包不含 qiao-guard.service）"; fi
if [ -n "${NEW_DIST:-}" ]; then reuse "$NEW_DIST" "$W/dist-new"; note "候选版用给出的构建输出"; else build "$NEW_V" "$(git rev-parse HEAD)" "$W/dist-new"; note "候选版 $NEW_V 构建自 HEAD $(git rev-parse --short=12 HEAD)"; fi
for d in old new; do
  v="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["version"])' "$W/dist-$d/BUILD-INFO.json")"
  c="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["commit"][:12])' "$W/dist-$d/BUILD-INFO.json")"
  note "dist-$d：$v，提交 $c"
done
head -c 32 /dev/urandom | base64 >"$W/pub.unlock"; chmod 600 "$W/pub.unlock"
PUB="$W/publisher"; PA=("$BIN/qiao-admin" release)
"${PA[@]}" init --dir "$PUB" --unlock-file "$W/pub.unlock" >"$W/pubinit.out"
RFP="$(grep -o 'SHA256:[0-9a-f]\{64\}' "$W/pubinit.out" | head -1)"
sign() { rm -rf "$2"; cp -a "$1" "$2"; "${PA[@]}" sign --dir "$PUB" --unlock-file "$W/pub.unlock" "$2" >>"$W/sign.out" 2>&1; }
sign "$W/dist-old" "$W/d1"; sign "$W/dist-new" "$W/d2"; sign "$W/dist-old" "$W/d3"
[ "$(seqof "$W/d1") $(seqof "$W/d2") $(seqof "$W/d3")" = "1 2 3" ] && ok "发布者签出三份清单：序号 1 $OLD_V、序号 2 $NEW_V、序号 3 $OLD_V（合法回退）；发布根指纹 ${RFP:0:23}…" || bad "签名：$(tail -3 "$W/sign.out")"
# 升级用的 qiao-install：从候选版的网关包里取出，取之前用 sha256sum 对照清单（清单的签名由 qiao-install 自己再核）
PKG="qiao-gateway_${NEW_V}_${ARCH}.tar.gz"
WANT="$(python3 -c 'import json,sys;print([f["sha256"] for f in json.load(open(sys.argv[1]))["files"] if f["name"]==sys.argv[2]][0])' "$W/d2/release.json" "$PKG")"
[ "$(sha256sum "$W/d2/$PKG" | cut -d' ' -f1)" = "$WANT" ] || { bad "$PKG 与清单不符"; exit 1; }
mkdir -p "$W/inst"; tar -xzf "$W/d2/$PKG" -C "$W/inst"
NI="$W/inst/${PKG%.tar.gz}/bin/qiao-install"
"$NI" version | grep -q " $NEW_V " && ok "取出候选版的 qiao-install（$("$NI" version)）" || bad "qiao-install 版本不对：$("$NI" version)"

say "== 1 用 $OLD_V 搭网"
for h in g s a b; do
  r="$(rc "$NI" install --root "${R[$h]}" --component "${COMP[$h]}" --platform "$ARCH" --release-root-fingerprint "$RFP" "$W/d1")"
  [ "$r" = 0 ] || bad "$h 装 ${COMP[$h]}：$(tail -2 "$W/last.out")"
done
[ "$(cur g) $(cur s) $(cur a) $(cur b)" = "releases/$OLD_V releases/$OLD_V releases/$OLD_V releases/$OLD_V" ] && ok "四台主机从序号 1 的清单装上 $OLD_V（首次安装核对发布根指纹）" || bad "安装：$(cur g) $(cur s) $(cur a) $(cur b)"
"$(IB a qiaod)" version | grep -q " $OLD_V " && ok "装好的程序报出 $OLD_V（$("$(IB a qiaod)" version | cut -d' ' -f1-2)）" || bad "装好的 qiaod 版本不对"

# systemctl 桩：每台主机一份
mkdir -p "$W/svc"
mkshim() { # 主机 命名空间 状态目录 隧道监听地址 本机组件的状态目录名（client、gateway、admin）
  cat >"$W/svc/systemctl-$1" <<EOF
#!/bin/bash
# 实验网的 systemctl 桩（主机 $1）
H=$1; NS=$2; ROOT=${R[$1]}; SD=$3; LISTEN=$4; OWN=$5; W=$W; SOCKS=$SOCKS; GIP=$GIP
EOF
  cat >>"$W/svc/systemctl-$1" <<'EOF'
echo "$(date +%s%3N) $*" >>"$W/svc/$H.calls"
act="${1:-}"; unit="${2:-}"; pidf="$W/svc/$H.$unit.pid"
# 进程被杀后可能成为僵尸（容器的 1 号进程不回收），kill -0 仍然成功；systemd 知道主进程已退出，这里按状态 Z 判为不在运行
alive() { [ -s "$pidf" ] || return 1; local p; p="$(cat "$pidf")"; kill -0 "$p" 2>/dev/null && [ "$(awk '{print $3}' "/proc/$p/stat" 2>/dev/null)" != Z ]; }
# 本机组件的状态目录换成实验网目录；别的组件的状态目录在这台主机上不存在（例如签名器单元的“不在网关主机上”条件）
mapp() { sed -E -e "s#/usr/local/bin/#$ROOT/usr/local/bin/#g" -e "s#/var/lib/qiao/$OWN([/ ]|\$)#$SD\1#g" -e "s#/var/lib/qiao/(client|gateway|admin)#$W/svc/absent-$H/\1#g" -e "s#%d/unlock#$W/unlock#g" -e "s#/usr/sbin/nft#nft#g"; }
case "$act" in
daemon-reload|enable|disable) exit 0 ;;
is-active) if alive; then echo active; exit 0; fi; echo inactive; exit 3 ;;
show) pidf="$W/svc/$H.${@: -1}.pid"; if alive; then cat "$pidf"; else echo 0; fi; exit 0 ;;   # 只支持 show -p MainPID --value 单元
stop)
  if alive; then
    p="$(cat "$pidf")"; kill -TERM "$p" 2>/dev/null
    for _ in $(seq 150); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$p" 2>/dev/null
  fi
  rm -f "$pidf"; exit 0 ;;
start)
  uf="$ROOT/etc/systemd/system/$unit"
  [ -f "$uf" ] || { echo "Unit $unit not found." >&2; exit 5; }
  while read -r c; do   # ConditionPathExists 不满足时 systemd 跳过单元，start 照样返回成功
    c="$(echo "$c" | mapp)"
    if [ "${c#!}" != "$c" ]; then [ -e "${c#!}" ] && exit 0; else [ -e "$c" ] || exit 0; fi
  done < <(sed -n 's/^ConditionPathExists=//p' "$uf")
  cmd="$(sed -n 's/^ExecStart=//p' "$uf" | mapp)"
  extra=""
  case "$unit" in
  qiaod.service) extra="--listen $LISTEN --sync-interval 3s --probe-interval 1s --socket $SOCKS/$H.sock" ;;
  qiao-signer.service) extra="--bootstrap $W/g/bootstrap.json --interval 3s" ;;
  qiao-gateway.service) "$ROOT/usr/local/bin/qiao-gateway" serve -h 2>&1 | grep -q -- -install-root && extra="--install-root $ROOT" ;;
  esac
  if grep -q '^Type=oneshot' "$uf"; then ip netns exec "$NS" $cmd $extra >>"$W/svc/$H.$unit.log" 2>&1; exit $?; fi
  alive && exit 0
  rm -f "$pidf"
  setsid bash -c "echo \$\$ >'$pidf'; exec ip netns exec '$NS' $cmd $extra" >>"$W/svc/$H.$unit.log" 2>&1 </dev/null &
  for _ in $(seq 100); do [ -s "$pidf" ] && break; sleep 0.02; done
  # 实验：新程序起来之后杀掉调用者（qiao-install），模拟切换途中被 SIGKILL（T13）。
  # 标记 “tcp 地址 端口”：等新程序开始监听；“sleep 秒数”：等这么久（调用者在等本命令返回，等多久都不会越过这一步）
  if [ -f "$W/svc/$H.kill-after-start" ]; then
    read -r how x y <"$W/svc/$H.kill-after-start"; rm -f "$W/svc/$H.kill-after-start"
    case "$how" in
    tcp) for _ in $(seq 150); do ip netns exec "$NS" bash -c "exec 3<>/dev/tcp/$x/$y" 2>/dev/null && break; sleep 0.1; done ;;
    sleep) sleep "$x" ;;
    esac
    kill -KILL "$PPID"
  fi
  exit 0 ;;
*) echo "桩不支持：$*" >&2; exit 1 ;;
esac
EOF
  chmod +x "$W/svc/systemctl-$1"
}
mkshim g "$G" "$W/g" "$GIP:4242" gateway; mkshim s "$S" "$W/s" - admin; mkshim a "$A" "$W/a" "$AIP:4242" client; mkshim b "$B" "$W/b" "$BIP:4242" client

printf 'unlock-%s' "$(head -c 12 /dev/urandom | base64)" >"$W/unlock"; chmod 600 "$W/unlock"
ADM=(in_ns "$S" "$(IB s qiao-admin)")
"${ADM[@]}" init "${AF[@]}" >"$W/init.out"
FP="$(sed -n 's/^信任根指纹：//p' "$W/init.out")"
GWI=(in_ns "$G" "$(IB g qiao-install)" gateway --dir "$W/g" --unlock-file "$W/unlock")
GW=(in_ns "$G" "$(IB g qiao-gateway)")
"${GWI[@]}" --trust "$W/s/trust.json" --trust-fingerprint "$FP" --listen "$GIP:8443" --public-url "https://$GIP:8443" --tunnel-listen "$GIP:4242" >"$W/gwi.out"
"${ADM[@]}" gateway-cert "${AF[@]}" --pub "$W/g/gateway-tunnel.pub" --out "$W/gw.crt" >"$W/gwcert.out"
"${GWI[@]}" --tunnel-cert "$W/gw.crt" >"$W/gwi2.out"
web_setup
sctl g start qiao-gateway.service; gw_up || bad "网关没有起来：$(tail -3 "$W/svc/g.qiao-gateway.service.log")"
enroll_h() { # 节点：用装好的 qiao-install 入网
  local n="$1" d="$W/$1"
  "${GW[@]}" invite --dir "$W/g" --out "$d.invite" >/dev/null
  local inst=(in_ns "${NSH[$n]}" "$(IB "$n" qiao-install)" client --dir "$d" --unlock-file "$W/unlock")
  [ "$(rc "${inst[@]}" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$d.invite" --name "node-$n")" = 3 ] || { bad "$n 提交申请：$(tail -2 "$W/last.out")"; return; }
  local st; st="$(ctl "$n" status --json || true)"
  "${ADM[@]}" approve "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id "$(echo "$st" | jget enrollment_id)" --fingerprint "$(echo "$st" | jget fingerprint)" >/dev/null
  [ "$(rc "${inst[@]}")" = 0 ] || bad "$n 领取身份：$(tail -2 "$W/last.out")"
  st="$(ctl "$n" status --json)"
  DEV[$n]="$(echo "$st" | jget device_id)"; VIP[$n]="$(echo "$st" | jget virtual_ip)"
}
enroll_h a; enroll_h b
sctl s start qiao-signer.service; sctl a start qiaod.service; sctl b start qiaod.service
wait_proof a && wait_proof b && ok "旧版本的网关、签名器、A、B 经桩按单元文件启动，A、B 拿到状态证明" || bad "A、B 没有拿到状态证明"
grant a b 22 >/dev/null && ok "A→B tcp/22 已授权" || bad "A→B 授权失败"
GBA="$(grant b a 7000)" && GAB="$(grant a b 7001)" && ok "B→A tcp/7000、A→B tcp/7001 已授权（第 2 步分别由 A、B 在升级中断期间撤回）" || bad "第二、三条授权失败"
mkdir -p "$W/ssh" /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/host"; ssh-keygen -q -t ed25519 -N '' -f "$W/ssh/id"
cp "$W/ssh/id.pub" "$W/ssh/authorized_keys"; chmod 600 "$W/ssh/authorized_keys"
ip netns exec "$B" /usr/sbin/sshd -D -e -p 22 -o "ListenAddress=${VIP[b]}" -h "$W/ssh/host" -o "AuthorizedKeysFile=$W/ssh/authorized_keys" \
  -o PidFile=none -o UsePAM=no -o StrictModes=no -o PasswordAuthentication=no 2>>"$W/sshd.log" & PIDS+=($!)
SSH=(in_ns "$A" ssh -i "$W/ssh/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5
  -o ServerAliveInterval=2 -o ServerAliveCountMax=15 -o LogLevel=ERROR "root@${VIP[b]}")
for _ in $(seq 30); do [ "$("${SSH[@]}" 'echo qiao-ssh-ok' 2>/dev/null)" = qiao-ssh-ok ] && break; sleep 0.5; done
# 长会话：B 每 0.1 秒输出一行，A 一侧给每行记下收到的时刻；间隔按收到的时刻算（B 侧的时刻在断开期间照样前进，不能用）
( "${SSH[@]}" 'while true; do date +%s%3N; sleep 0.1; done' 2>/dev/null | python3 -u -c 'import sys,time
for l in sys.stdin: print(int(time.time()*1000), l.strip(), flush=True)' >"$W/ssh.stream" ) & SSHLONG=$!; PIDS+=($SSHLONG)
sleep 2
[ "$(wc -l <"$W/ssh.stream")" -gt 5 ] && ok "A→B 的 SSH 长会话在持续输出（保活每 2 秒一次，15 次无应答即断）" || bad "SSH 长会话没有输出"

say "== 2 先网关后端点滚动升级到 $NEW_V"
: >"$W/phases"
# 每段开始前等 SSH 输出恢复流动（再多出 5 行，最多 30 秒），上一段的停顿不延续到这一段
flowing() { local n; n="$(wc -l <"$W/ssh.stream")"; for _ in $(seq 150); do [ "$(wc -l <"$W/ssh.stream")" -ge "$((n + 5))" ] && return 0; sleep 0.2; done; return 0; }
phase() { [ "$2" = begin ] && flowing; echo "$1 $2 $(ms)" >>"$W/phases"; }   # 名称 begin|end
up() { # 主机 发行目录 [其他参数]：用取出的 qiao-install 在该主机上升级；输出在 $W/last.out，打印退出码
  local h="$1" d="$2"; shift 2
  local extra=(); [ "${COMP[$h]}" = qiao-client ] && extra=(--socket "$SOCKS/$h.sock")
  rc in_ns "${NSH[$h]}" "$NI" upgrade --root "${R[$h]}" --component "${COMP[$h]}" --state-dir "$W/$h" --systemctl "$W/svc/systemctl-$h" "${extra[@]}" "$@" "$d"
}
pseq() { ctl "$1" peers --json 2>/dev/null | jget proof_sequence 2>/dev/null || echo 0; }   # 节点 → 本机已接受的证明序号
wait_version() { for _ in $(seq 40); do [ "$(ctl "$1" peers --json 2>/dev/null | jget version 2>/dev/null)" = "$2" ] && return 0; sleep 0.5; done; return 1; }
wait_seq_gt() { for _ in $(seq 40); do [ "$(pseq "$1")" -gt "$2" ] && return 0; sleep 0.5; done; return 1; }
perr() { ctl "$1" peers --json 2>/dev/null | jget last_sync_error 2>/dev/null || true; }   # 节点 → 最近一次同步失败的原因
pver() { ctl "$1" peers --json 2>/dev/null | jget policy_version 2>/dev/null || echo 0; }    # 节点 → 本机执行的策略版本
bump_policy() { # 端口：在默认的“都可以申请”之外加一条具体规则，让中央状态前进一版（不收紧任何访问）
  cat >"$W/p-$1.json" <<JSON
{"rules":[{"src":"*","dst":"*","proto":"any","port":"*"},{"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":$1}]}
JSON
  "${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$W/p-$1.json" >"$W/policy-$1.out" 2>&1
}
J="${R[g]}/var/lib/qiao/installed/upgrade-qiao-gateway.json"
phase G begin
echo "tcp $GIP 8443" >"$W/svc/g.kill-after-start"
r="$(up g "$W/d2")"; cp "$W/last.out" "$OUT/upgrade-gateway-killed.txt"
# 新网关还在时管理员发布新策略，A、B 收到；随后签名器停下，网关换回快照后手里只有中断前的旧状态，同步时给到 A、B（T13“恢复并重放老策略”）
Q0="$(pseq a)"
bump_policy 9999 && wait_seq_gt a "$Q0" && wait_seq_gt b "$Q0" \
  && ok "安装器被杀、新网关还在运行时，管理员发布新策略，A、B 收到更新的证明（序号 $Q0 → $(pseq a)，策略第 $(pver a) 版）" || bad "G 中断期间的新策略：$(tail -2 "$W/policy-9999.out")"
Q1="$(pseq a)"; QV="$(pver a)"
sctl s stop qiao-signer.service
kill -KILL "$(pidof_unit g qiao-gateway.service)" 2>/dev/null || true   # 掉电式中断：新网关也没了
SNAP="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["snapshot"])' "$J" 2>/dev/null || true)"
[ "$r" = 137 ] && [ -f "$J" ] && [ "$(cur g)" = "releases/$NEW_V" ] && ok "G 第一次升级在新网关起来后，安装器与新网关都被 SIGKILL（退出码 137）：留下升级日志，current 已指向 $NEW_V" || bad "SIGKILL：退出码 $r，日志 $([ -f "$J" ] && echo 有 || echo 无)，current $(cur g)"
S_NEW="$(schema "$W/g/gateway.db")"; S_OLD="$(schema "${R[g]}/$SNAP/gateway.db" 2>/dev/null || echo ?)"
[ -n "$SNAP" ] && [ "$S_NEW" -gt "$S_OLD" ] 2>/dev/null && ok "被杀时新网关已把库迁到第 $S_NEW 版；快照里的库是第 $S_OLD 版" || bad "库的版本：现在 $S_NEW，快照 $S_OLD"
r="$(up g "$W/d2" --health-timeout 20s)"; cp "$W/last.out" "$OUT/upgrade-gateway-recover.txt"
grep -q "发现上次没有完成的升级" "$W/last.out" && grep -q "新版本没有在正常运行，先回到 $OLD_V" "$W/last.out" && grep -q "升级前的版本 $OLD_V 在当前状态上没通过健康检查" "$W/last.out" \
  && grep -q "已回到 $OLD_V，状态目录已从快照 .* 恢复" "$W/last.out" && ! grep -q "注意：恢复快照后" "$W/last.out" \
  && ok "再运行先按升级日志回退：升级前的网关拒绝第 $S_NEW 版的库，才用快照换回，在第 $S_OLD 版的库上通过了健康检查" || bad "中断恢复：$(head -8 "$W/last.out")"
[ "$r" = 0 ] && grep -q "已升级：qiao-gateway $OLD_V → $NEW_V" "$W/last.out" && [ ! -f "$J" ] && [ "$(schema "$W/g/gateway.db")" = "$S_NEW" ] \
  && ok "接着升级成功，升级日志清掉，库在第 $S_NEW 版（$(grep -o '用了 .*' "$W/last.out")）" || bad "恢复后升级：退出码 $r：$(tail -3 "$W/last.out")"
[ "$(grep -c 'start qiao-gateway.service' "$W/svc/g.calls")" -ge 5 ] && note "桩记下的网关启动：$(grep -c 'start qiao-gateway.service' "$W/svc/g.calls") 次（旧、新被杀、旧在新库上、旧在快照上、新）"
sleep 8   # 端点同步两轮以上
[ "$(pseq a)" = "$Q1" ] && [ "$(pseq b)" = "$Q1" ] && [ "$(pver a)" = "$QV" ] && [ "$(pver b)" = "$QV" ] && perr a | grep -Eq '策略版本低于本机已接受的版本|低于已见过的权威版本' && perr b | grep -Eq '策略版本低于本机已接受的版本|低于已见过的权威版本' \
  && ok "网关换回快照后给出中断前的旧状态（序号 $Q0）：A、B 都拒收（$(perr a | sed 's/^[^:]*: //' | trunc 60)），仍是序号 $Q1、策略第 $QV 版（T13）" \
  || bad "重放旧状态：A 序号 $(pseq a) 策略 $(pver a)，B 序号 $(pseq b) 策略 $(pver b)；A 记下：$(perr a)"
sctl s start qiao-signer.service
for _ in $(seq 40); do [ -z "$(perr a)" ] && [ -z "$(perr b)" ] && break; sleep 0.5; done
[ -z "$(perr a)" ] && [ -z "$(perr b)" ] && [ "$(pseq a)" -ge "$Q1" ] && ok "签名器起来重新推送后，A、B 照常同步（序号 $(pseq a)）" || bad "签名器重新推送后：A 记下 $(perr a)，序号 $(pseq a)"
phase G end
phase S begin
r="$(up s "$W/d2")"; cp "$W/last.out" "$OUT/upgrade-admin.txt"
[ "$r" = 0 ] && grep -q "已升级：qiao-admin $OLD_V → $NEW_V" "$W/last.out" && ok "签发端升级（签名器连续运行 3 秒算健康）" || bad "签发端升级：$(tail -3 "$W/last.out")"
phase S end
phase A begin
mark a
r="$(up a "$W/d2" --platform "$OTHER_ARCH")"; cp "$W/last.out" "$OUT/upgrade-client-wrong-platform.txt"
mkdir -p "$W/other"; tar -xzf "$W/d2/qiao-client_${NEW_V}_${OTHER_ARCH}.tar.gz" -C "$W/other"
if "$W/other/qiao-client_${NEW_V}_${OTHER_ARCH}/bin/qiaod" version >/dev/null 2>&1; then
  note "本机能运行 $OTHER_ARCH 程序，自检不过的情形未执行"
else
  [ "$r" != 0 ] && grep -q "自检" "$W/last.out" && ! calls a | grep -q '^stop' && [ "$(cur a)" = "releases/$OLD_V" ] && [ ! -e "${R[a]}/opt/qiao/qiao-client/releases/$NEW_V" ] \
    && ok "A 给了 $OTHER_ARCH 的包：自检不过，没有停服务、current 不变、不留解开的目录（$(grep -o '自检不过.*' "$W/last.out" | head -1 | trunc 60)…）" || bad "自检不过：退出码 $r，调用 $(calls a | tr '\n' ' ')，current $(cur a)"
fi
JA="${R[a]}/var/lib/qiao/installed/upgrade-qiao-client.json"; JB="${R[b]}/var/lib/qiao/installed/upgrade-qiao-client.json"
P0="$(pseq a)"
echo "sleep 3" >"$W/svc/a.kill-after-start"
r="$(up a "$W/d2")"; cp "$W/last.out" "$OUT/upgrade-client-killed.txt"
[ "$r" = 137 ] && [ -f "$JA" ] && wait_version a "$NEW_V" && ok "A 的升级在新 qiaod 起来后被 SIGKILL（退出码 137）：留下升级日志，新 qiaod（$NEW_V）照常运行" || bad "A 被杀：退出码 $r，日志 $([ -f "$JA" ] && echo 有 || echo 无)"
grep -q "新增的单元 qiao-guard.service 已设为开机启动" "$W/last.out" && calls a | grep -q '^enable qiao-guard.service' && ok "被杀之前已把新版本新增的 qiao-guard.service 设为开机启动" || bad "没有设 qiao-guard.service 开机启动"
ctl a withdraw --id "$GBA" >/dev/null && wait_row b out "$GBA" effective false 15 && ok "中断期间 A 在本机撤回 B→A tcp/7000（本地拒绝），B 收到撤回" || bad "A 撤回：$(row b out "$GBA" state)"
bump_policy 9998 && wait_seq_gt a "$P0" && ok "中断期间管理员发布新策略，新 qiaod 收到更新的证明（序号 $P0 → $(pseq a)，策略第 $(pver a) 版）" || bad "中断期间的新策略：$(tail -2 "$W/policy-9998.out")"
P1="$(pseq a)"; V1="$(pver a)"
mark a
r="$(up a "$W/d2")"; cp "$W/last.out" "$OUT/upgrade-client-continue.txt"
[ "$r" = 0 ] && grep -q "新版本 $NEW_V 在运行且通过健康检查：继续完成这次升级，没有回退" "$W/last.out" && grep -q "已是 $NEW_V，没有改动" "$W/last.out" \
  && [ ! -f "$JA" ] && ! calls a | grep -q '^stop' && [ "$(hw a)" = 2 ] \
  && ok "再运行：新 qiaod 在运行且健康，继续完成升级，没有停服务、没有回退、状态目录没动；本机高水位前进到 2" || bad "A 继续完成：退出码 $r：$(head -6 "$W/last.out")"
P2="$(pseq a)"
[ "$(row a in "$GBA" state)" = withdrawn ] && [ "$(row b out "$GBA" effective)" = false ] && [ "$P1" -gt "$P0" ] && [ "$P2" -ge "$P1" ] && [ "$(pver a)" -ge "$V1" ] \
  && ok "继续完成后 A 的本地拒绝仍在；证明序号与策略版本没有倒退（序号：中断前 $P0，中断期间 $P1，之后 $P2；策略第 $(pver a) 版）（T13）" || bad "A：撤回 $(row a in "$GBA" state)，序号 $P0→$P1→$P2，策略 $V1→$(pver a)"
phase A end
phase B中断 begin
P0="$(pseq b)"
echo "sleep 3" >"$W/svc/b.kill-after-start"
r="$(up b "$W/d2")"; cp "$W/last.out" "$OUT/upgrade-client-b-killed.txt"
[ "$r" = 137 ] && [ -f "$JB" ] && wait_version b "$NEW_V" && ok "B 的升级同样被 SIGKILL，新 qiaod 照常运行" || bad "B 被杀：退出码 $r"
ctl b withdraw --id "$GAB" >/dev/null && wait_row a out "$GAB" effective false 15 && ok "中断期间 B 在本机撤回 A→B tcp/7001（本地拒绝），A 收到撤回" || bad "B 撤回：$(row a out "$GAB" state)"
bump_policy 9997 && wait_seq_gt b "$P0" && ok "中断期间管理员再发布新策略，B 的新 qiaod 收到更新的证明（序号 $P0 → $(pseq b)，策略第 $(pver b) 版）" || bad "中断期间的新策略：$(tail -2 "$W/policy-9997.out")"
P1="$(pseq b)"; V1="$(pver b)"
kill -KILL "$(pidof_unit b qiaod.service)"   # 新 qiaod 崩溃
r="$(up b "$W/d1")"; cp "$W/last.out" "$OUT/upgrade-client-b-recover.txt"   # 只做恢复：序号 1 的清单就是升级前的版本
[ "$r" = 0 ] && grep -q "新版本没有在正常运行，先回到 $OLD_V" "$W/last.out" && grep -q "已回到 $OLD_V：升级前的版本在当前状态上运行正常，状态目录没有换回快照" "$W/last.out" \
  && [ ! -f "$JB" ] && [ "$(cur b)" = "releases/$OLD_V" ] && ok "再运行：新 qiaod 已不在，回到 $OLD_V；升级前的 qiaod 在当前状态上正常，没有换回快照" || bad "B 恢复：退出码 $r：$(head -6 "$W/last.out")"
wait_proof b || true; P2="$(pseq b)"
[ "$(row b in "$GAB" state)" = withdrawn ] && [ "$(row a out "$GAB" effective)" = false ] && [ "$P1" -gt "$P0" ] && [ "$P2" -ge "$P1" ] && [ "$(pver b)" -ge "$V1" ] \
  && ok "回退后 B（$OLD_V）的本地拒绝仍在；证明序号与策略版本没有倒退（序号：中断前 $P0，中断期间 $P1，之后 $P2；策略第 $(pver b) 版）（T13）" || bad "B：撤回 $(row b in "$GAB" state)，序号 $P0→$P1→$P2，策略 $V1→$(pver b)"
phase B中断 end
phase B begin
r="$(up b "$W/d2")"; cp "$W/last.out" "$OUT/upgrade-client-b.txt"
[ "$r" = 0 ] && grep -q "已升级：qiao-client $OLD_V → $NEW_V" "$W/last.out" && ok "B 正常升级成功（$(grep -o '用了 .*' "$W/last.out")）" || bad "B 升级：$(tail -3 "$W/last.out")"
phase B end
sleep 3
N1="$(wc -l <"$W/ssh.stream")"; sleep 1
kill -0 "$SSHLONG" 2>/dev/null && [ "$(wc -l <"$W/ssh.stream")" -gt "$N1" ] && ok "SSH 长会话经过整个滚动升级仍在，升级后照常输出" || bad "SSH 长会话断了"
python3 - "$W/ssh.stream" "$W/phases" >"$W/gaps.txt" <<'EOF'
import sys
arr = [int(l.split()[0]) for l in open(sys.argv[1]) if l.split() and l.split()[0].isdigit()]
t = {}
for line in open(sys.argv[2]):
    n, k, v = line.split(); t.setdefault(n, {})[k] = int(v)
# 与该期间有重叠的相邻两行之间的间隔都算进去：跨入、跨出该期间的停顿不漏掉（两段相连的停顿会同时记在两个期间里）
for n, d in t.items():
    t0, t1 = d["begin"], d["end"]
    gap = max((b - a for a, b in zip(arr, arr[1:]) if b >= t0 and a <= t1), default=-1)
    print(n, gap, round((t1 - t0) / 1000, 1))
EOF
while read -r n gap dur; do
  note "升级 $n 期间（$dur 秒）SSH 输出在 A 一侧的最长间隔（含跨入、跨出这段时间的）：$gap 毫秒"
done <"$W/gaps.txt"
cp "$W/gaps.txt" "$OUT/upgrade-ssh-gaps.txt"
kill_tree "$SSHLONG"

say "== 3 版本上报与开机保护"
[ "$(login adm admin@corp.test)" = "303 $URL/overview" ] || bad "管理员登录网站"
for _ in $(seq 30); do page adm /devices >"$W/page.html"; [ "$(cnt "$VERSTR")" = 2 ] && break; sleep 0.5; done
[ "$(cnt "$VERSTR")" = 2 ] && ok "网站设备页：A、B 的在线状态下面显示程序 $NEW_V（设备上报，未签名）" || bad "设备页没有显示版本"
[ "$(ctl a peers --json | jget version)" = "$NEW_V" ] && ok "本机接口报出运行中的 qiaod 版本 $NEW_V（升级的健康检查据此确认）" || bad "本机接口报的版本：$(ctl a peers --json | jget version)"
[ -f "$W/a/guard.nft" ] && in_ns "$A" nft -c -f "$W/a/guard.nft" && ok "A 的 qiaod 写出开机保护规则 guard.nft，nft -c 核对通过" || bad "guard.nft 缺失或 nft 不接受"
cp "$W/a/guard.nft" "$OUT/upgrade-guard.nft"
sctl a stop qiaod.service
in_ns "$A" nft list table inet qiao_guard >/dev/null 2>&1 && ok "qiaod 停着时保护表仍在（升级全程不撤，L140）" || bad "qiaod 停止后保护表没了"
in_ns "$A" nft delete table inet qiao_guard
sctl a start qiao-guard.service
in_ns "$A" nft list table inet qiao_guard >/dev/null 2>&1 && [ -z "$(pidof_unit a qiaod.service)" ] && ok "清掉保护表（模拟重启后的空规则集）后 qiao-guard.service 从 guard.nft 装回保护，此时 qiaod 还没起" || bad "开机单元没有装回保护"
sctl a start qiaod.service; wait_proof a || bad "A 重新起来后没有拿到证明"

say "== 4 低于本机高水位"
mark a
r="$(up a "$W/d1")"; cp "$W/last.out" "$OUT/upgrade-below-highwater.txt"
[ "$r" != 0 ] && grep -q "序号" "$W/last.out" && ! calls a | grep -q '^stop' && [ "$(cur a)" = "releases/$NEW_V" ] \
  && ok "序号 1 的清单（本机高水位 $(hw a)）被拒，没有停服务：$(grep -o '序号.*' "$W/last.out" | head -1 | trunc 50)" || bad "低于高水位：退出码 $r：$(tail -2 "$W/last.out")"

say "== 5 合法回退"
r="$(up b "$W/d3")"; cp "$W/last.out" "$OUT/upgrade-client-rollback.txt"
[ "$r" = 0 ] && grep -q "注意：这是回退（$NEW_V → $OLD_V）" "$W/last.out" && [ "$(cur b)" = "releases/$OLD_V" ] && [ "$(hw b)" = 3 ] \
  && ok "B 按序号 3 的清单回到 $OLD_V（发布者为旧载荷签的更高序号清单；本机高水位前进到 3）" || bad "B 回退：退出码 $r：$(tail -3 "$W/last.out")"
readlink "/proc/$(pidof_unit b qiaod.service)/exe" | grep -q "releases/$OLD_V/" && ok "B 上在运行的 qiaod 是 $OLD_V 的程序" || bad "B 上运行的程序：$(readlink "/proc/$(pidof_unit b qiaod.service)/exe")"
for _ in $(seq 30); do page adm /devices >"$W/page.html"; grep -q "程序版本未上报" "$W/page.html" && break; sleep 0.5; done
[ "$(cnt "程序版本未上报")" = 1 ] && [ "$(cnt "$VERSTR")" = 1 ] \
  && ok "设备页：B 改为“程序版本未上报”（旧程序不报版本，不再显示之前报的），A 仍是 $NEW_V" || bad "设备页的版本没有更新"
wait_proof b || bad "B 回退后没有拿到证明"
[ "$("${SSH[@]}" 'echo qiao-ssh-ok' 2>&1)" = qiao-ssh-ok ] && ok "新旧版本混跑：A（$NEW_V）→ B（$OLD_V）新建 SSH 成功" || bad "回退后 A→B SSH 失败"
r="$(up g "$W/d3" --health-timeout 20s)"; cp "$W/last.out" "$OUT/upgrade-gateway-rollback-refused.txt"
grep -q "数据库模式版本高于本程序" "$W/svc/g.qiao-gateway.service.log" && ok "G 按序号 3 回到 $OLD_V：旧网关拒绝打开第 $S_NEW 版的库（日志：$(grep -o '数据库模式版本高于本程序[^"]*' "$W/svc/g.qiao-gateway.service.log" | tail -1 | trunc 40)）" || bad "网关日志里没有拒绝新库"
[ "$r" = 1 ] && grep -q "已回到 $NEW_V：升级前的版本在当前状态上运行正常，状态目录没有换回快照" "$W/last.out" && [ "$(cur g)" = "releases/$NEW_V" ] && [ "$(hw g)" = 2 ] && [ ! -f "$J" ] \
  && ok "健康检查不过 → 自动回到 $NEW_V；旧网关没改动库，$NEW_V 在当前库上正常，不用换回快照；本机高水位仍是 2" || bad "网关回退：退出码 $r，current $(cur g)，高水位 $(hw g)：$(tail -2 "$W/last.out")"
# 控制接口只用混合后量子密钥交换（ADR 0023），本机的 curl（OpenSSL 3.0）连不上；经 qiao-admin 与网站核对
page adm /maintenance >"$W/page.html"
"${ADM[@]}" pending "${AF[@]}" --bootstrap "$W/g/bootstrap.json" >/dev/null 2>&1 && grep -q ">$NEW_V<" "$W/page.html" && wait_proof a \
  && ok "网关回到 $NEW_V 后照常服务：签发端能调用控制接口，网站报出 $NEW_V，A 照常拿到证明" || bad "网关回退后不正常"

say "== 6 备份读回核验与维护页"
"${GW[@]}" backup --dir "$W/g" --unlock-file "$W/unlock" --out "$W/gw.bak" >"$W/backup.out" 2>&1 && grep -q "读回核验：通过" "$W/backup.out" \
  && ok "qiao-gateway backup 写完即读回核验：$(grep -o '读回核验：通过（.*）' "$W/backup.out")" || bad "备份：$(tail -2 "$W/backup.out")"
page adm /maintenance >"$W/page.html"
grep -q ">$NEW_V<" "$W/page.html" && grep -q "$RFP" "$W/page.html" && grep -q "序号 2，最低安全版本 $OLD_V" "$W/page.html" && grep -q '读回核验 <span class="chip ok">通过</span>' "$W/page.html" \
  && ok "维护页：网关 $NEW_V、发布根指纹、已装清单序号 2 与最低安全版本、最近一次备份读回核验通过" || bad "维护页内容不对"
! sed -n '/<main>/,/<\/main>/p' "$W/page.html" | grep -q '<form' && ok "维护页只显示与说明，没有执行升级的表单" || bad "维护页上有表单"

say "== 7 A 在线退网"
sctl a stop qiaod.service; cp -a "$W/a" "$W/a-copy"; sctl a start qiaod.service; wait_proof a || true   # 留一份退网前的状态（模拟被拷走的磁盘）
mark a
LEAVE_A=(in_ns "$A" "$NI" leave --root "${R[a]}" --dir "$W/a" --unlock-file "$W/unlock" --systemctl "$W/svc/systemctl-a" --yes)
r="$(rc "${LEAVE_A[@]}" --wait-revoke 5s)"; cp "$W/last.out" "$OUT/leave-wait-timeout.txt"
[ "$r" = 3 ] && grep -q "✓ 网关已记下退网申请" "$W/last.out" && grep -q "内没有确认撤销" "$W/last.out" && ! grep -q "出站保护已撤" "$W/last.out" \
  && [ -f "$W/a/auth.key" ] && in_ns "$A" nft list table inet qiao_guard >/dev/null 2>&1 && [ -z "$(pidof_unit a qiaod.service)" ] \
  && ok "A 退网只等 5 秒、管理员没撤销：退出码 3，qiaod 已停，出站保护仍在，密钥与状态目录保留（CL-06 先撤销再删密钥）" || bad "A 等撤销超时：退出码 $r：$(tail -3 "$W/last.out")"
[ "$(calls a | tr '\n' ' ')" = "stop qiaod.service disable qiaod.service disable qiao-guard.service " ] && ok "桩记下：先停 qiaod，取消 qiaod 与 qiao-guard 的开机启动" || bad "桩的调用：$(calls a | tr '\n' ' ')"
page adm /devices >"$W/page.html"
grep -q "已申请退网 · 待撤销" "$W/page.html" && grep -q "待撤销的退网设备" "$W/page.html" && ok "网站设备页标出“已申请退网 · 待撤销”，导航角标说明有待撤销的退网设备" || bad "网站没有列出待撤销"
"${ADM[@]}" pending "${AF[@]}" --bootstrap "$W/g/bootstrap.json" >"$OUT/leave-admin-pending.txt" 2>&1
grep -q "申请退网、等待撤销的设备" "$OUT/leave-admin-pending.txt" && grep -q "${DEV[a]}" "$OUT/leave-admin-pending.txt" && ok "qiao-admin pending 列出 A 的退网申请" || bad "qiao-admin pending 没有列出"
# 再次退网，这次等撤销；等它进入等待后管理员撤销
mark a
( set +e; "${LEAVE_A[@]}" --wait-revoke 120s >"$W/leave2.out" 2>&1; echo $? >"$W/leave2.rc" ) &
LEAVE_PID=$!; PIDS+=($LEAVE_PID)
for _ in $(seq 60); do grep -q "等管理员在签发端运行" "$W/leave2.out" 2>/dev/null && break; sleep 0.5; done
sleep 4   # 让它至少同步一轮“还没撤销”
"${ADM[@]}" revoke "${AF[@]}" --device "${DEV[a]}" >"$W/revoke.out" 2>&1 && ok "管理员撤销 A（A 的退网命令正在等）" || bad "撤销：$(tail -2 "$W/revoke.out")"
for _ in $(seq 240); do [ -s "$W/leave2.rc" ] && break; sleep 0.5; done
r="$(cat "$W/leave2.rc" 2>/dev/null || echo 未结束)"; cp "$W/leave2.out" "$OUT/leave-online.txt"
lno() { grep -n -m1 -- "$1" "$W/leave2.out" | cut -d: -f1; }
L1="$(lno "✓ 已确认撤销：本机收到了签名的撤销状态")"; L2="$(lno "✓ 出站保护已撤")"; L3="$(lno "本机密钥已擦除")"
[ "$r" = 0 ] && [ -n "$L1" ] && [ -n "$L2" ] && [ -n "$L3" ] && [ "$L1" -lt "$L2" ] && [ "$L2" -lt "$L3" ] && [ ! -e "$W/a" ] && ! in_ns "$A" nft list table inet qiao_guard >/dev/null 2>&1 \
  && ok "A 退网：收到签名的撤销状态（第 $L1 行）之后才撤保护（第 $L2 行）、擦除密钥并删除状态目录（第 $L3 行），退出码 0" || bad "A 退网：退出码 $r：$(tail -4 "$W/leave2.out")"
grep -q "升级留下的 [0-9]* 份状态快照一并擦除" "$W/leave2.out" && [ -z "$(ls "${R[a]}/var/lib/qiao/installed/snapshots" | grep '^qiao-client-')" ] \
  && ok "升级留下的状态快照（里面有加密保存的密钥）一并擦除：$(grep -o '升级留下的 [0-9]* 份' "$W/leave2.out")" || bad "退网后还留着状态快照：$(ls "${R[a]}/var/lib/qiao/installed/snapshots")"
NOTE_A="${R[a]}/var/lib/qiao/installed/left-${DEV[a]}.txt"
[ -f "$NOTE_A" ] && [ "$(stat -c %a "$NOTE_A")" = 600 ] && grep -q "撤销已确认" "$NOTE_A" && ! grep -q "待远端撤销" "$NOTE_A" && ok "本机留下退网说明（0600），写明撤销已确认" || bad "退网说明"
for _ in $(seq 60); do [ "$(path b "${VIP[a]}")" = absent ] && break; sleep 0.5; done
[ "$(path b "${VIP[a]}")" = absent ] && ok "撤销送达：B 的设备列表里不再有 A" || bad "B 仍列出 A"
for _ in $(seq 30); do page adm /devices >"$W/page.html"; grep -q "待撤销" "$W/page.html" || break; sleep 0.5; done
! grep -q "已申请退网" "$W/page.html" && ok "网站不再列出 A 的退网申请" || bad "撤销后网站仍列出退网申请"
# 退网前拷走的状态：用同一台主机上的程序与解锁秘密起来，连不上
ip netns exec "$A" "$(IB a qiaod)" --dir "$W/a-copy" --unlock-file "$W/unlock" --listen "$AIP:4242" --sync-interval 3s --probe-interval 1s --socket "$SOCKS/a2.sock" 2>>"$W/a-copy.log" >/dev/null &
COPY=$!; PIDS+=($COPY)
CTL2=(in_ns "$A" "$(IB a qiaoctl)" rules --dir "$W/a-copy" --socket "$SOCKS/a2.sock" --json)
for _ in $(seq 60); do "${CTL2[@]}" 2>/dev/null | jget proof_problem 2>/dev/null | grep -q "撤销" && break; sleep 0.5; done
P2="$("${CTL2[@]}" 2>/dev/null | jget proof_problem 2>/dev/null || true)"
echo "$P2" | grep -q "撤销" && ok "A 的旧状态副本起来后得知自己已被撤销：$P2" || bad "旧状态副本的状态：$P2"
in_ns "$A" timeout 5 bash -c "exec 3<>/dev/tcp/${VIP[b]}/22" 2>/dev/null && bad "旧状态副本还能连上 B" || ok "旧状态副本连不上 B 的 SSH"
kill_tree "$COPY"; in_ns "$A" nft delete table inet qiao_guard 2>/dev/null || true
r="$(rc in_ns "$A" "$NI" uninstall --root "${R[a]}" --component qiao-client --state-dir "$W/a" --systemctl "$W/svc/systemctl-a")"; cp "$W/last.out" "$OUT/uninstall-after-leave.txt"
[ "$r" = 0 ] && [ ! -e "$(IB a qiaod)" ] && [ ! -e "${R[a]}/etc/systemd/system/qiao-guard.service" ] && [ ! -e "${R[a]}/opt/qiao" ] && ! grep -q "状态目录.*保留" "$W/last.out" \
  && ok "退网后卸载：程序、链接与两个单元都删掉，本机信任与退网说明留下" || bad "A 卸载：退出码 $r：$(tail -3 "$W/last.out")"

say "== 8 B 先卸载、再离线退网"
r="$(rc in_ns "$B" "$NI" uninstall --root "${R[b]}" --component qiao-client --state-dir "$W/b" --systemctl "$W/svc/systemctl-b")"; cp "$W/last.out" "$OUT/uninstall-state-kept.txt"
[ "$r" = 0 ] && grep -q "留下了 /etc/systemd/system/qiao-guard.service：本机状态还在" "$W/last.out" && grep -q "这台设备仍是组网成员" "$W/last.out" \
  && [ -f "${R[b]}/etc/systemd/system/qiao-guard.service" ] && [ ! -e "${R[b]}/etc/systemd/system/qiaod.service" ] && [ -d "$W/b" ] && [ -z "$(pidof_unit b qiaod.service)" ] \
  && ok "B 卸载程序：状态还在，留下 qiao-guard.service（回退前的新版本带来的）并提示仍是成员、要退网用 qiao-install leave" || bad "B 卸载：退出码 $r：$(tail -4 "$W/last.out")"
in_ns "$B" nft add table inet lab_block
in_ns "$B" nft add chain inet lab_block out '{ type filter hook output priority 0; }'
in_ns "$B" nft add rule inet lab_block out ip daddr "$GIP" tcp dport 8443 drop
T0=$(ms)
r="$(rc in_ns "$B" "$NI" leave --root "${R[b]}" --dir "$W/b" --unlock-file "$W/unlock" --systemctl "$W/svc/systemctl-b" --yes)"; cp "$W/last.out" "$OUT/leave-offline.txt"
[ "$r" = 3 ] && grep -q "✗ 没能通知网关" "$W/last.out" && grep -q "待远端撤销：请管理员在签发端运行 qiao-admin revoke --device ${DEV[b]}" "$W/last.out" && [ ! -e "$W/b" ] \
  && ok "B 离线退网（网关不可达，等了 $(( ($(ms) - T0) / 1000 )) 秒）：退出码 3，照样擦除并删除状态，提示待远端撤销的命令" || bad "B 离线退网：退出码 $r：$(tail -3 "$W/last.out")"
[ -z "$(ls "${R[b]}/var/lib/qiao/installed/snapshots" | grep '^qiao-client-')" ] && ok "B 的升级与回退留下的状态快照一并擦除" || bad "B 还留着状态快照"
NOTE_B="${R[b]}/var/lib/qiao/installed/left-${DEV[b]}.txt"
grep -q "没能通知" "$NOTE_B" && grep -q "qiao-admin revoke --device ${DEV[b]}" "$NOTE_B" && ok "本机说明文件写明没能通知网关与待撤销的命令" || bad "B 的说明文件"
in_ns "$B" nft delete table inet lab_block
"${ADM[@]}" pending "${AF[@]}" --bootstrap "$W/g/bootstrap.json" >"$W/pending2.out" 2>&1 || true
! grep -q "${DEV[b]}" "$W/pending2.out" && note "网关没收到 B 的申请，pending 里没有它；管理员按说明文件里的编号撤销"

say "== 9 秘密"
UNLOCK="$(cat "$W/unlock")"; PUBU="$(cat "$W/pub.unlock")"
grep -rqF -e "$UNLOCK" -e "$PUBU" "$OUT"/upgrade* "$OUT"/leave* "$OUT"/uninstall* "$W"/svc/*.log "$W"/svc/*.calls 2>/dev/null && bad "发现解锁秘密外泄" || ok "升级、退网、卸载的输出与服务日志里没有解锁秘密"
grep -rqiE "PRIVATE KEY" "$OUT"/upgrade* "$OUT"/leave* "$OUT"/uninstall* "$W"/svc/*.log 2>/dev/null && bad "输出里有私钥" || ok "输出与日志里没有私钥"
[ -z "$(find "${R[g]}/var/lib/qiao/installed/snapshots" -mindepth 1 -maxdepth 1 ! -perm 0700)" ] && [ "$(stat -c %a "${R[g]}/var/lib/qiao/installed/snapshots")" = 700 ] \
  && ok "状态快照目录 0700（快照里有加密保存的密钥），保留 $(ls "${R[g]}/var/lib/qiao/installed/snapshots" | wc -l) 份" || bad "快照目录权限：$(stat -c %a "${R[g]}/var/lib/qiao/installed/snapshots")"
cp "$W/svc/g.calls" "$OUT/upgrade-systemctl-g.txt"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

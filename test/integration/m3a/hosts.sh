# M3-A 实验的公共部分：从签了名的发行包装主机，服务经 systemctl 桩起停。须在 lib/lab.sh、lib/web.sh 之后 source，
# 调用方先设好 REPO（仓库根）。
#
# 主机：G 网关、S 签发端（管理端兼状态签名器）、A、B、C 端点；每台一个安装根 $W/root-<主机>，程序都从包里装。
# systemctl 桩读安装根里的单元文件，按 ExecStart 与 ConditionPathExists 起程序，路径换成实验网目录，再加上实验网参数
# （监听地址、同步间隔、本机接口套接字）。真机 systemd 的行为（Restart=、LoadCredential、开机顺序、enable 的效果）归真机验证。
ARCH="linux-$(go env GOARCH)"
OTHER_ARCH=linux-arm64; [ "$ARCH" = linux-arm64 ] && OTHER_ARCH=linux-amd64
declare -A R NSH=([g]="$G" [s]="$S" [a]="$A" [b]="$B" [c]="$C") COMP=([g]=qiao-gateway [s]=qiao-admin [a]=qiao-client [b]=qiao-client [c]=qiao-client)
for h in g s a b c; do R[$h]="$W/root-$h"; done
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
seqof() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["sequence"])' "$1/release.json"; }
hw() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["state"]["sequence"])' "${R[$1]}/var/lib/qiao/installed/trust.json"; }  # 主机 → 本机高水位
cur() { readlink "${R[$1]}/opt/qiao/${COMP[$1]}/current"; }
gw_up() { for _ in $(seq 100); do in_ns "$S" bash -c "exec 3<>/dev/tcp/$GIP/8443" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
calls() { cat "$W/svc/$1.calls" 2>/dev/null | cut -d' ' -f2- || true; }   # 主机 → 桩收到的调用（不带时刻）
mark() { : >"$W/svc/$1.calls"; }                                         # 清空调用记录

svc_cleanup() { for f in "$W"/svc/*.pid; do [ -f "$f" ] && kill_tree "$(cat "$f")"; done 2>/dev/null || true; }
trap 'svc_cleanup; lab_cleanup' EXIT

# 构建发行包（scripts/release/build.sh）。
build() { # 版本 提交 输出目录 [old：给旧提交配上当前的打包脚本]
  local v="$1" c="$2" out="$3" src="$W/src-$1"
  git clone -q "$REPO" "$src"
  git -C "$src" checkout -q "$c"
  if [ "${4:-}" = old ]; then
    git -C "$REPO" archive HEAD scripts/release | tar -x -C "$src"
    # 旧提交的 go.mod 钉的工具链可能已从当前的 toolchain.sum 换下（第十一批升到 go1.27.5）：
    # 只在这份临时克隆里，从本仓库 toolchain.sum 的历史取回那一版当时登记的摘要；build.sh 照常核对
    local tcv="v0.0.1-$(awk '$1=="toolchain"{print $2}' "$src/go.mod").linux-amd64"
    if ! awk -v v="$tcv" '$1=="golang.org/toolchain" && $2==v {f=1} END{exit !f}' "$src/scripts/release/toolchain.sum"; then
      git -C "$REPO" log -p --format= -- scripts/release/toolchain.sum |
        awk -v v="$tcv" '/^[-+]golang.org\/toolchain /{sub(/^[-+]/,""); if ($2==v) {print; exit}}' >>"$src/scripts/release/toolchain.sum"
    fi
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

# 发布者：生成发布根与发布密钥；sign 源目录 目标目录：复制一份构建输出并签上清单（序号逐次加一）。
publisher_init() {
  head -c 32 /dev/urandom | base64 >"$W/pub.unlock"; chmod 600 "$W/pub.unlock"
  PUB="$W/publisher"; PA=("$BIN/qiao-admin" release)
  "${PA[@]}" init --dir "$PUB" --unlock-file "$W/pub.unlock" >"$W/pubinit.out"
  RFP="$(grep -o 'SHA256:[0-9a-f]\{64\}' "$W/pubinit.out" | head -1)"
}
sign() { rm -rf "$2"; cp -a "$1" "$2"; "${PA[@]}" sign --dir "$PUB" --unlock-file "$W/pub.unlock" "$2" >>"$W/sign.out" 2>&1; }

# take_installer 签过的发行目录 版本：从该版本的网关包里取出 qiao-install，放到 $NI；取之前用 sha256sum 对照清单
# （清单的签名由 qiao-install 自己再核）。包与清单不符时返回 1。
take_installer() {
  local d="$1" v="$2"
  local pkg="qiao-gateway_${v}_${ARCH}.tar.gz" want
  want="$(python3 -c 'import json,sys;print([f["sha256"] for f in json.load(open(sys.argv[1]))["files"] if f["name"]==sys.argv[2]][0])' "$d/release.json" "$pkg")"
  [ "$(sha256sum "$d/$pkg" | cut -d' ' -f1)" = "$want" ] || return 1
  mkdir -p "$W/inst-$v"; tar -xzf "$d/$pkg" -C "$W/inst-$v"
  NI="$W/inst-$v/${pkg%.tar.gz}/bin/qiao-install"
}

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

make_shims() { # systemctl 桩：每台主机一份
  mkdir -p "$W/svc"
  mkshim g "$G" "$W/g" "$GIP:4242" gateway; mkshim s "$S" "$W/s" - admin
  mkshim a "$A" "$W/a" "$AIP:4242" client; mkshim b "$B" "$W/b" "$BIP:4242" client; mkshim c "$C" "$W/c" "$CIP:4242" client
}

# gateway_setup：管理端初始化，网关按装好的程序配置（控制、隧道、网站与 SMTP），还不启动。
gateway_setup() {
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
}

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

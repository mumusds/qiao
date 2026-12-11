# 实验网集成脚本的公共部分（M1-B 起各卡共用）。由各脚本 source；调用前须已设置 OUT、LOG。
# 约定：S 管理端兼状态签名器，G 网关，A、B、C 端点；全部用编译出的命令操作。
LIB=test/integration/lib
source scripts/lab/env.sh
lab_require_root

W="$(mktemp -d)"
BIN="$W/bin"
SOCKS="$(mktemp -d /tmp/qlab.XXXXXX)"; chmod 755 "$SOCKS"   # 本机接口套接字：目录对所有账户可进入，鉴权靠内核凭据
QIAOD_ARGS=(${QIAOD_ARGS:-})
export GOTOOLCHAIN=auto
# 程序默认从当前源码编译。给了 QIAO_DIST（签名的发行目录，test/integration/lib/candidate.sh 生成）与 QIAO_RELEASE_FP
# （发布根指纹）时改用候选包：先按清单里的摘要取出网关包里的安装器，再由它核对发布根、清单签名与每个文件，
# 把三个组件装进暂存根，程序取自那里（M3-A 第九批起）。
if [ -n "${QIAO_DIST:-}" ]; then
  : "${QIAO_RELEASE_FP:?给 QIAO_DIST 时须同时给发布根指纹 QIAO_RELEASE_FP}"
  _v="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["version"])' "$QIAO_DIST/release.json")"
  _pkg="qiao-gateway_${_v}_linux-$(go env GOARCH).tar.gz"
  _want="$(python3 -c 'import json,sys;print([f["sha256"] for f in json.load(open(sys.argv[1]))["files"] if f["name"]==sys.argv[2]][0])' "$QIAO_DIST/release.json" "$_pkg")"
  [ "$(sha256sum "$QIAO_DIST/$_pkg" | cut -d' ' -f1)" = "$_want" ] || { echo "候选包 $_pkg 与清单不符" >&2; exit 1; }
  mkdir -p "$W/pkg"; tar -xzf "$QIAO_DIST/$_pkg" -C "$W/pkg"
  for _c in qiao-gateway qiao-client qiao-admin; do
    "$W/pkg/${_pkg%.tar.gz}/bin/qiao-install" install --root "$W/pkgroot" --component "$_c" --release-root-fingerprint "$QIAO_RELEASE_FP" "$QIAO_DIST" >>"$W/pkg.log" 2>&1 \
      || { cat "$W/pkg.log" >&2; echo "候选包 $_c 装不上" >&2; exit 1; }
  done
  BIN="$W/pkgroot/usr/local/bin"
  QIAO_BUILT="候选包 $_v（$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["commit"][:12])' "$QIAO_DIST/release.json")），发布根 $QIAO_RELEASE_FP"
else
  for c in qiao-admin qiao-gateway qiao-install qiaod qiaoctl; do go build -o "$BIN/$c" "./cmd/$c"; done
  QIAO_BUILT="当前源码编译（$(git rev-parse --short=12 HEAD 2>/dev/null || echo 未知提交)）"
fi

G="$(lab_ns g)"; S="$(lab_ns s)"; A="$(lab_ns a)"; B="$(lab_ns b)"; C="$(lab_ns c)"
GIP="$(lab_ip g)"; AIP="$(lab_ip a)"; BIP="$(lab_ip b)"; CIP="$(lab_ip c)"
declare -A NSOF=([a]="$A" [b]="$B" [c]="$C") DEV VIP QPID UNLOCKOF LISTENOF   # UNLOCKOF：节点各自的解锁文件；没设的用 $W/unlock；写 local 时用本机自动解锁（--unlock-local）。LISTENOF：隧道监听地址，没设的用底层地址:4242
PIDS=()
FAILS=0
SYNC_INTERVAL="${SYNC_INTERVAL:-3s}"
PROBE_INTERVAL="${PROBE_INTERVAL:-1s}"   # 产品默认 5s；实验网默认 1s 以缩短等待
SIGNER_ARGS=(${SIGNER_ARGS:-})
APPROVE_ARGS=(${APPROVE_ARGS:-})   # 批准入网时的附加参数，如 --cert-lifetime 6m
say() { echo "$*" | tee -a "$LOG"; }
ok() { say "  通过  $*"; }
bad() { say "  未通过 $*"; FAILS=$((FAILS + 1)); }
note() { say "  记录  $*"; }
say "  程序：$QIAO_BUILT"   # 程序的来源（源码编译或签名的候选包），写在每份实验输出的开头
in_ns() { local ns="$1"; shift; ip netns exec "$ns" "$@"; }
rc() { set +e; "$@" >"$W/last.out" 2>&1; local r=$?; set -e; echo $r; }
jget() { python3 -c 'import json,sys;d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[int(k)] if k.isdigit() else d[k]
print(d)' "$1"; }
ms() { date +%s%3N; }
trunc() { python3 -c 'import sys; print(sys.stdin.read().rstrip("\n")[:int(sys.argv[1])])' "$1"; }   # 按字符截断（cut -c 按字节，会截断中文）
ctl() { local n="$1"; shift; local cmd="$1"; shift; in_ns "${NSOF[$n]}" "$BIN/qiaoctl" "$cmd" --dir "$W/$n" --socket "$SOCKS/$n.sock" "$@"; }  # 节点 命令 参数…

# 连同子孙进程一起结束：后台的 ( 命令 | 命令 ) & 只记下外层子 shell，只杀它会留下孤儿（如一直挂着的 ssh）。
kill_tree() { local c; for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done; kill -9 "$1" 2>/dev/null || true; }
lab_cleanup() {
  rm -rf "$SOCKS"/*.sock 2>/dev/null || true
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill_tree "$p"; done
  ip link set "qlab-g" up 2>/dev/null || true
  for ns in "$A" "$B" "$C" "$G"; do
    in_ns "$ns" nft delete table inet qiao_guard 2>/dev/null || true
    in_ns "$ns" nft delete table inet lab_block 2>/dev/null || true
  done
}
trap lab_cleanup EXIT
lab_cleanup

ADM=(in_ns "$S" "$BIN/qiao-admin")
AF=(--dir "$W/s" --unlock-file "$W/unlock")

start_gw() {
  ip netns exec "$G" "$BIN/qiao-gateway" serve --dir "$W/g" --unlock-file "$W/unlock" 2>>"$W/gw.log" >/dev/null &
  GWPID=$!; PIDS+=($GWPID)
  for _ in $(seq 50); do in_ns "$S" bash -c "exec 3<>/dev/tcp/$GIP/8443" 2>/dev/null && break; sleep 0.1; done
}
stop_gw() { kill "$GWPID" 2>/dev/null || true; wait "$GWPID" 2>/dev/null || true; }
start_signer() { # 状态签名器在 S 上常驻
  ip netns exec "$S" "$BIN/qiao-admin" signer "${AF[@]}" --bootstrap "$W/g/bootstrap.json" "${SIGNER_ARGS[@]}" 2>>"$W/signer.log" >/dev/null &
  SIGPID=$!; PIDS+=($SIGPID)
}
stop_signer() { kill "$SIGPID" 2>/dev/null || true; wait "$SIGPID" 2>/dev/null || true; }

# lab_setup：建网、装网关（含隧道身份）、起网关。
lab_setup() {
  printf 'unlock-%s' "$(head -c 12 /dev/urandom | base64)" >"$W/unlock"; chmod 600 "$W/unlock"
  "${ADM[@]}" init "${AF[@]}" >"$W/init.out"
  FP="$(sed -n 's/^信任根指纹：//p' "$W/init.out")"
  GWI=(in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g" --unlock-file "$W/unlock")
  "${GWI[@]}" --trust "$W/s/trust.json" --trust-fingerprint "$FP" --listen "$GIP:8443" --public-url "https://$GIP:8443" --tunnel-listen "$GIP:4242" >"$W/gwi.out"
  "${ADM[@]}" gateway-cert "${AF[@]}" --pub "$W/g/gateway-tunnel.pub" --out "$W/gw.crt" >"$W/gwcert.out"
  "${GWI[@]}" --tunnel-cert "$W/gw.crt" >"$W/gwi2.out"
  start_gw
}
# unlock_of 节点：安装器的解锁参数；qiaod 用本机自动解锁时不带参数（它自己找状态目录里的 unlock.local）。
unlock_of() { if [ "${UNLOCKOF[$1]:-}" = local ]; then [ "${2:-}" = qiaod ] || echo --unlock-local; else echo --unlock-file "${UNLOCKOF[$1]:-$W/unlock}"; fi; }
enroll() { # 节点 [名称]
  local n="$1" ns="${NSOF[$1]}" d="$W/$1" name="${2:-node-$1}"
  in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$d.invite" >/dev/null
  local inst=(in_ns "$ns" "$BIN/qiao-install" client --dir "$d" $(unlock_of "$n"))
  [ "$(rc "${inst[@]}" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$d.invite" --name "$name")" = 3 ] || { bad "$n 提交申请"; cat "$W/last.out"; }
  local st; st="$(ctl "$n" status --json || true)"
  "${ADM[@]}" approve "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --id "$(echo "$st" | jget enrollment_id)" --fingerprint "$(echo "$st" | jget fingerprint)" "${APPROVE_ARGS[@]}" >/dev/null
  [ "$(rc "${inst[@]}")" = 0 ] || { bad "$n 领取身份"; cat "$W/last.out"; }
  st="$(ctl "$n" status --json)"
  DEV[$n]="$(echo "$st" | jget device_id)"; VIP[$n]="$(echo "$st" | jget virtual_ip)"
}
start_qiaod() { # 节点
  local n="$1" ns="${NSOF[$1]}"
  ip netns exec "$ns" "$BIN/qiaod" --dir "$W/$n" $(unlock_of "$n" qiaod) --listen "${LISTENOF[$n]:-$(lab_ip "$n"):4242}" --sync-interval "$SYNC_INTERVAL" --probe-interval "$PROBE_INTERVAL" --socket "$SOCKS/$n.sock" "${QIAOD_ARGS[@]}" 2>>"$W/$n.qiaod.log" >/dev/null &
  QPID[$n]=$!; PIDS+=(${QPID[$n]}); echo "${QPID[$n]}" >"$W/$n.pid"
  for _ in $(seq 50); do in_ns "$ns" ip link show qiao0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
}
stop_qiaod() { kill "${QPID[$1]}" 2>/dev/null || true; wait "${QPID[$1]}" 2>/dev/null || true; }
publish() { "${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$1" >>"$LOG"; }

send() { in_ns "${NSOF[$1]}" python3 "$LIB/tcp.py" send "$2" "$3" "$4" "${5:-2}"; }  # 节点 目的 端口 内容 [超时]
path() { ctl "$1" peers --json 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)
print(next((p["path"] for p in d["peers"] if p["ip"]==sys.argv[1]), "absent"))' "$2" 2>/dev/null || echo "error"; }  # 节点 对端地址
wait_path() { # 节点 对端地址 期望 最长秒 → 打印耗时毫秒
  local t0; t0=$(ms)
  for _ in $(seq $(( $4 * 5 ))); do [ "$(path "$1" "$2")" = "$3" ] && { echo $(( $(ms) - t0 )); return 0; }; sleep 0.2; done
  echo -1; return 1
}
wait_send() { # 节点 目的 端口 最长秒 → 打印耗时毫秒
  local t0; t0=$(ms)
  for _ in $(seq $(( $4 * 10 ))); do send "$1" "$2" "$3" probe 1 >/dev/null 2>&1 && { echo $(( $(ms) - t0 )); return 0; }; sleep 0.1; done
  echo -1; return 1
}

# ---------- 授权流程 ----------
row() { # 节点 out|in 申请编号 字段 → 值（没有则空）
  local cmd=request; [ "$2" = in ] && cmd=inbox
  ctl "$1" "$cmd" --json 2>/dev/null | python3 -c 'import json,sys
for r in json.load(sys.stdin):
    if r["request_id"]==sys.argv[1]: print(str(r[sys.argv[2]]).lower() if isinstance(r[sys.argv[2]],bool) else r[sys.argv[2]])' "$3" "$4" 2>/dev/null || true
}
wait_row() { # 节点 out|in 编号 字段 期望 最长秒
  for _ in $(seq $(( $6 * 10 ))); do [ "$(row "$1" "$2" "$3" "$4")" = "$5" ] && return 0; sleep 0.1; done
  return 1
}
approve() { # 节点 编号 [其他参数]：按当前所见的修订与摘要批准（非交互批准必须带 --expect，OPS-02）
  local n="$1" id="$2"; shift 2
  ctl "$n" approve --id "$id" --expect "$(row "$n" in "$id" revision):$(row "$n" in "$id" digest)" "$@"
}
dump_status() { for n in a b c; do ctl "$n" peers --json >"$W/$n/status-dump.json" 2>/dev/null || true; done; }  # 本机接口给出的完整状态，供泄漏检查
request() { ctl "$1" request --to "$2" --port "$3" --json "${@:4}" | jget request_id; }  # 来源节点 目的设备 端口 [其他参数] → 申请编号
# grant：来源申请、目的批准、来源收到回执。成功时打印申请编号。
grant() { # 来源节点 目的节点 端口 [批准时长]
  local id; id="$(request "$1" "${DEV[$2]}" "$3" --for "${4:-8h}")"
  wait_row "$2" in "$id" state pending 15 || { echo "$id"; return 1; }
  approve "$2" "$id" --for "${4:-8h}" >/dev/null || { echo "$id"; return 1; }
  wait_row "$1" out "$id" effective true 15 || { echo "$id"; return 1; }
  echo "$id"
}

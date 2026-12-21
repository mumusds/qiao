#!/usr/bin/env bash
# M1-A：在实验网里用真实命令走一遍“建网 → 装网关 → 设备入网 → 起端点服务 → 自检”。
# 需要 root 与已启动的实验网（make lab-up）。S 做管理端，G 做网关，A、B、C 做端点。
#
# 核对的内容（T01、T19、T20、T29，OPS-01、OPS-05、CL-01、CL-02）：
#   - 同一安装命令重复执行：密钥、身份、TLS 公钥都不变；
#   - 指纹不对时签发端拒绝批准；
#   - 端点服务起来以后只多一条组网网段路由，IPv4/IPv6 默认路由与 DNS 配置逐字节不变；
#   - ICMP 与 TCP 两种流量访问同一组网地址，都进隧道接口，都不出现在物理链路上；
#   - 服务停止后出站保护仍在，doctor 以非零码报告；
#   - 隧道接口已存在（没有进程持有的持久 TUN，上游差距 G9；M3-A 第十九批）时 qiaod 的实际行为照实记下
#     （附着还是拒绝、被杀后接口是否留下、doctor 怎么报、登记了非 root 属主时谁能附着）；
#     判定只放在出站保护上：全程没有包上物理链路；删掉该接口后回到平常的行为；
#   - 网段与本机已有网络重叠时安装器拒绝并指出接口与前缀，不落任何文件；
#   - 自定义网段可用；不合规的网段在建网时被拒；
#   - 交互向导（伪终端驱动）：网段不合规时指出问题再问；还没有信任根时只预检网段并给出管理端命令；
#     每答一项都保存，被杀后从断点继续；向导停在提问上时别的安装进不来；
#     向导、它给出的等价命令、参数文件三种方式得到同一份网关配置；端点向导里隐藏输入的邀请码不进屏幕、进度与命令；
#   - 进程参数、网关日志、网关库、向导记录里都找不到邀请码与解锁秘密。
set -euo pipefail
cd "$(dirname "$0")/../../.."
source scripts/lab/env.sh
lab_require_root

OUT="${1:-docs/evidence/M1-A/lab}"
mkdir -p "$OUT"
LOG="$OUT/install_lab.txt"
: >"$LOG"
W="$(mktemp -d)"
BIN="$W/bin"
export GOTOOLCHAIN=auto
source test/integration/lib/bin.sh   # BIN、QIAO_BUILT：源码编译或签名的候选包

G="$(lab_ns g)"; S="$(lab_ns s)"; A="$(lab_ns a)"; B="$(lab_ns b)"; C="$(lab_ns c)"
GIP="$(lab_ip g)"
PIDS=()
FAILS=0
say() { echo "$*" | tee -a "$LOG"; }
ok() { say "  通过  $*"; }
bad() { say "  未通过 $*"; FAILS=$((FAILS + 1)); }
say "  程序：$QIAO_BUILT"
check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
in_ns() { local ns="$1"; shift; ip netns exec "$ns" "$@"; }
rc() { set +e; "$@" >"$W/last.out" 2>&1; local r=$?; set -e; echo $r; }
hashes() { (cd "$1" && sha256sum $2 2>/dev/null | sort); }
snap() { # 节点的路由与 DNS 配置快照
  in_ns "$1" ip -4 route show >"$2.r4"
  in_ns "$1" ip -6 route show >"$2.r6" 2>/dev/null || :
  sha256sum /etc/resolv.conf >"$2.dns"
}

cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true; done
  for ns in "$A" "$B" "$C"; do
    in_ns "$ns" nft delete table inet qiao_guard 2>/dev/null || true
    in_ns "$ns" ip route del default 2>/dev/null || true
  done
  in_ns "$C" ip link del m1adummy 2>/dev/null || true
  in_ns "$A" ip tuntap del dev qiao0 mode tun 2>/dev/null || true   # 第 5a 步造的持久 TUN：中途失败时不留给后面的实验
  [ -z "${G9NODE:-}" ] || rm -f "$G9NODE"
  in_ns "$G" nft delete table ip m1a_count 2>/dev/null || true
}
trap cleanup EXIT
cleanup

say "== 1 建网（S）"
printf 'admin-unlock-%s' "$(head -c 12 /dev/urandom | base64)" >"$W/s.unlock"; chmod 600 "$W/s.unlock"
[ "$(rc in_ns "$S" "$BIN/qiao-admin" init --dir "$W/s" --unlock-file "$W/s.unlock" --overlay 8.8.8.0/24)" != 0 ] && ok "公网网段被拒" || bad "公网网段被接受"
[ "$(rc in_ns "$S" "$BIN/qiao-admin" init --dir "$W/s" --unlock-file "$W/s.unlock" --overlay 10.9.0.0/30)" != 0 ] && ok "容量不足的网段被拒" || bad "过小网段被接受"
[ -e "$W/s/trust.json" ] && bad "被拒的建网留下了文件" || ok "被拒的建网没有留下文件"
in_ns "$S" "$BIN/qiao-admin" init --dir "$W/s" --unlock-file "$W/s.unlock" >"$W/init.out"
FP="$(sed -n 's/^信任根指纹：//p' "$W/init.out")"
H1="$(hashes "$W/s" '*.key trust.json')"
in_ns "$S" "$BIN/qiao-admin" init --dir "$W/s" --unlock-file "$W/s.unlock" >/dev/null
[ "$H1" = "$(hashes "$W/s" '*.key trust.json')" ] && ok "重复建网不改变密钥与信任根" || bad "重复建网改变了密钥"
[ "$(rc in_ns "$S" "$BIN/qiao-admin" init --dir "$W/s" --unlock-file "$W/s.unlock" --overlay 10.88.0.0/24)" != 0 ] && ok "已建网的目录拒绝换网段" || bad "换网段被接受"

say "== 2 装网关（G）"
printf 'gw-unlock-%s' "$(head -c 12 /dev/urandom | base64)" >"$W/g.unlock"; chmod 600 "$W/g.unlock"
gw_install() { in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g" --unlock-file "$W/g.unlock" --trust "$W/s/trust.json" --listen "$GIP:8443" --public-url "https://$GIP:8443" "$@"; }
[ "$(rc gw_install --trust-fingerprint "0000-0000")" != 0 ] && [ ! -e "$W/g" ] && ok "信任根指纹不符时拒绝安装且不落文件" || bad "错误指纹被接受"
gw_install --trust-fingerprint "$FP" >>"$LOG"
H1="$(hashes "$W/g" 'control-tls.* tunnel.key gateway-tunnel.pub bootstrap.json trust.json')"
gw_install >/dev/null
[ "$H1" = "$(hashes "$W/g" 'control-tls.* tunnel.key gateway-tunnel.pub bootstrap.json trust.json')" ] && ok "重复安装网关不改变 TLS 密钥、隧道密钥与引导文件" || bad "重复安装改变了网关密钥"
# 网关的隧道身份（M1-B 起）：公钥交管理端签发，证书装回网关。数据路径的验证在 test/integration/m1b。
in_ns "$S" "$BIN/qiao-admin" gateway-cert --dir "$W/s" --unlock-file "$W/s.unlock" --pub "$W/g/gateway-tunnel.pub" --out "$W/gw.crt" >/dev/null
gw_install --tunnel-listen "$GIP:4242" --tunnel-cert "$W/gw.crt" >/dev/null
ip netns exec "$G" "$BIN/qiao-gateway" serve --dir "$W/g" --unlock-file "$W/g.unlock" 2>"$W/gw.log" >/dev/null &
PIDS+=($!)
for _ in $(seq 50); do in_ns "$A" bash -c "exec 3<>/dev/tcp/$GIP/8443" 2>/dev/null && break; sleep 0.1; done
# 状态签名器（M1-C 起）：在管理端主机 S 上常驻，为当前成员与策略签发短期证明并交给网关。
ip netns exec "$S" "$BIN/qiao-admin" signer --dir "$W/s" --unlock-file "$W/s.unlock" --bootstrap "$W/g/bootstrap.json" 2>"$W/signer.log" >/dev/null &
PIDS+=($!)

# G 上对“目的为组网网段、从物理链路进来”的包计数：应始终为 0。
in_ns "$G" nft -f - <<NFT
table ip m1a_count {
  chain pre {
    type filter hook prerouting priority raw;
    ip daddr 10.77.0.0/24 counter
  }
}
NFT
leaked() { in_ns "$G" nft -j list table ip m1a_count | python3 -c 'import json,sys
for o in json.load(sys.stdin)["nftables"]:
    for e in o.get("rule",{}).get("expr",[]):
        if "counter" in e: print(e["counter"]["packets"])'; }

enroll_node() { # 节点 名称 → 入网并起端点服务
  local ns="$1" n="$2" name="$3" d="$W/$2"
  say "== 入网：$n（$name）"
  in_ns "$ns" ip route add default via "$GIP"
  snap "$ns" "$W/$n.before"
  printf 'unlock-%s' "$(head -c 12 /dev/urandom | base64)" >"$d.unlock"; chmod 600 "$d.unlock"
  in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$d.invite" >/dev/null
  local inst=(in_ns "$ns" "$BIN/qiao-install" client --dir "$d" --unlock-file "$d.unlock")
  [ "$(rc "${inst[@]}" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "1111-2222" --invite-file "$d.invite" --name "$name")" != 0 ] && [ ! -e "$d/auth.key" ] \
    && ok "信任根指纹不符：拒绝入网，未生成密钥" || bad "错误的信任根指纹被接受"
  [ "$(rc "${inst[@]}" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$d.invite" --name "$name")" = 3 ] && ok "首次安装：已提交申请（退出码 3）" || { bad "首次安装"; cat "$W/last.out" | tee -a "$LOG"; }
  local keys; keys="$(hashes "$d" '*.key')"
  [ "$(rc "${inst[@]}")" = 3 ] && [ "$keys" = "$(hashes "$d" '*.key')" ] && ok "等待批准时重复安装：仍是同一申请，密钥不变" || bad "等待批准时重复安装"
  local dfp id; dfp="$(in_ns "$ns" "$BIN/qiaoctl" status --dir "$d" --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["fingerprint"])' || true)"
  id="$(in_ns "$ns" "$BIN/qiaoctl" status --dir "$d" --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["enrollment_id"])' || true)"
  local adm=(in_ns "$S" "$BIN/qiao-admin")
  "${adm[@]}" pending --dir "$W/s" --unlock-file "$W/s.unlock" --bootstrap "$W/g/bootstrap.json" >"$W/pending.out"
  grep -q "$dfp" "$W/pending.out" && ok "签发端看到的指纹与设备屏幕一致" || bad "签发端指纹与设备不一致"
  [ "$(rc "${adm[@]}" approve --dir "$W/s" --unlock-file "$W/s.unlock" --id "$id" --fingerprint "${FP}")" != 0 ] && ok "指纹不符：签发端拒绝批准" || bad "错误指纹被批准"
  "${adm[@]}" approve --dir "$W/s" --unlock-file "$W/s.unlock" --id "$id" --fingerprint "$dfp" >/dev/null
  [ "$(rc "${inst[@]}")" = 0 ] && ok "批准后再次安装：领取并验证身份（退出码 0）" || { bad "领取身份"; cat "$W/last.out" | tee -a "$LOG"; }
  local all; all="$(hashes "$d" '*.key binding.cbor cert.pem state.json')"
  [ "$(rc "${inst[@]}")" = 0 ] && [ "$all" = "$(hashes "$d" '*.key binding.cbor cert.pem state.json')" ] && ok "已入网后重复安装：身份与密钥逐字节不变" || bad "已入网后重复安装改变了身份"
  [ -e "$d/invite.pending" ] && bad "邀请码文件未清除" || ok "入网完成后本机不再保存邀请码"

  ip netns exec "$ns" "$BIN/qiaod" --dir "$d" --unlock-file "$d.unlock" --listen "$(lab_ip "$n"):4242" 2>"$d.qiaod.log" >/dev/null &
  local pid=$!; PIDS+=($pid); echo "$pid" >"$d.pid"
  for _ in $(seq 50); do in_ns "$ns" ip link show qiao0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
  sleep 0.2
  snap "$ns" "$W/$n.after"
  local added; added="$(diff "$W/$n.before.r4" "$W/$n.after.r4" | grep '^[<>]' || true)"
  say "  IPv4 路由变化：$added"
  [ "$(echo "$added" | wc -l)" = 1 ] && echo "$added" | grep -q "^> $4 dev qiao0 " && ok "只新增一条组网网段路由" || bad "路由变化不符合预期"
  cmp -s "$W/$n.before.r6" "$W/$n.after.r6" && ok "IPv6 路由表不变" || bad "IPv6 路由表变了"
  cmp -s "$W/$n.before.dns" "$W/$n.after.dns" && ok "DNS 配置不变" || bad "DNS 配置变了"
  in_ns "$ns" ip -4 route show default | grep -q "via $GIP dev eth0" && ok "IPv4 默认路由仍走原路径" || bad "默认路由被改动"
  # 自 M1-C 起 doctor 还检查中央状态证明：等状态签名器的证明经同步到达本机。
  for _ in $(seq 150); do [ "$(in_ns "$ns" "$BIN/qiaoctl" rules --dir "$d" --json 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["proof_valid_until"])' 2>/dev/null || echo 0)" != 0 ] && break; sleep 0.2; done
  in_ns "$ns" "$BIN/qiaoctl" doctor --dir "$d" --json >"$OUT/doctor-$n.json" && ok "doctor 全部通过（退出码 0）" || { bad "doctor"; cat "$OUT/doctor-$n.json" >>"$LOG"; }
}

enroll_node "$A" a "开发笔记本" 10.77.0.0/24
enroll_node "$B" b "推理服务器" 10.77.0.0/24

say "== 3 名称冲突（T19）"
in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/c.invite" >/dev/null
printf 'unlock-c' >"$W/c.unlock"; chmod 600 "$W/c.unlock"
r="$(rc in_ns "$C" "$BIN/qiao-install" client --dir "$W/c" --unlock-file "$W/c.unlock" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$W/c.invite" --name "开发笔记本")"
[ "$r" != 0 ] && [ "$r" != 3 ] && grep -q "开发笔记本 2" "$W/last.out" && ok "重名被拒并给出可用名称：$(tr '\n' ' ' <"$W/last.out")" || { bad "重名处理（退出码 $r）"; cat "$W/last.out" >>"$LOG"; }

say "== 4 两种流量走同一条路（CL-01、T20）"
tx() { in_ns "$A" cat /sys/class/net/qiao0/statistics/tx_packets; }
t0="$(tx)"; in_ns "$A" ping -c 2 -W 1 10.77.0.3 >/dev/null 2>&1 || true; t1="$(tx)"
in_ns "$A" timeout 2 bash -c 'exec 3<>/dev/tcp/10.77.0.3/22' 2>/dev/null || true; t2="$(tx)"
[ "$t1" -gt "$t0" ] && [ "$t2" -gt "$t1" ] && ok "ICMP 与 TCP 都进了隧道接口（发包计数 $t0 → $t1 → $t2）" || bad "流量没有进隧道接口（$t0 $t1 $t2）"
in_ns "$A" ip route get 192.0.2.99 | grep -q "dev eth0" && in_ns "$A" ip route get 198.51.100.7 | grep -q "via $GIP dev eth0" && ok "组网网段以外的目的地仍走物理网卡" || bad "非组网流量路径变了"

say "== 5 服务停止后（CL-02）"
kill -9 "$(cat "$W/a.pid")"; sleep 0.3
in_ns "$A" ip link show qiao0 >/dev/null 2>&1 && bad "隧道接口仍在" || ok "隧道接口随进程消失"
in_ns "$A" ping -c 2 -W 1 10.77.0.3 >/dev/null 2>&1 || true
in_ns "$A" timeout 2 bash -c 'exec 3<>/dev/tcp/10.77.0.3/22' 2>/dev/null || true
n="$(leaked)"
[ "$n" = 0 ] && ok "全程没有任何发往组网地址的包出现在物理链路上（G 计数 $n）" || bad "有 $n 个包从物理链路泄漏"
r="$(rc in_ns "$A" "$BIN/qiaoctl" doctor --dir "$W/a" --json)"; cp "$W/last.out" "$OUT/doctor-a-stopped.json"
[ "$r" = 1 ] && python3 - "$OUT/doctor-a-stopped.json" <<'PY' && ok "doctor 以退出码 1 报告：隧道接口缺失，出站保护仍在" || bad "服务停止后的 doctor 结果（退出码 $r）"
import json,sys
c={x["id"]:x["status"] for x in json.load(open(sys.argv[1]))["checks"]}
sys.exit(0 if c["tun"]=="fail" and c["guard"]=="pass" and c["enrollment"]=="pass" else 1)
PY

say "== 5a 隧道接口已存在时启动（上游差距 G9：持久 TUN）"
# 第 5 步之后 A 的 qiaod 已停、隧道接口随进程消失、出站保护仍在。这里先造一个同名的持久 TUN（没有进程持有），再起 qiaod，
# 记下实际行为；判定只放在出站保护上（发往组网地址的包不得出现在物理链路上，G 上的计数）。
note() { say "  记录  $*"; }
trunc() { python3 -c 'import sys; print(sys.stdin.read().rstrip("\n")[:int(sys.argv[1])])' "$1"; }
guard_on() { in_ns "$A" nft list table inet qiao_guard >/dev/null 2>&1; }
tun_state() { in_ns "$A" ip -d link show qiao0 2>/dev/null | tr '\n' ' ' | sed -n 's/.*<\([^>]*\)>.* mtu \([0-9]*\) .*persist \([a-z]*\).*/标志 \1，MTU \2，persist \3/p'; }
run_a() { # 日志文件：起 A 的 qiaod，等到它退出或隧道接口启用并带上组网地址（最多 10 秒）。结果写进 $W/g9.state：“exit 退出码”、“up”或“hang”
  ip netns exec "$A" "$BIN/qiaod" --dir "$W/a" --unlock-file "$W/a.unlock" --listen "$(lab_ip a):4242" 2>"$1" >/dev/null &
  G9PID=$!; PIDS+=($G9PID)
  for _ in $(seq 100); do
    kill -0 "$G9PID" 2>/dev/null || { set +e; wait "$G9PID"; local r=$?; set -e; echo "exit $r" >"$W/g9.state"; return 0; }
    in_ns "$A" ip -4 addr show dev qiao0 2>/dev/null | grep -q "10.77.0.2/" && in_ns "$A" ip link show qiao0 | grep -q "LOWER_UP" && grep -q "端点已就绪" "$1" && { echo up >"$W/g9.state"; return 0; }
    sleep 0.1
  done
  echo hang >"$W/g9.state"
}
kill_a() { kill -9 "$G9PID" 2>/dev/null || true; wait "$G9PID" 2>/dev/null || true; sleep 0.3; }
probe_a() { in_ns "$A" ping -c 2 -W 1 10.77.0.3 >/dev/null 2>&1 || true; in_ns "$A" timeout 2 bash -c 'exec 3<>/dev/tcp/10.77.0.3/22' 2>/dev/null || true; }   # 第 5 步同样的两种流量
# 以 nobody 账户试着附着到接口。发行版里 /dev/net/tun 通常是 0666，这个容器里是 0600；另建一个同设备号（10,200）的 0666 节点代替，不改系统的那个。
G9NODE="$(mktemp -u "${TMPDIR:-/tmp}/qiao-g9-tun.XXXXXX")"; mknod -m 666 "$G9NODE" c 10 200
as_nobody() { in_ns "$A" setpriv --reuid 65534 --regid 65534 --clear-groups python3 - "$@" "$G9NODE" <test/integration/lib/tunattach.py; }
: >"$OUT/g9-qiaod.log"

in_ns "$A" ip tuntap add dev qiao0 mode tun
in_ns "$A" ip -d link show qiao0 >"$OUT/g9-tun-before.txt" 2>&1
grep -q "tun type tun" "$OUT/g9-tun-before.txt" && grep -q "persist on" "$OUT/g9-tun-before.txt" && ok "造出同名的持久 TUN：qiao0 已存在、没有进程持有（ip tuntap add dev qiao0 mode tun；$(tun_state)）" || bad "持久 TUN 没有造出来：$(cat "$OUT/g9-tun-before.txt")"
guard_on && ok "此时出站保护在内核里（第 5 步留下的，与隧道接口是否存在无关）" || bad "起 qiaod 之前出站保护已经不在"
run_a "$W/a.g9.log"; G9="$(cat "$W/g9.state")"; cat "$W/a.g9.log" >>"$OUT/g9-qiaod.log"
case "$G9" in
  up) note "实际行为：qiaod 不拒绝，附着到已存在的接口并正常启动（日志“端点已就绪”；$(tun_state)，地址 $(in_ns "$A" ip -o -4 addr show dev qiao0 | awk '{print $4}')）。上游 1.12.0 的“拒绝已存在的 TUN”在这里不适用：隧道接口由 internal/hostnet 的 OpenTUN 打开，不带 IFF_TUN_EXCL";;
  exit\ *) note "实际行为：qiaod 拒绝启动，退出码 ${G9#exit }，报错：$(tail -1 "$W/a.g9.log" | trunc 300)";;
  *) bad "qiaod 既没有退出也没有把隧道接口启用（10 秒）：$(tail -2 "$W/a.g9.log" | tr '\n' ' ' | trunc 300)";;
esac
guard_on && ok "出站保护仍在内核里" || bad "出站保护不见了"
if [ "$G9" = up ]; then
  t0="$(tx)"; probe_a; t1="$(tx)"; n="$(leaked)"
  [ "$t1" -gt "$t0" ] && [ "$n" = 0 ] && ok "附着在持久 TUN 上运行时：流量进隧道接口（发包计数 $t0 → $t1），物理链路上没有发往组网地址的包（G 计数 $n）" || bad "附着运行时：发包计数 $t0 → $t1，G 计数 $n"
  in_ns "$A" ip -d link show qiao0 | grep -q "persist off" && ok "qiaod 附着后把接口改回不持久（$(tun_state)）" || bad "qiaod 没有把接口改回不持久：$(tun_state)"
  kill_a
  in_ns "$A" ip -d link show qiao0 >"$OUT/g9-tun-after-kill.txt" 2>&1 || true
  in_ns "$A" ip -o -4 addr show dev qiao0 >>"$OUT/g9-tun-after-kill.txt" 2>&1 || true
  in_ns "$A" ip route get 10.77.0.3 >>"$OUT/g9-tun-after-kill.txt" 2>&1 || true
  if in_ns "$A" ip link show qiao0 >/dev/null 2>&1; then
    bad "qiaod 被杀之后接口没有随进程消失：$(tun_state)；地址 $(in_ns "$A" ip -o -4 addr show dev qiao0 | awk '{print $4}' | tr '\n' ' ')；到 10.77.0.3 的路由：$(in_ns "$A" ip route get 10.77.0.3 2>&1 | sed -n 1p | trunc 90)（g9-tun-after-kill.txt）"
  else
    ok "qiaod 被杀之后接口随进程消失，与它自己新建的接口一样（第 5 步）"
  fi
  probe_a; n="$(leaked)"
  guard_on && [ "$n" = 0 ] && ok "qiaod 被杀之后：出站保护仍在，ICMP 与 TCP 都没有出现在物理链路上（G 计数 $n）" || bad "qiaod 被杀后有 $n 个包从物理链路泄漏，或出站保护不在"
  r="$(rc in_ns "$A" "$BIN/qiaoctl" doctor --dir "$W/a" --json)"; cp "$W/last.out" "$OUT/doctor-a-stale-tun.json"
  DOC="$(python3 -c 'import json,sys
c={x["id"]:x for x in json.load(open(sys.argv[1]))["checks"]}
print(c["tun"]["status"], c["guard"]["status"], next((str(v) for k,v in c["tun"].items() if k not in ("id","status","title")), ""))' "$OUT/doctor-a-stale-tun.json" 2>/dev/null || echo "读不出 读不出")"
  note "此时 qiaoctl doctor 退出码 $r：tun=$(echo "$DOC" | cut -d' ' -f1)，guard=$(echo "$DOC" | cut -d' ' -f2)；tun 一项写的是：$(echo "$DOC" | cut -d' ' -f3- | trunc 160)（doctor-a-stale-tun.json）"
  [ "$(echo "$DOC" | cut -d' ' -f2)" = pass ] && ok "doctor 的 guard 一项为通过" || bad "doctor 的 guard 一项：$DOC"
  run_a "$W/a.g9b.log"; G9B="$(cat "$W/g9.state")"; cat "$W/a.g9b.log" >>"$OUT/g9-qiaod.log"
  [ "$G9B" = up ] && note "再起 qiaod：正常启动（接口已随上一个进程消失，由它新建）" || bad "再起 qiaod：$G9B；$(tail -1 "$W/a.g9b.log" | trunc 200)"
  kill_a
  in_ns "$A" ip tuntap del dev qiao0 mode tun 2>/dev/null || true

  # 属主：持久 TUN 可以登记一个非 root 的属主账户（ip tuntap add … user），该账户不需要特权就能附着。
  in_ns "$A" ip tuntap add dev qiao0 mode tun user nobody
  run_a "$W/a.g9c.log"; G9C="$(cat "$W/g9.state")"; cat "$W/a.g9c.log" >>"$OUT/g9-qiaod.log"
  [ "$G9C" = up ] && note "接口登记的属主是 nobody 时：qiaod 附着并启动，把属主与属组改成 root" || note "接口登记的属主是 nobody 时：$G9C；$(tail -1 "$W/a.g9c.log" | trunc 200)"
  if [ "$G9C" = up ]; then
    BUSY="$(as_nobody qiao0 1 2>&1 || true)"
    [ "$BUSY" = "refused EPERM" ] && ok "qiaod 持有接口期间，原先登记的账户 nobody 附着不上（$BUSY：属主已改成 root）" || bad "qiaod 运行时 nobody 的附着结果：$BUSY"
    kill_a
    ( as_nobody qiao0 4 >"$W/g9-nobody.out" 2>&1 || true ) & NB=$!; PIDS+=($NB)
    sleep 1; probe_a; wait "$NB" 2>/dev/null || true
    n="$(leaked)"; NBOUT="$(cat "$W/g9-nobody.out")"
    echo "qiaod 被杀之后，nobody 账户对 qiao0 做 TUNSETIFF 并读 4 秒：$NBOUT" >"$OUT/g9-nobody-attach.txt"
    case "$NBOUT" in
      refused\ *) ok "qiaod 被杀之后 nobody 附着不上：$NBOUT（接口已随进程消失，新建接口要特权）";;
      *) bad "qiaod 被杀之后 nobody 仍附着上了 qiao0：$NBOUT（g9-nobody-attach.txt）";;
    esac
    [ "$n" = 0 ] && ok "这期间发往组网地址的包没有出现在物理链路上（G 计数 $n）" || bad "有 $n 个包从物理链路泄漏"
  fi
  kill_a
  in_ns "$A" ip tuntap del dev qiao0 mode tun 2>/dev/null || true
  in_ns "$A" ip link show qiao0 >/dev/null 2>&1 && bad "接口还在" || ok "两种情形之后都没有留下 qiao0"
  run_a "$W/a.g9d.log"; G9D="$(cat "$W/g9.state")"
  [ "$G9D" = up ] && ok "删掉之后 qiaod 正常启动（接口由它自己新建）" || bad "删掉持久 TUN 之后 qiaod 起不来：$G9D；$(tail -1 "$W/a.g9d.log" | trunc 200)"
  kill_a
  in_ns "$A" ip link show qiao0 >/dev/null 2>&1 && bad "qiaod 自己建的隧道接口没有随进程消失" || ok "qiaod 自己建的接口不是持久的：进程被杀后随即消失，回到第 5 步结束时的状态"
else
  in_ns "$A" ip tuntap del dev qiao0 mode tun 2>/dev/null || true
fi
n="$(leaked)"
guard_on && [ "$n" = 0 ] && ok "本步全程出站保护都在，物理链路上没有出现过发往组网地址的包（G 计数 $n）" || bad "出站保护不在，或有 $n 个包泄漏"
rm -f "$G9NODE"
grep -qF -- "$(cat "$W/a.unlock")" "$OUT"/g9-* "$OUT/doctor-a-stale-tun.json" 2>/dev/null && bad "G9 的证据里有解锁秘密" || ok "G9 的证据文件里没有解锁秘密"

say "== 6 网段冲突预检（T29）"
in_ns "$C" ip link add m1adummy type veth peer name m1adummyp  # 容器内核未必有 dummy 模块
in_ns "$C" ip addr add 10.77.0.129/25 dev m1adummy
in_ns "$C" ip link set m1adummy up
unlink "$W/c.invite"; in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/c.invite" >/dev/null
r="$(rc in_ns "$C" "$BIN/qiao-install" client --dir "$W/c2" --unlock-file "$W/c.unlock" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$W/c.invite" --name "C 机")"
[ "$r" = 4 ] && grep -q "m1adummy" "$W/last.out" && grep -q "10.77.0.128/25" "$W/last.out" && [ ! -e "$W/c2" ] \
  && ok "退出码 4，指出接口与前缀，未落任何文件：$(sed -n 2p "$W/last.out")" || { bad "冲突预检（退出码 $r）"; cat "$W/last.out" >>"$LOG"; }
in_ns "$C" ip link del m1adummy

say "== 7 自定义网段（CL-02）"
in_ns "$S" "$BIN/qiao-admin" init --dir "$W/s2" --unlock-file "$W/s.unlock" --overlay 172.20.5.0/24 >"$W/init2.out"
FP2="$(sed -n 's/^信任根指纹：//p' "$W/init2.out")"
in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g2" --unlock-file "$W/g.unlock" --trust "$W/s2/trust.json" --trust-fingerprint "$FP2" --listen "$GIP:8444" --public-url "https://$GIP:8444" >/dev/null
ip netns exec "$G" "$BIN/qiao-gateway" serve --dir "$W/g2" --unlock-file "$W/g.unlock" 2>"$W/gw2.log" >/dev/null &
PIDS+=($!)
for _ in $(seq 50); do in_ns "$C" bash -c "exec 3<>/dev/tcp/$GIP/8444" 2>/dev/null && break; sleep 0.1; done
in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g2" --out "$W/c3.invite" >/dev/null
c3=(in_ns "$C" "$BIN/qiao-install" client --dir "$W/c3" --unlock-file "$W/c.unlock")
[ "$(rc "${c3[@]}" --bootstrap "$W/g2/bootstrap.json" --trust-fingerprint "$FP2" --invite-file "$W/c3.invite" --name "C 机")" = 3 ] || bad "自定义网段：提交申请"
id="$(in_ns "$C" "$BIN/qiaoctl" status --dir "$W/c3" --json | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d["enrollment_id"]);print(d["fingerprint"])' || true)"
in_ns "$S" "$BIN/qiao-admin" approve --dir "$W/s2" --unlock-file "$W/s.unlock" --bootstrap "$W/g2/bootstrap.json" --id "$(echo "$id" | sed -n 1p)" --fingerprint "$(echo "$id" | sed -n 2p)" >/dev/null
[ "$(rc "${c3[@]}")" = 0 ] || bad "自定义网段：领取身份"
ip netns exec "$C" "$BIN/qiaod" --dir "$W/c3" --unlock-file "$W/c.unlock" --listen "$(lab_ip c):4242" 2>"$W/c3.qiaod.log" >/dev/null &
PIDS+=($!)
for _ in $(seq 50); do in_ns "$C" ip link show qiao0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
sleep 0.2
in_ns "$C" ip -4 route show dev qiao0 | grep -q "^172.20.5.0/24 " && in_ns "$C" ip -4 addr show dev qiao0 | grep -q "172.20.5.2/24" && ok "自定义网段 172.20.5.0/24：地址与路由正确" || bad "自定义网段的地址或路由"
# 用另一个网络的引导文件重装已入网的设备：拒绝，身份不变。
all="$(hashes "$W/c3" '*.key binding.cbor cert.pem bootstrap.json')"
[ "$(rc "${c3[@]}" --bootstrap "$W/g/bootstrap.json" --trust-fingerprint "$FP" --invite-file "$W/c.invite")" != 0 ] && [ "$all" = "$(hashes "$W/c3" '*.key binding.cbor cert.pem bootstrap.json')" ] \
  && ok "已入网设备拒绝被另一个网络的引导文件覆盖" || bad "另一个网络的引导文件覆盖了现有身份"

say "== 8 交互向导与参数文件（OPS-01、OPS-05；T20）"
# 伪终端驱动：每一步等提示里的一段文字出现再回答；记录文件是终端上看到的全部内容（隐藏输入不回显）。
steps() { local f="$W/$1.script"; shift; : >"$f"; while [ $# -gt 0 ]; do printf '%s\t%s\n' "$1" "$2" >>"$f"; shift 2; done; }
drive() { local n="$1"; shift; set +e; python3 test/integration/lib/ptydrive.py "$W/$n.script" "$OUT/wizard-$n.txt" -- "$@" >/dev/null 2>>"$W/drive.err"; local r=$?; set -e; echo $r; }
gw3=(ip netns exec "$G" "$BIN/qiao-install" gateway --dir "$W/g3")   # 交给伪终端驱动执行：不能用 shell 函数 in_ns
r="$(rc in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g6" </dev/null)"
[ "$r" = 2 ] && [ ! -e "$W/g6" ] && ok "标准输入不是终端时不进向导、不等提问：缺参数直接报错（退出码 2），不落文件" || bad "非终端（退出码 $r）"
steps w1 "信任根文件路径" "" "组网网段 [" "10.66.8.1/24" "组网网段 [" "8.8.8.0/24" "组网网段 [" "10.66.8.0/24"
r="$(drive w1 "${gw3[@]}")"
[ "$r" = 3 ] && grep -q "主机位不为零" "$OUT/wizard-w1.txt" && grep -q "不在 RFC 1918 私有地址范围内" "$OUT/wizard-w1.txt" && grep -q "qiao-admin init --overlay 10.66.8.0/24" "$OUT/wizard-w1.txt" \
  && ok "网关向导：还没有信任根时先选网段；10.66.8.1/24、8.8.8.0/24 各被指出问题后重问，10.66.8.0/24 在本机预检通过，给出管理端要运行的命令（退出码 3）" || bad "网关向导选网段（退出码 $r）"
[ "$(ls -A "$W/g3")" = install-progress.json ] && [ "$(stat -c %a "$W/g3")" = 700 ] && ok "此时状态目录（0700）里只有进度文件，没有密钥与配置" || bad "选网段后状态目录：$(ls -A "$W/g3")"
in_ns "$S" "$BIN/qiao-admin" init --dir "$W/s3" --unlock-file "$W/s.unlock" --overlay 10.66.8.0/24 >"$W/init3.out"
FP3="$(sed -n 's/^信任根指纹：//p' "$W/init3.out")"
steps w2 "从断点继续" "" "信任根文件路径" "$W/s3/trust.json" "信任根指纹" "0000-1111" "信任根指纹" "$FP3" \
  "端点访问网关用的地址" "https://$GIP:8445" "控制服务监听地址" "$GIP:8445" "隧道 UDP 监听地址" "<KILL>"
r="$(drive w2 "${gw3[@]}")"
[ "$r" = 137 ] && grep -q "与文件的指纹不符" "$OUT/wizard-w2.txt" && grep -q "组网网段：10.66.8.0/24（上次的回答）" "$OUT/wizard-w2.txt" \
  && ok "带回管理端按所选网段生成的信任根后从断点继续：指纹不符时说明并重问；答到一半被 SIGKILL（退出码 137）" || bad "网关向导第二段（退出码 $r）"
# 向导停在提问上时持有状态目录锁：同一目录的另一个安装（参数方式）进不来。
steps w3 "从断点继续" "" "隧道 UDP 监听地址" "<WAIT 6>" "" "" "端点访问隧道用的" "" "转发密文" "" "现在配置后台网站" "n" \
  "选择 [1]" "1" "解锁秘密文件路径" "$W/g.unlock" "确认执行" "yes"
drive w3 "${gw3[@]}" >"$W/w3.rc" & DW=$!
for _ in $(seq 50); do grep -q "隧道 UDP 监听地址" "$OUT/wizard-w3.txt" 2>/dev/null && break; sleep 0.1; done
r="$(rc "${gw3[@]}" --trust "$W/s3/trust.json" --trust-fingerprint "$FP3" --listen "$GIP:8445" --public-url "https://$GIP:8445" --unlock-file "$W/g.unlock")"
[ "$r" = 1 ] && grep -q "另一个安装正在进行" "$W/last.out" && ok "向导进行中，同一目录的参数方式安装被拒：$(cat "$W/last.out")" || bad "并发安装（退出码 $r）：$(cat "$W/last.out")"
wait $DW || true
r="$(cat "$W/w3.rc")"
[ "$r" = 0 ] && [ "$(grep -c "（上次的回答）" "$OUT/wizard-w3.txt")" = 5 ] && [ -e "$W/g3/gateway.json" ] && [ ! -e "$W/g3/install-progress.json" ] \
  && ok "再运行从断点继续：已答的 5 项不再问，装完删掉进度文件（退出码 0）" || bad "网关向导第三段（退出码 $r）"
# 三种方式同一份配置：向导给出的等价命令换个目录照样执行；参数文件也一样。
cmd="$(grep -a -o "qiao-install gateway --.*" "$OUT/wizard-w3.txt" | tr -d '\r' | head -1)"
cmd4="$(echo "$cmd" | sed "s#--dir $W/g3 #--dir $W/g4 #")"
eval "in_ns \"\$G\" \"\$BIN/\"$cmd4" >/dev/null
cat >"$W/g5.yml" <<YML
# 网关无人值守安装（qiao-install gateway --config）
trust: $W/s3/trust.json
trust-fingerprint: "$FP3"
network-cidr: 10.66.8.0/24
public-url: https://$GIP:8445
listen: "$GIP:8445"
tunnel-listen: "0.0.0.0:4242"
tunnel-public: "$GIP:4242"
unlock-file: $W/g.unlock
YML
in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g5" --config "$W/g5.yml" >/dev/null
cmp -s "$W/g3/gateway.json" "$W/g4/gateway.json" && cmp -s "$W/g3/gateway.json" "$W/g5/gateway.json" && cmp -s "$W/g3/trust.json" "$W/g5/trust.json" \
  && ok "向导、它给出的等价命令（$(echo "$cmd" | wc -w) 个词）、参数文件三种方式得到逐字节相同的网关配置与信任根" || bad "三种方式的配置不同：$(diff "$W/g3/gateway.json" "$W/g5/gateway.json" | tr '\n' ' ')"
printf 'listen: "%s:9999"\n' "$GIP" >"$W/g7.yml"
r="$(rc in_ns "$G" "$BIN/qiao-install" gateway --dir "$W/g7" --config "$W/g7.yml" --listen "$GIP:8445")"
[ "$r" = 2 ] && grep -q "命令行的 --listen" "$W/last.out" && [ ! -e "$W/g7" ] && ok "参数文件与命令行给了不同的值：报错（退出码 2），不落文件" || bad "参数文件冲突（退出码 $r）"
# 端点向导：邀请码在终端上隐藏输入；第一次提交申请，批准后再运行从断点领取身份。
in_ns "$G" "$BIN/qiao-gateway" invite --dir "$W/g" --out "$W/cw.invite" >/dev/null
INV="$(cat "$W/cw.invite")"
printf 'unlock-cw-%s' "$(head -c 12 /dev/urandom | base64)" >"$W/cw.unlock"; chmod 600 "$W/cw.unlock"
cw=(ip netns exec "$C" "$BIN/qiao-install" client --dir "$W/cw")
steps c1 "引导文件路径" "$W/g/bootstrap.json" "信任根指纹" "$FP" "邀请码文件" "" "邀请码（输入时不显示）" "$INV" "设备名称" "向导机" \
  "选择 [1]" "1" "解锁秘密文件路径" "$W/cw.unlock" "选择 [1]" "2" "加进操作组的本机账户" "" "启用凭动态码批准" "" "确认执行" "yes"
r="$(drive c1 "${cw[@]}")"
[ "$r" = 3 ] && grep -q "邀请码是在终端上输入的" "$OUT/wizard-c1.txt" && [ -e "$W/cw/install-progress.json" ] \
  && ok "端点向导：提交入网申请（退出码 3），进度留着等批准后再运行" || bad "端点向导提交（退出码 $r）：$(tail -3 "$OUT/wizard-c1.txt")"
! grep -qF -- "$INV" "$OUT/wizard-c1.txt" "$W/cw/install-progress.json" && ! grep -a "qiao-install client --" "$OUT/wizard-c1.txt" | grep -q -- "--invite" \
  && ok "隐藏输入的邀请码不在屏幕记录、进度文件与等价命令里" || bad "邀请码外泄"
st="$(in_ns "$C" "$BIN/qiaoctl" status --dir "$W/cw" --json || true)"   # 待批准时 status 以退出码 3 结束
in_ns "$S" "$BIN/qiao-admin" approve --dir "$W/s" --unlock-file "$W/s.unlock" --bootstrap "$W/g/bootstrap.json" \
  --id "$(echo "$st" | python3 -c 'import json,sys;print(json.load(sys.stdin)["enrollment_id"])')" --fingerprint "$(echo "$st" | python3 -c 'import json,sys;print(json.load(sys.stdin)["fingerprint"])')" >/dev/null
steps c2 "从断点继续" "" "确认执行" "yes"
r="$(drive c2 "${cw[@]}")"
[ "$r" = 0 ] && grep -q "入网申请：已提交" "$OUT/wizard-c2.txt" && grep -q "本机已入网" "$OUT/wizard-c2.txt" && [ ! -e "$W/cw/install-progress.json" ] \
  && ok "批准后再运行：不再问邀请码与名称，领取身份（退出码 0），删掉进度文件" || bad "端点向导领取（退出码 $r）：$(tail -3 "$OUT/wizard-c2.txt")"

say "== 9 秘密不外泄（T01、PRIV-01、OPS-01）"
secrets=("$(cat "$W/g.unlock")" "$(cat "$W/a.invite")" "$(cat "$W/b.invite")" "$(cat "$W/a.unlock")" "$(cat "$W/s.unlock")" "$INV" "$(cat "$W/cw.unlock")")
leak=0
for s in "${secrets[@]}"; do
  for p in "${PIDS[@]}"; do [ -r "/proc/$p/cmdline" ] && tr '\0' ' ' <"/proc/$p/cmdline" | grep -qF -- "$s" && leak=1; done
  grep -qF -- "$s" "$W/gw.log" "$W"/*.qiaod.log "$LOG" "$OUT"/wizard-*.txt && leak=1
  grep -qaF -- "$s" "$W/g/gateway.db" "$W/g/gateway.db-wal" 2>/dev/null && leak=1
done
[ "$leak" = 0 ] && ok "进程参数、服务日志、网关库、向导的屏幕记录中都没有邀请码与解锁秘密" || bad "发现秘密外泄"
ls "$W/g" | grep -Eq '^(auth|audit|issuer|policy|freshness)\.key$' && bad "网关目录里有不该有的私钥" || ok "网关目录里只有控制通路 TLS 密钥与网关自己的隧道密钥，没有任何签名私钥：$(ls "$W/g" | tr '\n' ' ')"
find "$W/a" "$W/b" "$W/s" -name '*.key' ! -perm 600 | grep -q . && bad "有密钥文件权限不是 600" || ok "所有密钥文件权限均为 600"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

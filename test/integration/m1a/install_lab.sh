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
#   - 网段与本机已有网络重叠时安装器拒绝并指出接口与前缀，不落任何文件；
#   - 自定义网段可用；不合规的网段在建网时被拒；
#   - 进程参数、网关日志、网关库里都找不到邀请码与解锁秘密。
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
for c in qiao-admin qiao-gateway qiao-install qiaod qiaoctl; do go build -o "$BIN/$c" "./cmd/$c"; done

G="$(lab_ns g)"; S="$(lab_ns s)"; A="$(lab_ns a)"; B="$(lab_ns b)"; C="$(lab_ns c)"
GIP="$(lab_ip g)"
PIDS=()
FAILS=0
say() { echo "$*" | tee -a "$LOG"; }
ok() { say "  通过  $*"; }
bad() { say "  未通过 $*"; FAILS=$((FAILS + 1)); }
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

say "== 8 秘密不外泄（T01、PRIV-01、OPS-01）"
secrets=("$(cat "$W/g.unlock")" "$(cat "$W/a.invite")" "$(cat "$W/b.invite")" "$(cat "$W/a.unlock")" "$(cat "$W/s.unlock")")
leak=0
for s in "${secrets[@]}"; do
  for p in "${PIDS[@]}"; do [ -r "/proc/$p/cmdline" ] && tr '\0' ' ' <"/proc/$p/cmdline" | grep -qF -- "$s" && leak=1; done
  grep -qF -- "$s" "$W/gw.log" "$W"/*.qiaod.log "$LOG" && leak=1
  grep -qaF -- "$s" "$W/g/gateway.db" "$W/g/gateway.db-wal" 2>/dev/null && leak=1
done
[ "$leak" = 0 ] && ok "进程参数、服务日志、网关库中都没有邀请码与解锁秘密" || bad "发现秘密外泄"
ls "$W/g" | grep -Eq '^(auth|audit|issuer|policy|freshness)\.key$' && bad "网关目录里有不该有的私钥" || ok "网关目录里只有控制通路 TLS 密钥与网关自己的隧道密钥，没有任何签名私钥：$(ls "$W/g" | tr '\n' ' ')"
find "$W/a" "$W/b" "$W/s" -name '*.key' ! -perm 600 | grep -q . && bad "有密钥文件权限不是 600" || ok "所有密钥文件权限均为 600"

say ""
if [ "$FAILS" = 0 ]; then say "结果：全部通过"; else say "结果：$FAILS 项未通过"; exit 1; fi

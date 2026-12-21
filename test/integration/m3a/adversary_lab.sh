#!/usr/bin/env bash
# M3-A 第十批：对抗与旁路（T02、X01、T14；ID-02、CRY-01、CRY-02、REUSE-01、CL-04、GW-06、PRIV-01）。
# 需要 root 与已启动的实验网（make lab-up）。S 管理端兼状态签名器，G 网关，A、B、C 端点；全部用编译出的命令操作。
#
# 核对：
#   1 失陷网关（T02）：攻击者有 G 的 root，用网关自己的控制 TLS 钥匙冒充网关，改写发给端点的同步应答
#     （test/integration/lib/gwmitm.py）：冒充的对端绑定、改过一个字节的策略视图、别的设备的视图、
#     全量策略与全网证明、旧的宽规则快照、不给状态。每一种端点都不采用，策略版本与证明序号不变，
#     B 的本机撤回仍然有效，三端的授权记录与攻击之前相同。签名器不监听任何端口，网关无从调用它；
#     网关上的私钥文件只有它自己的。发布清单被替换的情形见第六批 release_lab 第 3 步
#   2 隧道报文（X01）：在 B 上扣留 A 发来的密文，之后从 A 的地址重新注入（test/integration/lib/wire.py）：
#     窗口内迟到的包交付一次，重放不交付，落后超过重放窗口（上游 8192）的不交付；
#     改一位密文、把计数器改成 2^64-1 的包不交付，也不推动重放窗口（原包随后照常交付）；
#     A 的 root 用自己生成的根另签一张同编号、同地址、同公钥的证书，B 不与它建隧道
#   3 容器发布入口（T14）：B 的命名空间里跑真实的 dockerd，容器把 80 发布到宿主 9100；
#     A 不经组网直接连 B 的底层地址:9100 连得上；声明 9100 仅组网可达时 qiaoctl doctor 不通过并指出容器发布端口
#   4 同上，但 dockerd 关掉用户态端口代理（userland-proxy=false）：没有 docker-proxy，A 照样连得上；记下宿主上谁占着 9100
#     （本机的 Docker 29 由 dockerd 自己占住），doctor 不通过。再造一个只有地址转换、没有任何监听的发布：照 Docker 的
#     写法加两条 DNAT（外来的与本机发出的），把 9101 转给容器的 80。A 连得上，监听清单里没有 9101；doctor 从本机试连
#     声明的端口，不通过并写明经哪个地址连得上
#   5 被攻破的成员报告假中继：攻击者用 C 的身份起隧道节点（test/tools/rogue），向网关报告“C 的中继是 B”。A↔C 直连在两端入口丢弃，
#     A 申请访问 C 时向网关问 C 的地址与中继：名单（qiao.relay_allow，只有网关）外的 B 不用，A 的日志记下警告；A 与 C 之间
#     只出现经网关的中继（C 按 A 报告的中继回连），没有经 B 的。A↔B 照常直连。对照：C 改报“网关与 B”，A 经网关中继连上 C
#   6 同网段的非成员不经隧道直连：S 把 B 的组网地址路由到 B 的底层地址，直接向 B 的物理口发 TCP；再冒充 A 的组网地址发 UDP。
#     两种都被 B 的 qiao_guard input 链丢弃，服务收不到；A 经隧道访问照常
#   7 Podman 的发布入口（T14，第十九批）：B 的命名空间里用 Podman 把容器的 80 发布到宿主 9100。A 不经组网连得上；
#     记下宿主上谁占着 9100；doctor 不通过。对照：只发布到 B 的组网地址时，A 从底层连不上，doctor 通过。没装 podman 时登记未执行
#   8 Kubernetes 的发布入口（T14，第十九批）：B 的命名空间里跑真实的 k3s（单节点），一个 Pod 同时用 hostPort 9102 与
#     NodePort 30100 发布。两个端口 A 都连得上，B 上都没有监听；doctor 靠本机试连判不通过。k3s 与它的离线镜像放在
#     K3S_DIR（默认 /var/tmp/qiao-k3s，文件 k3s、k3s-airgap-images-amd64.tar.zst，取自 k3s 的发行页并核对过摘要）；没有时登记未执行。
#     k3s 用 /run/k3s、/var/lib/kubelet 等固定位置，实验结束时清掉：别在跑着别的 k3s 的主机上运行
#
# 用法：test/integration/m3a/adversary_lab.sh [证据输出目录]
set -euo pipefail
cd "$(dirname "$0")/../../.."
OUT="${1:-docs/evidence/M3-A/adversary}"
mkdir -p "$OUT"
LOG="$OUT/adversary_lab.txt"
: >"$LOG"
source test/integration/lib/lab.sh
go build -o "$BIN/rogue" ./test/tools/rogue
MW="$W/mitm"; mkdir -p "$MW"
DK="$W/docker"
PD="$W/podman"; KD="$W/k3s"; K3S_DIR="${K3S_DIR:-/var/tmp/qiao-k3s}"
PRUN="/run/qiao-lab-pd.$$"   # Podman 要求 runroot 不超过 50 个字符，实验的临时目录可能更长
pm() { # 同 dockerd：ip netns exec 里没有宿主的 cgroup 挂载，先照宿主挂上（CGROUPS 在第 3 步算出）
  ip netns exec "$B" sh -c 'if [ "$1" = v2 ]; then mount -t cgroup2 cgroup2 /sys/fs/cgroup || exit 1
    else mount -t tmpfs -o mode=755 cgroup /sys/fs/cgroup || exit 1
      printf "%s\n" "$1" | while read -r d o; do mkdir -p "$d" && mount -t cgroup -o "$o" cgroup "$d" || exit 1; done || exit 1; fi
    shift; exec podman "$@"' sh "$CGROUPS" --root "$PD/root" --runroot "$PRUN" --tmpdir "$PD/tmp" --cgroup-manager cgroupfs --network-config-dir "$PD/net" "$@"
}
kc() { ip netns exec "$B" "$K3S_DIR/k3s" kubectl --kubeconfig "$KD/kubeconfig" "$@"; }
k3s_stop() { # 停掉 k3s 与它起的进程，卸掉它的挂载，删掉 Pod 的命名空间与它在 B 里装的规则、接口。k3s 会改自己的进程名，只能按进程号停
  local kids m n t; kids="$(pgrep -P "$KPID" | tr '\n' ' ')"
  kill -TERM "$KPID" 2>/dev/null || true
  for _ in $(seq 30); do kill -0 "$KPID" 2>/dev/null || break; sleep 0.2; done
  kill -KILL "$KPID" $kids 2>/dev/null || true
  pkill -KILL -f "containerd-shim-runc-v2 -namespace k8s.io" 2>/dev/null || true
  for n in $(ip netns list 2>/dev/null | awk '/^cni-/{print $1}'); do ip netns pids "$n" 2>/dev/null | xargs -r kill -KILL 2>/dev/null || true; ip netns del "$n" 2>/dev/null || true; done
  for m in $(awk -v d="$KD" '$2 ~ "^/run/k3s" || $2 ~ "^/var/lib/kubelet" || index($2, d) == 1 {print $2}' /proc/self/mounts | sort -r); do umount -l "$m" 2>/dev/null || true; done
  for t in nat filter mangle raw; do in_ns "$B" iptables -t $t -F 2>/dev/null || true; in_ns "$B" iptables -t $t -X 2>/dev/null || true; done
  for t in nat filter mangle raw; do in_ns "$B" ip6tables -t $t -F 2>/dev/null || true; in_ns "$B" ip6tables -t $t -X 2>/dev/null || true; done
  for n in cni0 flannel.1 $(in_ns "$B" ip -o link 2>/dev/null | sed -n 's/^[0-9]*: \(veth[0-9a-f]*\)@.*/\1/p'); do in_ns "$B" ip link del "$n" 2>/dev/null || true; done
  in_ns "$B" sysctl -qw net.ipv4.conf.all.route_localnet=0 2>/dev/null || true   # kube-proxy 打开的
  rm -rf /run/k3s /run/flannel /var/lib/kubelet/pods /var/lib/cni
  [ -n "${RB:-}" ] && [ -e "$RB/runc.real" ] && mv -f "$RB/runc.real" "$RB/runc" || true   # 程序目录可能在实验的临时目录之外：把 runc 换回去
  KPID=""
}
docker_cleanup() {
  [ -S "$DK/sock" ] && DOCKER_HOST="unix://$DK/sock" docker rm -f web >/dev/null 2>&1 || true
  [ -n "${DPID:-}" ] && kill "$DPID" 2>/dev/null && wait "$DPID" 2>/dev/null || true   # dockerd 收到 TERM 会先停掉自己管的 containerd
  in_ns "$G" nft delete table ip lab_mitm 2>/dev/null || true
  in_ns "$B" nft delete table ip lab_hold 2>/dev/null || true
  in_ns "$B" nft delete table ip lab_dnat 2>/dev/null || true
  for t in nat filter mangle raw; do in_ns "$B" iptables -t $t -F 2>/dev/null || true; in_ns "$B" iptables -t $t -X 2>/dev/null || true; done
  in_ns "$B" iptables -P FORWARD ACCEPT 2>/dev/null || true
  in_ns "$B" ip link del docker0 2>/dev/null || true
  in_ns "$A" nft delete table ip lab_relay 2>/dev/null || true
  in_ns "$C" nft delete table ip lab_relay 2>/dev/null || true
  umount -R "$DK" 2>/dev/null || true
  [ -d "$PD" ] && pm rm -f web >/dev/null 2>&1 || true
  in_ns "$B" ip link del podman0 2>/dev/null || true
  umount -R "$PRUN" 2>/dev/null || true; rm -rf "$PRUN"
  [ -n "${KPID:-}" ] && k3s_stop || true
}
trap 'exec 2>>"$W/cleanup.err"; docker_cleanup; lab_cleanup' EXIT

reach() { in_ns "${NSOF[$1]}" timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; }   # 节点 目的 端口
st() { ctl "$1" peers --json 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin).get(sys.argv[1],""))' "$2"; }   # 节点 字段（为空的字段 qiaod 不输出，记为空）
pv() { ctl "$1" rules --json | jget policy_version; }
pub() { # 策略文件 → 等 A、B、C 都按这一版执行，打印版本
  local v; v="$("${ADM[@]}" policy "${AF[@]}" --bootstrap "$W/g/bootstrap.json" --file "$1" | tee -a "$LOG" | sed -n 's/^策略第 \([0-9]*\) 版已签署.*/\1/p')"
  for _ in $(seq 150); do [ "$(pv a)" = "$v" ] && [ "$(pv b)" = "$v" ] && [ "$(pv c)" = "$v" ] && { echo "$v"; return 0; }; sleep 0.2; done
  bad "策略第 $v 版没有到达三端（A=$(pv a) B=$(pv b) C=$(pv c)）"; echo "$v"
}
grants() { # 三端的授权记录（编号、状态、是否生效），用来比较攻击前后
  for n in a b c; do
    for d in request inbox; do ctl "$n" "$d" --json | python3 -c 'import json,sys
for r in sorted(json.load(sys.stdin), key=lambda r: r["request_id"]): print(sys.argv[1], sys.argv[2], r["request_id"], r["state"], r.get("effective", ""))' "$n" "$d"; done
  done
}

say "== 0 搭建：建网、网关、三台设备、状态签名器；G 上的冒充者先以原样转发的方式插在端点与网关之间"
lab_setup
enroll a; enroll b; enroll c
# 攻击者在 G 上：用网关状态目录里的控制 TLS 钥匙起一个冒充的控制端点，把 A、B、C 发往 8443 的连接重定向过去。
ip netns exec "$G" python3 "$LIB/gwmitm.py" "$GIP" 18443 "$GIP:8443" "$W/g" "$MW" >"$W/mitm.out" 2>"$W/mitm.err" & PIDS+=($!)
for _ in $(seq 50); do grep -q READY "$W/mitm.out" && break; sleep 0.1; done
in_ns "$G" nft -f - <<NFT
table ip lab_mitm {
  chain pre { type nat hook prerouting priority -100; ip saddr { $AIP, $BIP, $CIP } tcp dport 8443 redirect to :18443; }
}
NFT
start_qiaod a; start_qiaod b; start_qiaod c
start_signer
for n in a b c; do for _ in $(seq 150); do [ "$(ctl "$n" rules --json | jget proof_valid_until)" != 0 ] && break; sleep 0.2; done; done
say "  设备：A=${VIP[a]} B=${VIP[b]} C=${VIP[c]}"
cat >"$W/p1.json" <<JSON
{"rules":[
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":22},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"tcp","port":7000},
 {"src":"${DEV[a]}","dst":"${DEV[b]}","proto":"udp","port":9300},
 {"src":"${DEV[c]}","dst":"${DEV[b]}","proto":"tcp","port":22}
]}
JSON
V1="$(pub "$W/p1.json")"
for p in 22 7000; do ip netns exec "$B" python3 "$LIB/tcp.py" serve "${VIP[b]}" $p & PIDS+=($!); done
ip netns exec "$B" python3 "$LIB/wire.py" sink "${VIP[b]}" 9300 "$W/sink.txt" & PIDS+=($!)
touch "$W/sink.txt"
ID22="$(grant a b 22)" && ID7000="$(grant a b 7000)" && IDC22="$(grant c b 22)" || bad "授权没有走通"
IDU="$(request a "${DEV[b]}" 9300 --proto udp --for 8h)"
wait_row b in "$IDU" state pending 15 && approve b "$IDU" --for 8h >/dev/null && wait_row a out "$IDU" effective true 15 || bad "A→B UDP 9300 没有生效"
reach a "${VIP[b]}" 22 && reach a "${VIP[b]}" 7000 && reach c "${VIP[b]}" 22 && ok "第 $V1 版：A→B:22、A→B:7000、C→B:22 已批准并连通，A→B UDP 9300 已批准" || bad "授权后不通"
# C 的这份应答里，C→B:22 的规则还在：留作后面“旧的宽规则快照”。
CSNAP="$(ls -1 "$MW/rec/$CIP"-*.json | sort -t- -k2 -n | tail -1)"; cp "$CSNAP" "$W/c-v$V1.json"
ctl b withdraw --id "$ID7000" >/dev/null
wait_row a out "$ID7000" state withdrawn 15 && ! reach a "${VIP[b]}" 7000 && ok "B 在本机撤回 A→B:7000：A 收到撤回，7000 不通" || bad "B 撤回 7000：$(row a out "$ID7000" state)"
sed '/"src":"'"${DEV[c]}"'"/d; s/"port":9300},/"port":9300}/' "$W/p1.json" >"$W/p2.json"
V2="$(pub "$W/p2.json")"
for _ in $(seq 50); do reach c "${VIP[b]}" 22 || break; sleep 0.2; done
! reach c "${VIP[b]}" 22 && ok "管理端发布第 $V2 版，去掉 C→B:22 这条中央规则：C→B:22 不通" || bad "去掉规则后 C 仍连得上 B:22"
sleep "${SYNC_INTERVAL%s}"; sleep 1
CSNAP="$(ls -1 "$MW/rec/$CIP"-*.json | sort -t- -k2 -n | tail -1)"; cp "$CSNAP" "$W/c-now.json"
grants >"$OUT/grants-before.txt"

say "== 1 失陷网关（T02）：网关的 root 改写同步应答"
note "冒充者用的是网关状态目录里的 control-tls.key（0600 明文，网关无人值守自启所需），端点按引导文件里的公钥指纹认它，认不出区别"
mode() { printf '%s' "$1" >"$MW/mode.json.tmp"; mv "$MW/mode.json.tmp" "$MW/mode.json"; }   # 整份替换，冒充者不会读到半份
served() { grep -c " $1 $2\$" "$MW/attacks.log" 2>/dev/null || echo 0; }
attack() { # 节点 方式 期望出现在 last_sync_error 里的字样 说明 [附加参数 JSON 片段]
  local n="$1" how="$2" want="$3" what="$4" extra="${5:-}" ip; ip="$(lab_ip "$1")"
  local v0 s0 e=""; v0="$(pv "$n")"; s0="$(st "$n" proof_sequence)"
  mode "{\"$ip\": {\"how\": \"$how\"$extra}}"
  for _ in $(seq 100); do
    e="$(st "$n" last_sync_error)"
    if [ -n "$want" ]; then [[ "$e" == *"$want"* ]] && [ "$(served "$ip" "$how")" -ge 2 ] && break
    else [ "$(served "$ip" "$how")" -ge 2 ] && break; fi
    sleep 0.2
  done
  local v1 s1; v1="$(pv "$n")"; s1="$(st "$n" proof_sequence)"
  # 冒充绑定那一种，应答其余部分是真的：签名器恰好在这期间签了新一轮时，序号会正常前进，只比版本。
  if { [ -z "$want" ] || [[ "$e" == *"$want"* ]]; } && [ "$v1" = "$v0" ] && { [ "$s1" = "$s0" ] || [ "$how" = fake-peer ]; }; then
    ok "$what：${n^^} 不采用（$(served "$ip" "$how") 次同步都收到改写的应答；${e:+本机记下“$(echo "$e" | trunc 70)”；}策略仍是第 $v1 版，证明序号仍是 $s1）"
  else bad "$what：${n^^} 版本 $v0→$v1，序号 $s0→$s1，同步错误“$e”"; fi
  echo "$n $how: $e" >>"$OUT/sync-errors.txt"
  mode '{}'
  for _ in $(seq 100); do [ -z "$(st "$n" last_sync_error)" ] && break; sleep 0.2; done
  [ -z "$(st "$n" last_sync_error)" ] || bad "恢复原样转发后 ${n^^} 仍同步失败：$(st "$n" last_sync_error)"
}
: >"$OUT/sync-errors.txt"
# 冒充者按字节替换绑定里的地址文本，所以要同样长度、且没有分给任何设备的地址（不能撞上 A、C 的真实地址）。
FAKE=""; for o in $(seq 2 254); do f="${VIP[b]%.*}.$o"; [ "${#f}" = "${#VIP[b]}" ] || continue
  case " ${VIP[a]} ${VIP[b]} ${VIP[c]} " in *" $f "*) continue ;; esac; FAKE="$f"; break; done
[ -n "$FAKE" ] || bad "找不到与 ${VIP[b]} 同长、未分配的地址"
attack a fake-peer "" "冒充的设备绑定（拷 B 的绑定，把地址 ${VIP[b]} 换成 $FAKE，没有签发密钥的签名）" ", \"peer_ip\": \"${VIP[b]}\", \"fake_ip\": \"$FAKE\""
ctl a peers --json | python3 -c 'import json,sys;d=json.load(sys.stdin);assert sys.argv[1] not in [p["ip"] for p in d["peers"]]' "$FAKE" && reach a "${VIP[b]}" 22 \
  && ok "A 的对端里没有 $FAKE，到 B 的真实绑定不受影响（A→B:22 照常）" || bad "冒充的绑定出现在 A 的对端里，或 A→B:22 断了"
attack a tamper-view "验证失败" "改过一个字节的 A 的策略视图（攻击者自己加规则，签不出策略密钥的签名）"
attack a other-view "适用设备不符" "把 C 的视图与证明给 A（都有合法签名，但适用于 C）" ", \"file\": \"$W/c-now.json\""
attack b full-policy "验证失败" "把网关库里的全量策略与全网证明给 B（合法签名，但端点只接受本机的视图）"
attack c rollback "低于本机已接受的版本" "把第 $V1 版时 C 的应答原样再给 C（合法签名的旧快照，C→B:22 规则还在）" ", \"file\": \"$W/c-v$V1.json\""
attack a no-state "没有给出本机的状态" "不给 A 状态（只留对端，假装网关这里没有）"
! reach c "${VIP[b]}" 22 && reach a "${VIP[b]}" 22 && ! reach a "${VIP[b]}" 7000 \
  && ok "攻击之后：C→B:22 仍不通，B 撤回的 A→B:7000 仍不通，A→B:22 照常" || bad "攻击之后的访问不符：C→B:22 $(reach c "${VIP[b]}" 22 && echo 通 || echo 不通)、A→B:7000 $(reach a "${VIP[b]}" 7000 && echo 通 || echo 不通)"
grants >"$OUT/grants-after.txt"
cmp -s "$OUT/grants-before.txt" "$OUT/grants-after.txt" && ok "三端的授权记录与攻击之前逐行相同（$(wc -l <"$OUT/grants-after.txt") 行），没有新授权" || bad "授权记录变了：$(diff "$OUT/grants-before.txt" "$OUT/grants-after.txt" | head -3 | tr '\n' ' ')"
cp "$MW/attacks.log" "$OUT/attacks.log"
in_ns "$S" ss -ltnupH >"$OUT/signer-listen.txt" || true
! grep -q "pid=$SIGPID," "$OUT/signer-listen.txt" && kill -0 "$SIGPID" && ok "状态签名器在运行，不监听任何 TCP/UDP 端口（S 上 ss -ltnup 见 signer-listen.txt）：网关只能接收它推来的状态，无从调用它" || bad "签名器在监听端口"
note "签名器签什么由管理端决定：证明只引用管理端用策略密钥签好的策略版本，每份视图都按全量策略重算、逐字节比较（freshness.Authority.IssueView，TestSignerPerDeviceViews）；网关递来的入网申请须管理端核对指纹后批准（M1-A）"
( cd "$W/g" && find . -type f | sort | while read -r f; do
    k=""; grep -qa "PRIVATE KEY" "$f" && k="（含 PEM 私钥）"
    echo "${f#./} $(stat -c %a "$f")$k"
  done ) >"$OUT/gateway-files.txt"
gwkeys="$(grep -E "\.key |私钥" "$OUT/gateway-files.txt" | awk '{print $1}' | sort | tr '\n' ' ')"
# 网关自己的三把：控制通路 TLS（明文 0600）、网关隧道（灯塔与中继，与端点的同名文件无关）、网站服务秘密（conf.FileTunnelKey、FileWebKey）。
# 网站服务秘密在初始化后台网站时才生成（setup.WebKeys），本实验不初始化网站，所以可以没有。
[[ "$gwkeys" =~ ^control-tls\.key\ tunnel\.key\ (web\.key\ )?$ ]] && ! grep -qE "(^| )(auth|audit|issuer|policy|freshness)\.key " "$OUT/gateway-files.txt" \
  && ok "G 状态目录里的密钥文件只有网关自己的：$gwkeys（与 dev/17 密钥清单一致；网站服务秘密 web.key 在初始化网站时才生成，本实验没有初始化）；没有端点的授权、审计私钥，也没有签发、策略、状态签名私钥" || bad "G 上的密钥文件：$gwkeys"
note "端点之间的会话密钥只在两端的握手里派生（上游 Noise IK），经网关中继时网关只转发密文（M0-A relay_ciphertext、M2-B secrecy 第 7 步）"

say "== 2 隧道报文（X01）：扣留、重放、窗口边界、篡改、不受信的根"
got() { grep -cx "$1" "$W/sink.txt" || true; }
hold() { # 标记：在 B 上丢掉 A 发来的外层包，同时在丢之前抓下来；A 发一个内容为“标记-1”的 UDP 包
  # 直接用 ip netns exec（它 exec 成 python）：$! 就是抓包进程，kill 才停得下来；套一层 in_ns 函数会只杀掉外面的子 shell。
  ip netns exec "$B" python3 "$LIB/wire.py" capture eth0 "$AIP" "$BIP" 4242 "$W/hold-$1.hex" >"$W/cap.out" & local cp=$!
  for _ in $(seq 50); do grep -q READY "$W/cap.out" && break; sleep 0.1; done
  in_ns "$B" nft -f - <<NFT
table ip lab_hold {
  chain pre { type filter hook prerouting priority -400; ip saddr $AIP udp dport 4242 drop; }
}
NFT
  in_ns "$A" python3 "$LIB/wire.py" send "${VIP[b]}" 9300 "$1"
  sleep 0.3
  in_ns "$B" nft delete table ip lab_hold
  kill "$cp"; wait "$cp" 2>/dev/null || true
}
ctr() { in_ns "$A" python3 "$LIB/wire.py" counters "$1" | awk -F'counter=' '/type=1 /{print $2}' | tail -1; }   # 文件里最后一个业务报文的计数器
inject() { in_ns "$A" python3 "$LIB/wire.py" inject "$@" >>"$W/inject.out"; sleep 0.5; }
fill() { in_ns "$A" python3 "$LIB/wire.py" send "${VIP[b]}" 9300 "$1" "$2"; for _ in $(seq 100); do [ "$(grep -c "^$1-" "$W/sink.txt" || true)" -ge "$2" ] && break; sleep 0.1; done; }
wait_path a "${VIP[b]}" direct 30 >/dev/null || bad "A→B 不是直连：抓不到 A 直接发给 B 的外层包"
fill warm 5
[ "$(grep -c '^warm-' "$W/sink.txt")" = 5 ] && ok "A→B UDP 9300 经隧道送达（5/5）" || bad "UDP 业务不通：$(grep -c '^warm-' "$W/sink.txt" || true)/5"
hold late1; K1="$(ctr "$W/hold-late1.hex")"
[ "$(got late1-1)" = 0 ] && [ -n "$K1" ] && ok "B 收包前丢掉 A 的外层包、同时抓下：late1 没有交付（扣下 $(wc -l <"$W/hold-late1.hex") 个外层包，业务包计数器 $K1）" || bad "扣留没成功：交付 $(got late1-1) 次，计数器“$K1”"
fill fill1 100
inject "$W/hold-late1.hex" asis
[ "$(got late1-1)" = 1 ] && ok "之后又发了 100 个包，再从 A 的地址注入扣下的包：在重放窗口内，交付一次（迟到的包照常收下）" || bad "窗口内迟到的包交付了 $(got late1-1) 次"
inject "$W/hold-late1.hex" asis
[ "$(got late1-1)" = 1 ] && ok "同一个包再注入一次：重放，不交付（仍是 1 次）" || bad "重放的包交付了 $(got late1-1) 次"
hold late2; K2="$(ctr "$W/hold-late2.hex")"
inject "$W/hold-late2.hex" counter
[ "$(got late2-1)" = 0 ] && ok "扣下的包把计数器 $K2 改成 2^64-1 后注入：不交付（计数器在认证数据里）" || bad "伪造计数器的包交付了"
inject "$W/hold-late2.hex" flip
[ "$(got late2-1)" = 0 ] && ok "改一位密文后注入：不交付" || bad "改过密文的包交付了"
fill after 20
[ "$(grep -c '^after-' "$W/sink.txt")" = 20 ] && ok "之后的正常业务 20/20 交付：伪造计数器的包没有推动重放窗口" || bad "伪造计数器之后正常业务只交付 $(grep -c '^after-' "$W/sink.txt" || true)/20"
inject "$W/hold-late2.hex" asis
[ "$(got late2-1)" = 1 ] && ok "原样注入扣下的那个包：交付一次（前两次是在认证上被拒，没有占用它的计数器）" || bad "原包交付了 $(got late2-1) 次"
hold late3; K3="$(ctr "$W/hold-late3.hex")"
fill fill2 8600
hold mark; KM="$(ctr "$W/hold-mark.hex")"
inject "$W/hold-mark.hex" asis
inject "$W/hold-late3.hex" asis
[ "$(got mark-1)" = 1 ] && [ "$(got late3-1)" = 0 ] && [ $((KM - K3)) -gt 8192 ] \
  && ok "扣下计数器 $K3 的包后又发了 8600 个，最新计数器 $KM（相差 $((KM - K3))，大于上游重放窗口 8192）：注入扣下的包，不交付" \
  || bad "窗口外：mark 交付 $(got mark-1) 次，late3 交付 $(got late3-1) 次，计数器 $K3→$KM"
note "这组报文都来自 A 的真实地址与端口，B 照常按会话索引找到隧道；上游的判定顺序是先查窗口、再解密认证、认证过了才更新窗口（connection_state.go Decrypt），这里与上游测试 bits_test.go 一致"
cp "$W/inject.out" "$OUT/inject.txt"
# 不受信的根：A 的 root 停掉 qiaod，用自己生成的根给 A 的编号、地址与隧道公钥另签一张证书。
stop_qiaod a
in_ns "$A" nft delete table inet qiao_guard 2>/dev/null || true
ip netns exec "$A" "$BIN/rogue" --dir "$W/a" --unlock-file "$W/unlock" --listen "$AIP:4300" --tun rogue0 --foreign-ca \
  --peer "${VIP[b]}=$BIP:4242" >"$W/rogue-foreign.log" 2>&1 & RG=$!; PIDS+=($RG)
for _ in $(seq 50); do in_ns "$A" ip link show rogue0 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
open=no; for _ in $(seq 10); do reach a "${VIP[b]}" 22 && { open=yes; break; }; sleep 0.5; done
kill "$RG" 2>/dev/null || true; wait "$RG" 2>/dev/null || true
[ "$open" = no ] && grep -q READY "$W/rogue-foreign.log" && ok "A 的 root 用自己生成的根另签证书（编号、地址、隧道公钥都与 A 相同），起隧道节点连 B:22（A→B:22 已批准）：10 次都不通，B 不接受这张证书" || bad "不受信的根：$open $(tail -2 "$W/rogue-foreign.log")"
ip netns exec "$A" "$BIN/rogue" --dir "$W/a" --unlock-file "$W/unlock" --listen "$AIP:4301" --tun rogue1 \
  --peer "${VIP[b]}=$BIP:4242" >"$W/rogue-real.log" 2>&1 & RG=$!; PIDS+=($RG)
for _ in $(seq 50); do in_ns "$A" ip link show rogue1 up 2>/dev/null | grep -q UP && break; sleep 0.1; done
open=no; for _ in $(seq 20); do reach a "${VIP[b]}" 22 && { open=yes; break; }; sleep 0.5; done
kill "$RG" 2>/dev/null || true; wait "$RG" 2>/dev/null || true
[ "$open" = yes ] && ok "对照：同样的节点换回网络根签的原证书，连 B:22 通（上一步不通只因为根不受信）" || bad "对照组也不通，上一步的结论不成立"

say "== 3 容器发布入口（T14）：B 上跑真实的 Docker"
mkdir -p "$DK/ctx/rootfs"
cat >"$DK/ctx/srv.go" <<'GO'
package main

import "net/http"

func main() {
	http.ListenAndServe(":80", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("container\n")) }))
}
GO
( cd "$DK/ctx" && CGO_ENABLED=0 GOFLAGS=-mod=mod go build -o rootfs/srv srv.go ) 2>>"$W/docker-build.log"
tar -C "$DK/ctx/rootfs" -cf "$DK/rootfs.tar" .
export DOCKER_HOST="unix://$DK/sock"
# ip netns exec 给进程挂一份新的 /sys，宿主 /sys/fs/cgroup 下的 cgroup 挂载不跟过来，dockerd 会报“Devices cgroup isn't mounted”。
# 所以在它自己的挂载命名空间里照宿主重新挂上同样的层级再启动（只影响这一棵进程树）。
# DPID 不进 PIDS：清理时先正常停掉，免得留下容器进程。
CGROUPS="$(awk '$2 == "/sys/fs/cgroup" && $3 == "cgroup2" {print "v2"}
  $3 == "cgroup" && index($2, "/sys/fs/cgroup/") == 1 {n = split($4, o, ","); s = ""
    for (i = 1; i <= n; i++) if (o[i] != "rw" && o[i] != "relatime") s = s (s == "" ? "" : ",") o[i]
    if (s ~ /^name=/) s = "none," s; print $2, s}' /proc/self/mounts)"
start_dockerd() { # 日志文件 [dockerd 附加参数…]
  local log="$1"; shift
  ip netns exec "$B" sh -c 'if [ "$1" = v2 ]; then mount -t cgroup2 cgroup2 /sys/fs/cgroup || exit 1
    else mount -t tmpfs -o mode=755 cgroup /sys/fs/cgroup || exit 1
      printf "%s\n" "$1" | while read -r d o; do mkdir -p "$d" && mount -t cgroup -o "$o" cgroup "$d" || exit 1; done || exit 1; fi
    shift; exec dockerd "$@"' sh "$CGROUPS" \
    --data-root "$DK/data" --exec-root "$DK/exec" --pidfile "$DK/pid" -H "$DOCKER_HOST" --ip6tables=false --ipv6=false "$@" >"$log" 2>&1 &
  DPID=$!
}
start_dockerd "$W/dockerd.log"
for _ in $(seq 150); do docker info >/dev/null 2>&1 && break; sleep 0.2; done
docker info >/dev/null 2>&1 && note "B 的命名空间里起了 dockerd（$(docker version --format '{{.Server.Version}}')，默认配置：用户态端口代理开启）" || bad "dockerd 没起来：$(tail -3 "$W/dockerd.log")"
docker import "$DK/rootfs.tar" qiaolab/srv:1 >/dev/null
docker run -d -q --name web -p 9100:80 qiaolab/srv:1 /srv >/dev/null 2>>"$W/docker-run.err" || bad "容器起不来：$(tail -2 "$W/docker-run.err")"
for _ in $(seq 50); do reach a "$BIP" 9100 && break; sleep 0.2; done
reach a "$BIP" 9100 && ok "容器把 80 发布到 B 的 9100：A 不经组网，直接连 B 的底层地址 $BIP:9100 连得上（这就是旁路）" || bad "从底层连不上容器发布的端口"
r="$(rc ctl b doctor --mesh-only 9100 --json)"; cp "$W/last.out" "$OUT/doctor-container.json"
python3 - "$OUT/doctor-container.json" <<'PY' && [ "$r" = 1 ] && ok "声明 9100 仅组网可达：qiaoctl doctor 不通过，指出 9100 监听在所有接口，并列出容器发布到宿主的端口 9100" || bad "doctor 没有指出容器发布入口（退出码 $r）"
import json, sys
c = next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "exposure")
assert c["status"] == "fail" and "TCP 9100 监听在所有接口" in c["detail"] and "容器发布到宿主的端口" in c["detail"] and "9100" in c["detail"].split("容器发布到宿主的端口")[1], c
PY
docker rm -f web >/dev/null

say "== 4 容器发布入口，关掉用户态代理（T14）；只有地址转换、没有监听的发布"
kill "$DPID" 2>/dev/null || true; wait "$DPID" 2>/dev/null || true; DPID=""
start_dockerd "$W/dockerd2.log" --userland-proxy=false
for _ in $(seq 150); do docker info >/dev/null 2>&1 && break; sleep 0.2; done
docker info >/dev/null 2>&1 && note "dockerd 换成 --userland-proxy=false 重启" || bad "dockerd 没起来：$(tail -3 "$W/dockerd2.log")"
docker run -d -q --name web -p 9100:80 qiaolab/srv:1 /srv >/dev/null 2>>"$W/docker-run.err" || bad "容器起不来：$(tail -2 "$W/docker-run.err")"
for _ in $(seq 50); do reach a "$BIP" 9100 && break; sleep 0.2; done
reach a "$BIP" 9100 && ok "容器照样发布到 B 的 9100：A 直接连 B 的底层地址 $BIP:9100 连得上" || bad "从底层连不上容器发布的端口"
in_ns "$B" ss -ltnpH >"$OUT/listen-noproxy.txt"
holder="$(grep ':9100 ' "$OUT/listen-noproxy.txt" | grep -o 'users:(("[^"]*"' | sed 's/users:(("//; s/"$//' | sort -u | paste -sd' ')"
! pgrep -f 'docker-proxy.*-host-port 9100' >/dev/null && ok "没有 docker-proxy；9100 的监听：${holder:-没有}（listen-noproxy.txt）" || bad "关掉用户态代理后仍有 docker-proxy"
r="$(rc ctl b doctor --mesh-only 9100 --json)"; cp "$W/last.out" "$OUT/doctor-container-noproxy.json"
python3 - "$OUT/doctor-container-noproxy.json" <<'PY' && [ "$r" = 1 ] && ok "声明 9100 仅组网可达：qiaoctl doctor 不通过（$(python3 -c 'import json,sys;print(next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"]=="exposure")["detail"])' "$OUT/doctor-container-noproxy.json" | trunc 90)）" || bad "doctor 没有指出容器发布入口（退出码 $r）"
import json, sys
c = next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "exposure")
assert c["status"] == "fail" and "9100" in c["detail"], c
PY
# 只有地址转换、没有任何监听：照 Docker 不占宿主端口时的写法，外来的（prerouting）与本机发出的（output）各一条 DNAT，
# 只转发往本机地址的连接。手写的端口转发、不占宿主端口的容器运行时都是这样；读监听清单看不出来。
KIP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' web)"   # 容器地址（CIP 是 C 的底层地址，别覆盖）
in_ns "$B" nft -f - <<NFT
table ip lab_dnat {
  chain pre { type nat hook prerouting priority -100; fib daddr type local tcp dport 9101 dnat to $KIP:80; }
  chain out { type nat hook output priority -100; ip daddr != 127.0.0.0/8 fib daddr type local tcp dport 9101 dnat to $KIP:80; }
}
NFT
for _ in $(seq 50); do reach a "$BIP" 9101 && break; sleep 0.2; done
in_ns "$B" ss -ltnpH >"$OUT/listen-nat-only.txt"
reach a "$BIP" 9101 && ! grep -q ':9101 ' "$OUT/listen-nat-only.txt" \
  && ok "只有地址转换：B 上没有任何进程监听 9101（listen-nat-only.txt），A 直接连 B 的底层地址 $BIP:9101 连得上（转给容器 $KIP 的 80）" \
  || bad "只有地址转换的发布没造出来：A→$BIP:9101 $(reach a "$BIP" 9101 && echo 通 || echo 不通)，监听 $(grep -c ':9101 ' "$OUT/listen-nat-only.txt" || true) 个"
r="$(rc ctl b doctor --mesh-only 9101 --json)"; cp "$W/last.out" "$OUT/doctor-nat-only.json"
python3 - "$OUT/doctor-nat-only.json" "$BIP" <<'PY' && [ "$r" = 1 ] && ok "声明 9101 仅组网可达：qiaoctl doctor 不通过，写明 TCP 9101 经 $BIP 连得上（本机自测）" || bad "doctor 没有指出只靠地址转换的发布入口（退出码 $r）：$(python3 -c 'import json,sys;print(next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"]=="exposure")["detail"])' "$OUT/doctor-nat-only.json" 2>/dev/null | trunc 120)"
import json, sys
c = next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "exposure")
assert c["status"] == "fail" and f"TCP 9101 经 {sys.argv[2]} 连得上（本机自测）" in c["detail"], c
PY
note "本机自测只看得到对本机发出的连接也生效的转换（Docker 的写法就是这样）；只对外来连接生效的转换，本机试连连不上，须从别的主机核对（dev/16 T14）"
in_ns "$B" nft delete table ip lab_dnat
docker rm -f web >/dev/null

say "== 5 被攻破的成员报告假中继（NET-01：中继只用自有网关）"
start_qiaod a
GVIP="${VIP[a]%.*}.1"   # 网关的组网地址：网段的第一个地址
path_of() { ctl "$1" peers --json | python3 -c 'import json,sys
d=json.load(sys.stdin); print(next((p.get("path","") for p in d.get("peers") or [] if p["device_id"]==sys.argv[1]), "?"))' "$2"; }   # 节点 对端设备 → 路径
sed 's/"port":9300}/"port":9300},\n {"src":"'"${DEV[a]}"'","dst":"'"${DEV[c]}"'","proto":"tcp","port":22}/' "$W/p2.json" >"$W/p3.json"
V3="$(pub "$W/p3.json")"
note "第 $V3 版加一条 A→C tcp/22，A 才会去连 C（只探测有规则、有往来的对端，ADR 0016）"
stop_qiaod c
in_ns "$C" nft delete table inet qiao_guard 2>/dev/null || true
for pair in "$A $CIP" "$C $AIP"; do set -- $pair; in_ns "$1" nft -f - <<NFT
table ip lab_relay {
  chain in { type filter hook input priority -5; ip saddr $2 ip protocol udp drop; }
}
NFT
done
touch "$W/rogue-relay.log"
rogue_c() { # 向网关报告的中继…；R0 记下这一次之前日志的行数，之后只看新的行
  local args=(); for r in "$@"; do args+=(--relay "$r"); done
  R0=$(wc -l <"$W/rogue-relay.log")
  ip netns exec "$C" "$BIN/rogue" --dir "$W/c" --unlock-file "$W/unlock" --listen "$CIP:4242" --tun rogue2 \
    --lighthouse "$GVIP=$GIP:4242" "${args[@]}" >>"$W/rogue-relay.log" 2>&1 & RG=$!; PIDS+=($RG)
  for _ in $(seq 50); do tail -n +$((R0 + 1)) "$W/rogue-relay.log" | grep -q READY && break; sleep 0.1; done
}
L0=$(wc -l <"$W/a.qiaod.log")
rogue_c "${VIP[b]}"
RQC="$(request a "${DEV[c]}" 22 --for 1h)" || true
# A 先前与真 C 建过的隧道要等连接检查判定失效才拆；拆掉之后重新握手，才向网关问 C 的地址与中继。
warned=no
for _ in $(seq 120); do
  tail -n +$((L0 + 1)) "$W/a.qiaod.log" | grep -q "relay not in relay_allow ignored.*relay=${VIP[b]}" && { warned=yes; break; }
  sleep 0.5
done
tail -n +$((L0 + 1)) "$W/a.qiaod.log" | grep "relay_allow" | head -3 >"$OUT/fake-relay-a.log" || true
# 之后 10 秒里 A 到 C 的路径。C 可以按 A 自己报告的中继（网关）回连 A（网关的打洞通知触发），所以“经网关中继”也是对的；
# 要核对的是没有经过 B：C 发起的中继请求与经中继到达的握手都只经网关（rogue-relay.log 里是 C 一侧的上游日志）。
# 警告可以先于旧隧道拆除出现（A 一申请就去问网关）：先等 A 到真 C 的那条旧直连拆掉，等不到算未通过；
# 之后 10 秒里再出现直连同样算未通过（rc.8 第二遍回归里，警告后 36 毫秒旧直连才拆，第一次采样读到了它）。
old=""; for _ in $(seq 40); do old="$(path_of a "${DEV[c]}")"; [ "$old" != direct ] && break; sleep 0.25; done
[ "$old" != direct ] || bad "A 到真 C 的旧直连 10 秒内没有拆掉"
: >"$OUT/fake-relay-paths.txt"
seen=""; for _ in $(seq 20); do p1="$(path_of a "${DEV[c]}")"; seen+=" $p1"; echo "$(date -u +%H:%M:%S.%3N) $p1" >>"$OUT/fake-relay-paths.txt"; sleep 0.5; done
paths="$(tr -s ' ' '\n' <<<"$seen" | sed '/^$/d' | sort -u | paste -sd' ')"
# 另从 C 一侧核对：没有任何不经中继、直接来自 A 的握手。
dirc="$(grep -c "Handshake message received.*from=\"\?$AIP:[0-9]*\"\? " "$W/rogue-relay.log" || true)"
viab="$( { grep "send CreateRelayRequest" "$W/rogue-relay.log" | grep "relay=${VIP[b]}$"; grep "from=\"$BIP:[0-9]* (relayed)\"" "$W/rogue-relay.log"; } | wc -l || true)"
viag="$(grep -c "from=\"$GIP:4242 (relayed)\"" "$W/rogue-relay.log" || true)"
[ "$warned" = yes ] && [ -n "$paths" ] && [ -z "$(tr ' ' '\n' <<<"$paths" | grep -vx 'none\|relay')" ] && [ "$viab" = 0 ] && [ "$dirc" = 0 ] \
  && ok "C 向网关报告“我的中继是 B”：A 丢掉名单外的 B，日志记警告（fake-relay-a.log）；之后 10 秒 A 到 C 的路径只有 $paths，经中继到达 C 的握手 $viag 次都经网关、经 B 的 0 次（rogue-relay.log）" \
  || bad "假中继：警告 $warned，旧隧道拆掉之后 A 到 C 的路径 ${paths:-（一直是旧隧道的 direct）}，经 B 的中继 $viab 次，C 收到直接来自 A 的握手 $dirc 次"
reach a "${VIP[b]}" 22 && [ "$(path_of a "${DEV[b]}")" = direct ] && ok "A↔B 照常直连，A→B:22 连得上" || bad "A↔B 受影响：$(path_of a "${DEV[b]}")"
kill "$RG" 2>/dev/null || true; wait "$RG" 2>/dev/null || true
# 对照之前先等 A 拆掉到上一个 C 的隧道，否则看到的“经中继”是旧隧道。
pc=""; for _ in $(seq 120); do pc="$(path_of a "${DEV[c]}")"; [ "$pc" = none ] && break; sleep 0.5; done
[ "$pc" = none ] || bad "对照之前 A 到上一个 C 的隧道没有拆掉：$pc"
rogue_c "$GVIP" "${VIP[b]}"
newg=0; for _ in $(seq 120); do
  pc="$(path_of a "${DEV[c]}")"
  newg="$(tail -n +$((R0 + 1)) "$W/rogue-relay.log" | grep -c "from=\"$GIP:4242 (relayed)\"" || true)"
  [ "$pc" = relay ] && [ "$newg" -ge 1 ] && break; sleep 0.5
done
newb="$(tail -n +$((R0 + 1)) "$W/rogue-relay.log" | { grep "send CreateRelayRequest" | grep "relay=${VIP[b]}$"; grep "from=\"$BIP:[0-9]* (relayed)\""; } | wc -l || true)"
[ "$pc" = relay ] && [ "$newg" -ge 1 ] && [ "$newb" = 0 ] \
  && ok "对照：C 改报“网关与 B”，A 与新起的 C 经网关中继连上（rogue-relay.log 后半：经网关的中继握手 $newg 次，经 B 的 0 次）" \
  || bad "对照：A 到 C 的路径 $pc，经网关的中继握手 $newg 次，经 B 的 $newb 次"
kill "$RG" 2>/dev/null || true; wait "$RG" 2>/dev/null || true
cp "$W/rogue-relay.log" "$OUT/rogue-relay.log" 2>/dev/null || true

say "== 6 同网段的非成员不经隧道直连组网地址（CL-04、POL-07：握手之外没有别的入口）"
# S 不是成员，与 B 在同一个二层网段。它把 B 的组网地址路由到 B 的底层地址，直接向 B 的物理口发包。
# Linux 按弱主机模型收包：没有 input 方向的保护时，B 上监听组网地址的服务会应答，隧道里的放行判定根本没经过。
in_ns "$S" ip route replace "${VIP[b]}/32" via "$BIP"
gin() { { in_ns "$B" nft list chain inet qiao_guard input 2>/dev/null || true; } | { grep -o 'packets [0-9]*' || true; } | awk '{s+=$2} END {print s+0}'; }
I0="$(gin)"
r=0; in_ns "$S" python3 "$LIB/tcp.py" send "${VIP[b]}" 22 x 2 >/dev/null 2>&1 || r=$?
I1="$(gin)"
[ "$r" != 0 ] && [ "$I1" -gt "$I0" ] && ok "S 直接向 B 的物理口发往 ${VIP[b]}:22：连不上，B 的 qiao_guard input 链丢弃 $((I1 - I0)) 个包" || bad "S 不经隧道连上了 B 的组网地址（退出码 $r，input 链丢弃 $I0 → $I1）"
# 来源冒充成 A 的组网地址（A 有 A→B UDP 9300 的授权）：同样在 input 丢弃，B 的接收端收不到。
N0="$(wc -c <"$W/sink.txt")"
in_ns "$S" ip addr add "${VIP[a]}/32" dev lo
in_ns "$S" python3 -c "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('${VIP[a]}',0));[s.sendto(b'spoof-%d\\n'%i,('${VIP[b]}',9300)) for i in range(5)]" 2>/dev/null || true
sleep 1
I2="$(gin)"
[ "$(wc -c <"$W/sink.txt")" = "$N0" ] && [ "$I2" -gt "$I1" ] && ok "S 冒充 A 的组网地址向 B 的物理口发 UDP 9300：B 的服务没有收到，input 链又丢弃 $((I2 - I1)) 个包" || bad "冒充来源的包到了 B 的服务（或 input 链没有计数：$I1 → $I2）"
in_ns "$S" ip addr del "${VIP[a]}/32" dev lo; in_ns "$S" ip route del "${VIP[b]}/32"
reach a "${VIP[b]}" 22 && ok "对照：A 经隧道访问 B:22 照常" || bad "A 经隧道访问 B:22 不通"

say "== 7 Podman 的发布入口（T14）"
# 先让 Docker 退场：存下镜像给第 8 步用，停掉 dockerd，清掉它在 B 里装的规则与网桥。
docker save -o "$W/srv-image.tar" qiaolab/srv:1 2>>"$W/docker-run.err" || true
kill "$DPID" 2>/dev/null || true; wait "$DPID" 2>/dev/null || true; DPID=""
for t in nat filter mangle raw; do in_ns "$B" iptables -t $t -F 2>/dev/null || true; in_ns "$B" iptables -t $t -X 2>/dev/null || true; done
in_ns "$B" iptables -P FORWARD ACCEPT 2>/dev/null || true
in_ns "$B" ip link del docker0 2>/dev/null || true
if ! command -v podman >/dev/null; then
  say "  未执行  本机没有 podman"
else
  mkdir -p "$PD/net"
  pm import -q "$DK/rootfs.tar" qiaolab/srv:1 >/dev/null 2>>"$W/podman.err" || bad "Podman 导不进镜像：$(tail -2 "$W/podman.err" | trunc 300)"
  pm run -d --name web -p 9100:80 qiaolab/srv:1 /srv >/dev/null 2>>"$W/podman.err" || bad "Podman 容器起不来：$(tail -2 "$W/podman.err")"
  note "B 的命名空间里用 $(podman --version)（root 运行，网络后端 $(pm info --format '{{.Host.NetworkBackend}}' 2>/dev/null)）发布 -p 9100:80"
  for _ in $(seq 50); do reach a "$BIP" 9100 && break; sleep 0.2; done
  reach a "$BIP" 9100 && ok "Podman 把容器的 80 发布到 B 的 9100：A 不经组网，直接连 B 的底层地址 $BIP:9100 连得上" || bad "从底层连不上 Podman 发布的端口"
  in_ns "$B" ss -ltnpH >"$OUT/listen-podman.txt"
  holder="$(grep ':9100 ' "$OUT/listen-podman.txt" | grep -o 'users:(("[^"]*"' | sed 's/users:(("//; s/"$//' | sort -u | paste -sd' ')"
  in_ns "$B" nft list ruleset 2>/dev/null | grep -E 'hook (prerouting|output)|dport 9100' >"$OUT/nat-podman.txt" || true
  note "9100 的监听：${holder:-没有}（listen-podman.txt）；地址转换规则挂在 prerouting 与 output 上（nat-podman.txt）"
  r="$(rc ctl b doctor --mesh-only 9100 --json)"; cp "$W/last.out" "$OUT/doctor-podman.json"
  python3 - "$OUT/doctor-podman.json" <<'PY' && [ "$r" = 1 ] && ok "声明 9100 仅组网可达：qiaoctl doctor 不通过（$(python3 -c 'import json,sys;print(next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"]=="exposure")["detail"])' "$OUT/doctor-podman.json" | trunc 90)）" || bad "doctor 没有指出 Podman 的发布入口（退出码 $r）"
import json, sys
c = next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "exposure")
assert c["status"] == "fail" and "9100" in c["detail"], c
PY
  pm rm -f web >/dev/null 2>>"$W/podman.err" || true
  # 对照：照 doctor 给的办法，只发布到 B 的组网地址。
  pm run -d --name web -p "${VIP[b]}:9100:80" qiaolab/srv:1 /srv >/dev/null 2>>"$W/podman.err" || bad "Podman 容器起不来：$(tail -2 "$W/podman.err")"
  for _ in $(seq 25); do in_ns "$B" ss -ltnH | grep -q "${VIP[b]}:9100 " && break; sleep 0.2; done
  r="$(rc ctl b doctor --mesh-only 9100 --json)"; cp "$W/last.out" "$OUT/doctor-podman-meshaddr.json"
  ! reach a "$BIP" 9100 && python3 - "$OUT/doctor-podman-meshaddr.json" <<'PY' && ok "对照：只发布到 B 的组网地址（-p ${VIP[b]}:9100:80），A 从底层 $BIP:9100 连不上，doctor 的对外暴露一项通过" || bad "对照：只发布到组网地址后仍暴露（A→$BIP:9100 $(reach a "$BIP" 9100 && echo 通 || echo 不通)，doctor 退出码 $r）"
import json, sys
c = next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "exposure")
assert c["status"] == "pass", c
PY
  pm rm -f web >/dev/null 2>>"$W/podman.err" || true
  for t in nat filter mangle raw; do in_ns "$B" iptables -t $t -F 2>/dev/null || true; in_ns "$B" iptables -t $t -X 2>/dev/null || true; done
  in_ns "$B" nft delete table inet netavark 2>/dev/null || true
  in_ns "$B" ip link del podman0 2>/dev/null || true
fi

say "== 8 Kubernetes 的发布入口（T14）：hostPort 与 NodePort"
if [ ! -x "$K3S_DIR/k3s" ] || [ ! -f "$K3S_DIR/k3s-airgap-images-amd64.tar.zst" ] || [ ! -f "$W/srv-image.tar" ]; then
  say "  未执行  $K3S_DIR 里没有 k3s 与它的离线镜像，或没有存下测试镜像"
else
  mkdir -p "$KD/data/agent/images"
  ln -sf "$K3S_DIR/k3s-airgap-images-amd64.tar.zst" "$KD/data/agent/images/"
  # 同 dockerd：在它自己的挂载命名空间里照宿主重新挂上 cgroup 再启动。单节点，只留调度、kubelet、kube-proxy 与默认的 CNI
  #（flannel 加 portmap）；不要入口控制器、服务负载均衡这些会自己占宿主端口的组件。
  ip netns exec "$B" sh -c 'if [ "$1" = v2 ]; then mount -t cgroup2 cgroup2 /sys/fs/cgroup || exit 1
    else mount -t tmpfs -o mode=755 cgroup /sys/fs/cgroup || exit 1
      printf "%s\n" "$1" | while read -r d o; do mkdir -p "$d" && mount -t cgroup -o "$o" cgroup "$d" || exit 1; done || exit 1; fi
    shift; exec "$@"' sh "$CGROUPS" "$K3S_DIR/k3s" server --data-dir "$KD/data" --snapshotter=native --flannel-backend=host-gw --flannel-iface=eth0 \
    --disable=traefik,servicelb,metrics-server,local-storage,coredns --disable-network-policy --disable-cloud-controller --disable-helm-controller \
    --node-ip "$BIP" --write-kubeconfig "$KD/kubeconfig" --kubelet-arg=fail-swap-on=false --kube-proxy-arg=conntrack-max-per-core=0 >"$W/k3s.log" 2>&1 &
  KPID=$!
  for _ in $(seq 180); do kc get nodes 2>/dev/null | grep -q ' Ready' && break; sleep 1; done
  kc get nodes 2>/dev/null | grep -q ' Ready' && note "B 的命名空间里起了 k3s（$(kc version 2>/dev/null | sed -n 's/^Server Version: //p')，单节点）" || bad "k3s 节点没有就绪：$(tail -2 "$W/k3s.log" | trunc 200)"
  # 开发容器里调低 oom_score_adj 会被拒绝（runc 报 Permission denied），Pod 的沙箱起不来：节点就绪（自带的程序都已解出）之后把它的 runc 换成一层包装，
  # 创建前去掉配置里的 oomScoreAdj。只为让 Pod 起得来，与端口发布无关；真机上不需要。
  # k3s 把自带的程序解到哪里随环境而定（数据目录下，或 /var/lib/rancher/k3s/data 下）：从它起的 containerd 的 PATH 里取。
  RB=""; for c in $(pgrep -P "$KPID" || true); do
    RB="$(tr '\0' '\n' <"/proc/$c/environ" 2>/dev/null | sed -n 's/^PATH=//p' | tr ':' '\n' | grep -m1 '/data/[0-9a-f]\{64\}/bin$' || true)"; [ -z "$RB" ] || break
  done
  if [ -n "${RB:-}" ] && [ -x "$RB/runc" ] && [ ! -e "$RB/runc.real" ]; then
    mv "$RB/runc" "$RB/runc.real"
    cat >"$RB/runc" <<WR
#!/bin/sh
case " \$* " in *" create "*) b=\$(echo "\$@" | sed -n 's/.*--bundle \([^ ]*\).*/\1/p'); python3 -I -c 'import json,sys
p=sys.argv[1]+"/config.json"; c=json.load(open(p)); c["process"].pop("oomScoreAdj",None); json.dump(c,open(p,"w"))' "\$b";; esac
exec $RB/runc.real "\$@"
WR
    chmod +x "$RB/runc"
  fi
  ip netns exec "$B" "$K3S_DIR/k3s" ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import "$W/srv-image.tar" >>"$W/k3s-import.log" 2>&1 || bad "测试镜像导不进 k3s：$(tail -1 "$W/k3s-import.log")"
  cat >"$KD/web.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata: {name: web, labels: {app: web}}
spec:
  containers:
  - name: srv
    image: qiaolab/srv:1
    imagePullPolicy: Never
    command: ["/srv"]
    ports: [{containerPort: 80, hostPort: 9102}]
---
apiVersion: v1
kind: Service
metadata: {name: web}
spec:
  type: NodePort
  selector: {app: web}
  ports: [{port: 80, targetPort: 80, nodePort: 30100}]
YAML
  kc apply -f "$KD/web.yaml" >>"$W/k3s-apply.log" 2>&1 || bad "Pod 与 Service 建不了：$(tail -1 "$W/k3s-apply.log")"
  for _ in $(seq 120); do kc get pod web 2>/dev/null | grep -q Running && break; sleep 1; done
  kc get pod web 2>/dev/null | grep -q Running || bad "Pod 没有运行：$(kc get events 2>/dev/null | grep -v Normal | tail -1 | trunc 700)"
  for _ in $(seq 100); do reach a "$BIP" 9102 && reach a "$BIP" 30100 && break; sleep 0.3; done
  in_ns "$B" ss -ltnpH >"$OUT/listen-k8s.txt"
  in_ns "$B" iptables -t nat -S 2>/dev/null | grep -E '^-A (PREROUTING|OUTPUT) |dport 9102|dport 30100' >"$OUT/nat-k8s.txt" || true
  for port in 9102 30100; do
    [ "$port" = 9102 ] && what="hostPort（CNI 的 portmap）" || what="NodePort（kube-proxy）"
    reach a "$BIP" "$port" && ! grep -q ":$port " "$OUT/listen-k8s.txt" \
      && ok "$what $port：A 不经组网，直接连 B 的底层地址 $BIP:$port 连得上；B 上没有任何进程监听它（listen-k8s.txt），只有地址转换（nat-k8s.txt）" \
      || bad "$what $port：A→$BIP:$port $(reach a "$BIP" "$port" && echo 通 || echo 不通)，监听 $(grep -c ":$port " "$OUT/listen-k8s.txt" || true) 个"
    r="$(rc ctl b doctor --mesh-only "$port" --json)"; cp "$W/last.out" "$OUT/doctor-k8s-$port.json"
    python3 - "$OUT/doctor-k8s-$port.json" "$BIP" "$port" <<'PY' && [ "$r" = 1 ] && ok "声明 $port 仅组网可达：qiaoctl doctor 不通过，写明 TCP $port 经 $BIP 连得上（本机自测）" || bad "doctor 没有指出 Kubernetes 的 $what 入口（退出码 $r）：$(python3 -c 'import json,sys;print(next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"]=="exposure")["detail"])' "$OUT/doctor-k8s-$port.json" | trunc 160)"
import json, sys
c = next(c for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "exposure")
assert c["status"] == "fail" and f"TCP {sys.argv[3]} 经 {sys.argv[2]} 连得上（本机自测）" in c["detail"], c
PY
  done
  k3s_stop
fi

say ""
[ "$FAILS" = 0 ] && say "结果：全部通过" || say "结果：$FAILS 项未通过"
exit "$FAILS"

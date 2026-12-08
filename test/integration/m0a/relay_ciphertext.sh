#!/usr/bin/env bash
# M0-A 实验：上游 Nebula v1.12.0 在“直连不可达、只能经 G 中继”时，G 的网卡上看不到业务明文。
#
# 这是对上游行为的观测，用的是上游原版程序，不是 qiao 的实现。产品不会打包这些程序。
# 拓扑取自 scripts/lab：G 192.0.2.1（灯塔 + 中继）、A 192.0.2.10、B 192.0.2.20。
# 组网地址：G 10.77.0.1、A 10.77.0.10、B 10.77.0.20。
#
# 用法：sudo test/integration/m0a/relay_ciphertext.sh [证据输出目录]
# 环境变量 NEBULA_BIN_DIR 可指向已构建好的 nebula 与 nebula-cert；否则按锁定版本现场构建。
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
source "$ROOT/scripts/lab/env.sh"
lab_require_root

NEBULA_VERSION="v1.12.0"
MARKER="QIAO-M0A-PLAINTEXT-MARKER-7f3c9e"
PORT=7777
WORK="$(mktemp -d)"
OUT="${1:-$WORK/evidence}"
mkdir -p "$OUT"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  ip -n "$(lab_ns a)" route del blackhole "$(lab_ip b)/32" 2>/dev/null || true
  ip -n "$(lab_ns b)" route del blackhole "$(lab_ip a)/32" 2>/dev/null || true
}
trap cleanup EXIT

# 1. 上游程序
BIN="${NEBULA_BIN_DIR:-}"
if [ -z "$BIN" ]; then
  BIN="$WORK/bin"; mkdir -p "$BIN" "$WORK/mod"
  ( cd "$WORK/mod" && export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" GOFLAGS=-mod=mod \
    && go mod init m0a-lab >/dev/null 2>&1 \
    && go get "github.com/slackhq/nebula@$NEBULA_VERSION" >/dev/null 2>&1 \
    && go build -o "$BIN/nebula" github.com/slackhq/nebula/cmd/nebula \
    && go build -o "$BIN/nebula-cert" github.com/slackhq/nebula/cmd/nebula-cert )
fi
# 节点程序默认用本仓库裁剪后的隧道代码（ADR 0009）；设 M0A_UPSTREAM=1 改用未裁剪的上游程序作对照。
# nebula-cert 只用来生成测试证书，仍取上游原版，不进发行包。
if [ "${M0A_UPSTREAM:-0}" = 1 ]; then
  NODE="$BIN/nebula"
  "$BIN/nebula" -version | tee "$OUT/nebula-version.txt"
else
  NODE="$WORK/tunneld"
  ( cd "$ROOT" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go build -o "$NODE" ./test/tools/tunneld )
  echo "节点程序: third_party/nebula（裁剪自上游 $NEBULA_VERSION）" | tee "$OUT/nebula-version.txt"
fi

# 2. 实验网与测试证书（仅测试用，随临时目录丢弃）
"$ROOT/scripts/lab/up.sh" >/dev/null
( cd "$WORK" && "$BIN/nebula-cert" ca -name "qiao-m0a-test-ca" \
  && "$BIN/nebula-cert" sign -name g -networks 10.77.0.1/24 \
  && "$BIN/nebula-cert" sign -name a -networks 10.77.0.10/24 \
  && "$BIN/nebula-cert" sign -name b -networks 10.77.0.20/24 )

common_cfg() { # 节点名
  cat <<EOF
pki: { ca: $WORK/ca.crt, cert: $WORK/$1.crt, key: $WORK/$1.key }
listen: { host: 0.0.0.0, port: 4242 }
tun: { dev: qm0a$1 }
cipher: aes
logging: { level: info }
firewall:
  outbound: [ { port: any, proto: any, host: any } ]
  inbound:  [ { port: any, proto: any, host: any } ]
EOF
}
{ common_cfg g; cat <<EOF
lighthouse: { am_lighthouse: true }
relay: { am_relay: true }
EOF
} > "$WORK/g.yml"
for n in a b; do
  { common_cfg "$n"; cat <<EOF
static_host_map: { "10.77.0.1": ["$(lab_ip g):4242"] }
lighthouse: { am_lighthouse: false, hosts: ["10.77.0.1"] }
relay: { relays: ["10.77.0.1"], use_relays: true }
punchy: { punch: true }
EOF
  } > "$WORK/$n.yml"
done

# 3. 切断 A 与 B 的底层直连，只保留各自到 G 的路径
ip -n "$(lab_ns a)" route add blackhole "$(lab_ip b)/32"
ip -n "$(lab_ns b)" route add blackhole "$(lab_ip a)/32"

for n in g a b; do
  ip netns exec "$(lab_ns "$n")" "$NODE" -config "$WORK/$n.yml" > "$OUT/nebula-$n.log" 2>&1 &
  PIDS+=($!)
done
sleep 3

# 4. B 监听，G 的物理口与 B 的隧道口同时抓包，A 发送带标记的明文
ip netns exec "$(lab_ns b)" python3 -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('10.77.0.20', $PORT)); s.listen(1); s.settimeout(20)
c,_=s.accept(); c.settimeout(5); buf=b''
while True:
    d=c.recv(65536)
    if not d: break
    buf+=d
open('$OUT/b-received.txt','wb').write(buf)
" &
PIDS+=($!)
ip netns exec "$(lab_ns g)" python3 "$HERE/sniff.py" eth0 8 "$MARKER" "$OUT/sniff-g-eth0.json" &
SNIFF_G=$!
ip netns exec "$(lab_ns b)" python3 "$HERE/sniff.py" qm0ab 8 "$MARKER" "$OUT/sniff-b-tun.json" &
SNIFF_B=$!
sleep 1

ip netns exec "$(lab_ns a)" python3 -c "
import socket, time
last=None
for _ in range(20):
    try:
        s=socket.create_connection(('10.77.0.20', $PORT), timeout=2); break
    except OSError as e:
        last=e; time.sleep(0.5)
else:
    raise SystemExit('A 无法经隧道连到 B: %s' % last)
for i in range(50):
    s.sendall(('$MARKER line %d\n' % i).encode())
s.close()
"
wait "$SNIFF_G" "$SNIFF_B"

# 5. 判定
recv_hits=$(grep -c "$MARKER" "$OUT/b-received.txt" || true)
g_hits=$(python3 -c "import json;print(json.load(open('$OUT/sniff-g-eth0.json'))['marker_hits'])")
g_udp=$(python3 -c "import json;print(json.load(open('$OUT/sniff-g-eth0.json'))['udp_frames'])")
b_hits=$(python3 -c "import json;print(json.load(open('$OUT/sniff-b-tun.json'))['marker_hits'])")
relayed=$(grep -c -i "relay" "$OUT/nebula-g.log" || true)

{
  echo "B 应用层收到带标记的行数: $recv_hits（预期 50）"
  echo "G 物理口 UDP 帧数: $g_udp（预期 >0，证明流量确实经过 G）"
  echo "G 物理口出现明文标记的帧数: $g_hits（预期 0）"
  echo "B 隧道口出现明文标记的帧数: $b_hits（预期 >0，对照：证明抓包方法能看见明文）"
  echo "G 日志中含 relay 的行数: $relayed"
} | tee "$OUT/result.txt"

if [ "$recv_hits" -eq 50 ] && [ "$g_udp" -gt 0 ] && [ "$g_hits" -eq 0 ] && [ "$b_hits" -gt 0 ]; then
  echo "结论: 通过" | tee -a "$OUT/result.txt"
else
  echo "结论: 失败" | tee -a "$OUT/result.txt"; exit 1
fi
echo "证据目录: $OUT"

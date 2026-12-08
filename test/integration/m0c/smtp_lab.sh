#!/usr/bin/env bash
# M0-C：节点 S 上起测试邮件接收器，节点 G 用 net/smtp 发信，核对收到的内容；再验证 S 不可达时发送方得到明确错误。
# 需要 root 与已启动的实验网。只验证明文 SMTP 的发送路径；TLS、认证、退信分类留到 M1-D。
set -euo pipefail
cd "$(dirname "$0")/../../.."
source scripts/lab/env.sh
lab_require_root
OUT="${1:-docs/evidence/M0-C/smtp}"; mkdir -p "$OUT"
BIN="$(mktemp -d)"; MAILDIR="$BIN/mail"
export GOTOOLCHAIN=auto
go build -o "$BIN/smtpsink" ./test/tools/smtpsink
go build -o "$BIN/smtpsend" ./test/tools/smtpsend
ip netns exec "$(lab_ns s)" "$BIN/smtpsink" "$(lab_ip s):2525" "$MAILDIR" > "$BIN/sink.out" 2>&1 &
SINK=$!
trap 'kill "$SINK" 2>/dev/null || true' EXIT
for _ in $(seq 50); do grep -q READY "$BIN/sink.out" 2>/dev/null && break; sleep 0.1; done
{
echo "# M0-C 自管 SMTP 发送路径"
echo "时间: $(date -u +%FT%TZ)"
ip netns exec "$(lab_ns g)" "$BIN/smtpsend" "$(lab_ip s):2525" "qiao@gateway.qiao.test" "admin@example.test" "验证码: 00000000（测试样例，非真实验证码）"
N=$(ls "$MAILDIR" | wc -l)
echo "S 收到邮件数: $N"
echo "--- 收到的内容 ---"; cat "$MAILDIR"/0001.eml; echo "--- 结束 ---"
kill "$SINK"; wait "$SINK" 2>/dev/null || true
echo "接收器停止后再发:"
if ip netns exec "$(lab_ns g)" "$BIN/smtpsend" "$(lab_ip s):2525" a@qiao.test b@example.test x 2>&1; then echo "未通过：接收器已停但发送方报告成功"; exit 1; fi
[ "$N" = 1 ] && grep -q "验证码" "$MAILDIR/0001.eml" && echo "结论: 通过" || { echo "结论: 未通过"; exit 1; }
} | tee "$OUT/result.txt"

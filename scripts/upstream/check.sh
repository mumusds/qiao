#!/usr/bin/env bash
# 校验入库的 third_party/nebula 确实等于“上游固定版本 − DROPPED.txt + patches/qiao.patch”，
# 并校验密码与协议相关文件除导入路径外与上游逐字节一致（ADR 0009、REUSE-01）。
set -euo pipefail
cd "$(dirname "$0")/../.."
N=third_party/nebula
TMP="$(mktemp -d)"
scripts/upstream/extract.sh "$TMP/a" >/dev/null
cp -r "$TMP/a" "$TMP/pristine"
while read -r f; do unlink "$TMP/a/$f"; done < "$N/DROPPED.txt"
( cd "$TMP/a" && patch -s -p1 < "$OLDPWD/$N/patches/qiao.patch" )
if ! diff -r --exclude=DROPPED.txt --exclude=CHANGES.md --exclude=patches --exclude=metrics --exclude=mermaid --exclude='qiao_*.go' "$TMP/a" "$N" > "$TMP/diff.txt"; then
  echo "失败: 入库的树与“上游 − 删除 + 补丁”不一致"; head -40 "$TMP/diff.txt"; exit 1
fi
echo "ok  third_party/nebula 可由上游 $(cut -d' ' -f2,3 "$N/UPSTREAM") 机械重建"

# 受保护文件：握手、密钥派生、反重放、数据帧与会话、证书、中继帧。
# 允许的唯一差异是指标库的导入路径那一行。
PROTECTED=(handshake noiseutil header cert
  bits.go connection_state.go inside.go inside_generic.go outside.go handshake_manager.go
  relay_manager.go nebula.pb.go notboring.go)
METRICS_OLD='"github.com/rcrowley/go-metrics"'
METRICS_NEW='"github.com/mumusds/qiao/third_party/nebula/metrics"'
bad=0; n=0
while read -r f; do
  [ -f "$N/$f" ] || { grep -qx "$f" "$N/DROPPED.txt" && continue; echo "受保护文件缺失: $f"; bad=1; continue; }
  if ! diff -q <(sed "s|$METRICS_OLD|$METRICS_NEW|" "$TMP/pristine/$f") "$N/$f" >/dev/null; then
    echo "受保护文件被改动: $f"; bad=1
  fi
  n=$((n+1))
done < <(cd "$TMP/pristine" && for p in "${PROTECTED[@]}"; do find "$p" -type f -name '*.go' ! -name '*_test.go'; done | sort)
[ "$bad" = 0 ] || exit 1
echo "ok  $n 个握手/派生/反重放/数据帧/证书文件除导入路径外与上游一致"

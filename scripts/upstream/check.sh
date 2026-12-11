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

# 登记的上游回移（patches/backport/*.patch，ADR 0024）：先打到上游原文的副本上，受保护文件再与之比较。
# 补丁新增的每一行都必须在“来源”行所写上游版本的同名文件里逐字出现，来源模块的摘要也要对得上。
UP_MOD="github.com/slackhq/nebula"
LOCAL_MOD="github.com/mumusds/qiao/third_party/nebula"
nbp=0
for bp in "$N"/patches/backport/*.patch; do
  [ -e "$bp" ] || continue
  read -r _ mod ver sum < <(grep -m1 '^来源: ' "$bp") || { echo "回移补丁缺少来源行: $bp"; exit 1; }
  [ "$mod" = "$UP_MOD" ] || { echo "回移来源不是上游模块: $bp"; exit 1; }
  [ "$(grep -c '^+++ ' "$bp")" = 1 ] || { echo "一个回移补丁只改一个文件: $bp"; exit 1; }
  info="$(cd "$(mktemp -d)" && go mod download -json "$mod@$ver")"
  got="$(printf '%s\n' "$info" | sed -n 's/.*"Sum": "\(.*\)".*/\1/p')"
  [ "$got" = "$sum" ] || { echo "回移来源摘要不符: $bp（$got）"; exit 1; }
  src="$(printf '%s\n' "$info" | sed -n 's/.*"Dir": "\(.*\)".*/\1/p')"
  for f in $(sed -n 's|^+++ b/||p' "$bp"); do
    sed "s|\"$UP_MOD|\"$LOCAL_MOD|g" "$src/$f" > "$TMP/src.go"
    while IFS= read -r line; do
      grep -Fxq -- "$line" "$TMP/src.go" || { echo "回移补丁的新增行不在上游 $ver 的 $f 里: $line"; exit 1; }
    done < <(sed -n 's/^+\([^+]\)/\1/p; s/^+$//p' "$bp")
  done
  ( cd "$TMP/pristine" && patch -s -p1 < "$OLDPWD/$bp" ) || { echo "回移补丁打不上: $bp"; exit 1; }
  echo "ok  回移 $(basename "$bp") 的新增行全部取自上游 $ver"
  nbp=$((nbp+1))
done

# 受保护文件：握手、密钥派生、反重放、数据帧与会话、证书、中继帧。
# 除登记的上游回移与原子化补丁外，允许的唯一差异是指标库的导入路径那一行。
PROTECTED=(handshake noiseutil header cert
  bits.go connection_state.go inside.go inside_generic.go outside.go handshake_manager.go
  relay_manager.go nebula.pb.go notboring.go)
METRICS_OLD='"github.com/rcrowley/go-metrics"'
METRICS_NEW='"github.com/mumusds/qiao/third_party/nebula/metrics"'

# 登记的原子化补丁（patches/atomic/*.patch，ADR 0025）：只把共享指针字段的读改为原子读。
# 逐份核对：头部“原子化: 字段”在白名单里；只改一个受保护文件；删除行与新增行逐一配对，
# 新增行恰好是删除行把 f.<字段>. 换成 f.<字段>.Load().，此外没有任何差别。然后打到上游原文的副本上。
ATOMIC_FIELDS=(firewall)
na=0
for ap in "$N"/patches/atomic/*.patch; do
  [ -e "$ap" ] || continue
  read -r _ field < <(grep -m1 '^原子化: ' "$ap") || { echo "原子化补丁缺少“原子化:”行: $ap"; exit 1; }
  ok=0; for x in "${ATOMIC_FIELDS[@]}"; do [ "$x" = "$field" ] && ok=1; done
  [ "$ok" = 1 ] || { echo "原子化补丁的字段不在白名单里: $ap（$field）"; exit 1; }
  [ "$(grep -c '^+++ ' "$ap")" = 1 ] || { echo "一个原子化补丁只改一个文件: $ap"; exit 1; }
  f="$(sed -n 's|^+++ b/||p' "$ap")"
  ok=0; for p in "${PROTECTED[@]}"; do case "$f" in "$p"|"$p"/*) ok=1;; esac; done
  [ "$ok" = 1 ] || { echo "原子化补丁只用于受保护文件: $ap（$f）"; exit 1; }
  awk -v F="$field" '
    function swap(s,   out, i, from, to) {
      from = "f." F "."; to = "f." F ".Load()."; out = ""
      while ((i = index(s, from)) > 0) { out = out substr(s, 1, i - 1) to; s = substr(s, i + length(from)) }
      return out s
    }
    function flush(   k) {
      if (nm != np) bad = 1
      for (k = 1; k <= nm; k++) if (index(m[k], "f." F ".") == 0 || swap(m[k]) != p[k]) bad = 1
      total += nm; nm = 0; np = 0
    }
    !started { if ($0 ~ /^\+\+\+ /) started = 1; next }
    /^-/ { if (np > 0) flush(); m[++nm] = substr($0, 2); next }
    /^\+/ { p[++np] = substr($0, 2); next }
    { flush() }
    END { flush(); exit (bad || total == 0) }
  ' "$ap" || { echo "原子化补丁里有原子读替换以外的改动: $ap"; exit 1; }
  ( cd "$TMP/pristine" && patch -s -p1 < "$OLDPWD/$ap" ) || { echo "原子化补丁打不上: $ap"; exit 1; }
  echo "ok  原子化 $(basename "$ap") 只把 f.$field. 换成 f.$field.Load().（$f）"
  na=$((na+1))
done
bad=0; n=0
while read -r f; do
  [ -f "$N/$f" ] || { grep -qx "$f" "$N/DROPPED.txt" && continue; echo "受保护文件缺失: $f"; bad=1; continue; }
  if ! diff -q <(sed "s|$METRICS_OLD|$METRICS_NEW|" "$TMP/pristine/$f") "$N/$f" >/dev/null; then
    echo "受保护文件被改动: $f"; bad=1
  fi
  n=$((n+1))
done < <(cd "$TMP/pristine" && for p in "${PROTECTED[@]}"; do find "$p" -type f -name '*.go' ! -name '*_test.go'; done | sort)
[ "$bad" = 0 ] || exit 1
echo "ok  $n 个握手/派生/反重放/数据帧/证书文件除导入路径与 $nbp 个登记的上游回移、$na 个原子化补丁外与上游一致"

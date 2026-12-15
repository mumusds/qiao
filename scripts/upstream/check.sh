#!/usr/bin/env bash
# 校验入库的 third_party/nebula 确实等于“上游固定版本 − DROPPED.txt + patches/qiao.patch”，
# 并校验密码与协议相关文件除导入路径外与上游逐字节一致（ADR 0009、REUSE-01）。
set -euo pipefail
cd "$(dirname "$0")/../.."
N=third_party/nebula
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
scripts/upstream/extract.sh "$TMP/a" >/dev/null
cp -r "$TMP/a" "$TMP/pristine"
while read -r f; do unlink "$TMP/a/$f"; done < "$N/DROPPED.txt"
( cd "$TMP/a" && patch -s -p1 < "$OLDPWD/$N/patches/qiao.patch" )
if ! diff -r --exclude=DROPPED.txt --exclude=CHANGES.md --exclude=patches --exclude=metrics --exclude=mermaid --exclude='qiao_*.go' "$TMP/a" "$N" > "$TMP/diff.txt"; then
  echo "失败: 入库的树与“上游 − 删除 + 补丁”不一致"; head -40 "$TMP/diff.txt"; exit 1
fi
echo "ok  third_party/nebula 可由上游 $(cut -d' ' -f2,3 "$N/UPSTREAM") 机械重建"

# 登记的上游回移（patches/backport/*.patch，ADR 0024）：先打到上游原文的副本上，受保护文件再与之比较。
# 补丁的每一处改动（新增与删除）改完之后的样子都必须在“来源”行所写上游版本的同名文件里连续出现，来源模块的摘要也要对得上。
UP_MOD="github.com/slackhq/nebula"
LOCAL_MOD="github.com/mumusds/qiao/third_party/nebula"
nbp=0
for bp in "$N"/patches/backport/*.patch; do
  [ -e "$bp" ] || continue
  read -r _ mod ver sum < <(grep -m1 '^来源: ' "$bp") || { echo "回移补丁缺少来源行: $bp"; exit 1; }
  [ "$mod" = "$UP_MOD" ] || { echo "回移来源不是上游模块: $bp"; exit 1; }
  [ "$(grep -c '^+++ ' "$bp")" = 1 ] || { echo "一个回移补丁只改一个文件: $bp"; exit 1; }
  mkdir -p "$TMP/mod"
  info="$(cd "$TMP/mod" && go mod download -json "$mod@$ver")"
  got="$(printf '%s\n' "$info" | sed -n 's/.*"Sum": "\(.*\)".*/\1/p')"
  [ "$got" = "$sum" ] || { echo "回移来源摘要不符: $bp（$got）"; exit 1; }
  src="$(printf '%s\n' "$info" | sed -n 's/.*"Dir": "\(.*\)".*/\1/p')"
  for f in $(sed -n 's|^+++ b/||p' "$bp"); do
    sed "s|\"$UP_MOD|\"$LOCAL_MOD|g" "$src/$f" > "$TMP/src.go"
    # 按改动块核对，新增与删除都要有依据：每一处改动（相连的删除行与新增行）连同它前后紧邻的各 1 行上下文，
    # 改完之后的样子必须在来源版本的同名文件里连续出现。只删不加的改动因此也要求上游在同一位置确实没有那几行；
    # 纯删除的改动若前后没有非空的上下文行，无从核对，拒绝。（只取 1 行：回移可以只取上游一个函数里的几行，
    # 更远的上下文在两个版本间本来就可能不同。）
    awk -v SRC="$TMP/src.go" -v K=1 '
      function check(   i, j, s, e, n, k, a, b, found, adds, ctx) {
        i = 1
        while (i <= nh) {
          if (ty[i] == " ") { i++; continue }
          s = i; while (i <= nh && ty[i] != " ") i++; e = i - 1
          n = 0; adds = 0; ctx = 0
          a = s; while (a > 1 && s - a < K && ty[a - 1] == " ") a--
          for (j = a; j < s; j++) { seq[++n] = tx[j]; if (tx[j] ~ /[^ \t]/) ctx++ }
          for (j = s; j <= e; j++) if (ty[j] == "+") { seq[++n] = tx[j]; adds++ }
          b = e; while (b < nh && b - e < K && ty[b + 1] == " ") b++
          for (j = e + 1; j <= b; j++) { seq[++n] = tx[j]; if (tx[j] ~ /[^ \t]/) ctx++ }
          if (adds == 0 && ctx == 0) { print "纯删除的改动前后没有非空的上下文行，无从核对"; bad = 1; continue }
          found = 0
          for (k = 1; k + n - 1 <= ns && !found; k++) {
            for (j = 1; j <= n && src[k + j - 1] == seq[j]; j++);
            if (j > n) found = 1
          }
          if (!found) { print "这处改动改完之后的片段不在来源版本里（第一行: " seq[1] "）"; bad = 1 }
          groups++
        }
        nh = 0
      }
      BEGIN { while ((getline line < SRC) > 0) src[++ns] = line }
      !started { if ($0 ~ /^\+\+\+ /) started = 1; next }
      /^@@/ { check(); next }
      /^\\/ { next }
      { nh++; ty[nh] = substr($0, 1, 1); tx[nh] = substr($0, 2); if ($0 == "") ty[nh] = " " }
      END { check(); exit (bad || groups == 0) }
    ' "$bp" || { echo "回移补丁的改动在上游 $ver 的 $f 里找不到依据: $bp"; exit 1; }
  done
  ( cd "$TMP/pristine" && patch -s -p1 < "$OLDPWD/$bp" ) || { echo "回移补丁打不上: $bp"; exit 1; }
  echo "ok  回移 $(basename "$bp") 的每处改动（新增与删除）都与上游 $ver 一致"
  nbp=$((nbp+1))
done

# 受保护文件：握手、密钥派生、反重放、数据帧与会话、证书、中继帧。
# 除登记的上游回移、原子化补丁与加锁读补丁外，允许的唯一差异是指标库的导入路径那一行。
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
# 登记的加锁读补丁（patches/lock/*.patch，ADR 0029）：只把一处不加锁的读换成持锁读的辅助函数。
# 逐份核对：头部“加锁读: 原式 => 新式”在白名单里；只改一个受保护文件；删除行与新增行逐一配对，
# 新增行恰好是删除行把原式换成新式，此外没有任何差别。辅助函数在非受保护的 qiao_*.go 里。
LOCK_READS=('len(hh.packetStore) => hm.qiaoPacketStoreLen(hh)')
nl=0
for lp in "$N"/patches/lock/*.patch; do
  [ -e "$lp" ] || continue
  pair="$(sed -n '1s/^加锁读: //p' "$lp")"
  [ -n "$pair" ] || { echo "加锁读补丁第一行须是“加锁读: 原式 => 新式”: $lp"; exit 1; }
  ok=0; for x in "${LOCK_READS[@]}"; do [ "$x" = "$pair" ] && ok=1; done
  [ "$ok" = 1 ] || { echo "加锁读补丁的替换不在白名单里: $lp（$pair）"; exit 1; }
  [ "$(grep -c '^+++ ' "$lp")" = 1 ] || { echo "一个加锁读补丁只改一个文件: $lp"; exit 1; }
  f="$(sed -n 's|^+++ b/||p' "$lp")"
  ok=0; for p in "${PROTECTED[@]}"; do case "$f" in "$p"|"$p"/*) ok=1;; esac; done
  [ "$ok" = 1 ] || { echo "加锁读补丁只用于受保护文件: $lp（$f）"; exit 1; }
  awk -v FROM="${pair%% => *}" -v TO="${pair##* => }" '
    function swap(s,   out, i) {
      out = ""
      while ((i = index(s, FROM)) > 0) { out = out substr(s, 1, i - 1) TO; s = substr(s, i + length(FROM)) }
      return out s
    }
    function flush(   k) {
      if (nm != np) bad = 1
      for (k = 1; k <= nm; k++) if (index(m[k], FROM) == 0 || swap(m[k]) != p[k]) bad = 1
      total += nm; nm = 0; np = 0
    }
    !started { if ($0 ~ /^\+\+\+ /) started = 1; next }
    /^-/ { if (np > 0) flush(); m[++nm] = substr($0, 2); next }
    /^\+/ { p[++np] = substr($0, 2); next }
    { flush() }
    END { flush(); exit (bad || total == 0) }
  ' "$lp" || { echo "加锁读补丁里有登记的替换以外的改动: $lp"; exit 1; }
  ( cd "$TMP/pristine" && patch -s -p1 < "$OLDPWD/$lp" ) || { echo "加锁读补丁打不上: $lp"; exit 1; }
  echo "ok  加锁读 $(basename "$lp") 只把 ${pair%% => *} 换成 ${pair##* => }（$f）"
  nl=$((nl+1))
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
echo "ok  $n 个握手/派生/反重放/数据帧/证书文件除导入路径与 $nbp 个登记的上游回移、$na 个原子化补丁、$nl 个加锁读补丁外与上游一致"

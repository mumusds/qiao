#!/usr/bin/env bash
# 由入库的 third_party/nebula 反推 DROPPED.txt 与 patches/qiao.patch。
# 改动上游提取代码后运行它，再运行 check.sh；CHANGES.md 里的说明须人工同步。
set -euo pipefail
cd "$(dirname "$0")/../.."
N=third_party/nebula
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
scripts/upstream/extract.sh "$TMP/pristine" >/dev/null
QIAO_FILES='^(DROPPED\.txt|CHANGES\.md|patches/.*|metrics/.*|qiao_[a-z_]*\.go)$'
(cd "$TMP/pristine" && find . -type f | sed 's|^\./||' | sort) > "$TMP/up.lst"
(cd "$N" && find . -type f | sed 's|^\./||' | grep -Ev "$QIAO_FILES" | sort) > "$TMP/tree.lst"
extra="$(comm -13 "$TMP/up.lst" "$TMP/tree.lst")"
[ -z "$extra" ] || { echo "树里有上游没有、也不在 qiao 自有清单里的文件:"; echo "$extra"; exit 1; }
comm -23 "$TMP/up.lst" "$TMP/tree.lst" > "$N/DROPPED.txt"
while read -r f; do unlink "$TMP/pristine/$f"; done < "$N/DROPPED.txt"
mkdir -p "$N/patches"
( cd "$TMP" && mkdir b && while read -r f; do mkdir -p "b/$(dirname "$f")"; cp "$OLDPWD/$N/$f" "b/$f"; done < tree.lst
  mv pristine a
  diff -ruN a b > qiao.patch || true )
# 去掉补丁头里的时间戳，保证可重复
sed -E 's/^(--- a\/[^\t]*)\t.*/\1/; s/^(\+\+\+ b\/[^\t]*)\t.*/\1/' "$TMP/qiao.patch" > "$N/patches/qiao.patch"
echo "删除 $(wc -l < "$N/DROPPED.txt") 个文件；补丁涉及 $(grep -c '^+++ ' "$N/patches/qiao.patch") 个文件，$(grep -c '^[-+][^-+]' "$N/patches/qiao.patch") 行改动"

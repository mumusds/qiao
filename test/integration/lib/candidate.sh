#!/usr/bin/env bash
# 候选包：从当前提交做发行构建，再用实验网临时生成的发布者签名（M3-A 第九批起；规模实验与候选包全量回归共用）。
#
#   test/integration/lib/candidate.sh 输出目录 [版本，默认 v1.0.0-rc.1]
#
# 输出目录里：dist/（签名的发行目录）、fingerprint（发布根指纹）、publisher/（发布者目录，解锁秘密在 publisher.unlock）。
# 实验脚本这样用：QIAO_DIST=输出目录/dist QIAO_RELEASE_FP="$(cat 输出目录/fingerprint)" test/integration/…/xxx_lab.sh …
# 这里的发布根只供实验网用；正式候选包由发布者在离线的可信管理端用自己的发布根签（qiao-admin release）。
set -euo pipefail
[ $# -ge 1 ] || { echo "用法：$0 输出目录 [版本]" >&2; exit 2; }
OUT="$1"; V="${2:-v1.0.0-rc.1}"
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
export GOTOOLCHAIN=auto
[ ! -e "$OUT" ] || [ -z "$(ls -A "$OUT")" ] || { echo "输出目录须不存在或为空" >&2; exit 1; }
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
COMMIT="$(git -C "$REPO" rev-parse HEAD)"

# 发行构建要干净的工作区：在一份新克隆里按当前提交构建，与工作区里没提交的改动无关。
git clone -q "$REPO" "$OUT/src"
git -C "$OUT/src" checkout -q "$COMMIT"
(cd "$OUT/src" && RELEASE_VERSION="$V" RELEASE_OUT="$OUT/dist" scripts/release/build.sh) >"$OUT/build.log" 2>&1 \
  || { tail -20 "$OUT/build.log" >&2; echo "发行构建失败" >&2; exit 1; }
rm -rf "$OUT/src"

# 签名用本次构建出的 qiao-admin，先按 SHA256SUMS 核对再取出。
pkg="qiao-admin_${V}_linux-$(go env GOARCH).tar.gz"
(cd "$OUT/dist" && grep "  $pkg\$" SHA256SUMS | sha256sum -c --quiet -) || { echo "$pkg 与 SHA256SUMS 不符" >&2; exit 1; }
mkdir -p "$OUT/tools"; tar -xzf "$OUT/dist/$pkg" -C "$OUT/tools"
ADMIN="$OUT/tools/${pkg%.tar.gz}/bin/qiao-admin"
head -c 32 /dev/urandom | base64 >"$OUT/publisher.unlock"; chmod 600 "$OUT/publisher.unlock"
"$ADMIN" release init --dir "$OUT/publisher" --unlock-file "$OUT/publisher.unlock" >"$OUT/publisher-init.txt"
grep -o 'SHA256:[0-9a-f]\{64\}' "$OUT/publisher-init.txt" | head -1 >"$OUT/fingerprint"
"$ADMIN" release sign --dir "$OUT/publisher" --unlock-file "$OUT/publisher.unlock" "$OUT/dist" >"$OUT/sign.txt"
echo "候选包：$OUT/dist（$V，提交 ${COMMIT:0:12}）"
echo "发布根指纹：$(cat "$OUT/fingerprint")"

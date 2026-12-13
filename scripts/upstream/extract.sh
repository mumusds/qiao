#!/usr/bin/env bash
# 从上游 Nebula 的固定版本生成“裁剪后、未打补丁”的源码树（ADR 0009、REUSE-01）。
#
# 用法: scripts/upstream/extract.sh <输出目录>
#
# 步骤全部是机械的，可重复：
#   1. 取 Go 模块缓存里的上游源码，核对模块摘要；
#   2. 只保留 KEEP_PKGS 列出的包里、在 linux 上参与构建或测试的文件；
#   3. 把导入路径改写到本仓库。
# 之后由 scripts/upstream/check.sh 删除 third_party/nebula/DROPPED.txt 列出的文件、
# 套用 third_party/nebula/patches/qiao.patch，并与入库的树逐字节比较。
set -euo pipefail

UPSTREAM_MOD="github.com/slackhq/nebula"
UPSTREAM_VER="v1.12.0"
UPSTREAM_COMMIT="fb4ef139cbb4af67d142c72083fb735f56460e50"
UPSTREAM_SUM="h1:MNiemg4HtLIwYuAvLFjHy7cVvRK4SMcvHFH/Jtg4p3I="
LOCAL_PATH="github.com/mumusds/qiao/third_party/nebula"

# 保留的包（相对上游根目录；"." 是根包）。
KEEP_PKGS=(. cert cert/p256 cert_test config cpupick firewall handshake header iputil logging
  nicfinder noiseutil overlay overlay/batch overlay/checksum overlay/tio overlay/overlaytest
  overlay/tio/virtio ratelimit routing udp util test e2e e2e/router)

OUT="${1:?用法: extract.sh <输出目录>}"
[ -e "$OUT" ] && { echo "输出目录 $OUT 已存在" >&2; exit 1; }
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" GOFLAGS=-mod=mod

MODTMP="$(mktemp -d)"
trap 'rm -rf "$MODTMP"' EXIT
INFO="$(cd "$MODTMP" && go mod download -json "$UPSTREAM_MOD@$UPSTREAM_VER")"
SRC="$(printf '%s' "$INFO" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')"
SUM="$(printf '%s' "$INFO" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Sum"])')"
[ "$SUM" = "$UPSTREAM_SUM" ] || { echo "上游模块摘要不符: $SUM" >&2; exit 1; }

mkdir -p "$OUT"
list_files() { # $1 包路径；输出该包在 linux 上用到的全部文件名
  for tags in "" "e2e_testing"; do
    for arch in amd64 arm64; do
      (cd "$SRC" && GOOS=linux GOARCH=$arch CGO_ENABLED=0 go list -tags "$tags" \
        -f '{{range .GoFiles}}{{println .}}{{end}}{{range .TestGoFiles}}{{println .}}{{end}}{{range .XTestGoFiles}}{{println .}}{{end}}{{range .SFiles}}{{println .}}{{end}}{{range .EmbedFiles}}{{println .}}{{end}}' "./$1" 2>/dev/null)
    done
  done | sort -u
}
for pkg in "${KEEP_PKGS[@]}"; do
  mkdir -p "$OUT/$pkg"
  while read -r f; do
    [ -n "$f" ] || continue
    mkdir -p "$(dirname "$OUT/$pkg/$f")"
    cp "$SRC/$pkg/$f" "$OUT/$pkg/$f"
  done < <(list_files "$pkg")
  # 测试数据目录原样带上
  if [ -d "$SRC/$pkg/testdata" ]; then cp -r "$SRC/$pkg/testdata" "$OUT/$pkg/testdata"; fi
done
cp "$SRC/LICENSE" "$OUT/LICENSE"
chmod -R u+w "$OUT"

# 改写导入路径。只动 Go 源文件里带引号的导入串。
find "$OUT" -name '*.go' -print0 | xargs -0 sed -i "s|\"$UPSTREAM_MOD\"|\"$LOCAL_PATH\"|g; s|\"$UPSTREAM_MOD/|\"$LOCAL_PATH/|g"

echo "$UPSTREAM_MOD $UPSTREAM_VER $UPSTREAM_COMMIT $UPSTREAM_SUM" > "$OUT/UPSTREAM"
echo "已生成 $OUT：$(find "$OUT" -name '*.go' | wc -l) 个 Go 文件"

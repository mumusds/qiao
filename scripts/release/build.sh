#!/usr/bin/env bash
# 发行构建（M3-A；SC-01、SC-02）。在干净的工作区里为 linux-amd64、linux-arm64 静态构建全部程序，
# 再由 relkit 打成三个组件包，附 SBOM（SPDX 2.3）、第三方许可证全文、离线构建材料与构建说明。
#
#   RELEASE_VERSION=v1.0.0-rc.1 scripts/release/build.sh        （或 make release RELEASE_VERSION=…）
#
# 可选：RELEASE_OUT 输出目录，默认 dist/；须不存在、为空，或是上次发行构建的输出（有 .qiao-release 标记）。
# 离线构建：GOPROXY=file:///解包的离线材料 GONOSUMDB=golang.org/toolchain（见离线材料里的 README.txt）。
# 产物只由提交决定：路径、用户、时区、umask、Go 构建缓存都不影响结果，scripts/release/rebuild.sh 核对。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
die() { echo "build.sh：$*" >&2; exit 1; }

V="${RELEASE_VERSION:-}"
[[ "$V" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "须给出 RELEASE_VERSION，形如 v1.0.0 或 v1.0.0-rc.1"
OUT="${RELEASE_OUT:-$ROOT/dist}"
CMDS=(qiao-gateway qiaod qiaoctl qiao-admin qiao-install)
ARCHES=(amd64 arm64)
PKG=github.com/mumusds/qiao/internal/version

[ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || die "发行构建在 linux-amd64 主机上做（工具链按这个平台登记在 scripts/release/toolchain.sum）"
[ -z "$(git status --porcelain --untracked-files=all)" ] || die "工作区不干净：先提交或移走改动与未跟踪的文件"
COMMIT="$(git rev-parse HEAD)"
EPOCH="$(git log -1 --format=%ct HEAD)"
TOOLCHAIN="$(awk '$1=="toolchain"{print $2}' go.mod)"
[ -n "$TOOLCHAIN" ] || die "go.mod 没有 toolchain 行"
TCV="v0.0.1-$TOOLCHAIN.linux-amd64"
PIN="$(awk -v v="$TCV" '$1=="golang.org/toolchain" && $2==v {print $3}' scripts/release/toolchain.sum)"
[ -n "$PIN" ] || die "scripts/release/toolchain.sum 没有登记 $TCV"

# h1zip 按 Go 模块摘要（dirhash Hash1）计算 zip 的 h1:，与 go.sum、模块缓存的 .ziphash 同一算法。
h1zip() {
  python3 -I - "$1" <<'PY'
import base64, hashlib, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
h = hashlib.sha256()
for n in sorted(i.filename for i in z.infolist()):
    if "\n" in n:
        sys.exit("文件名含换行")
    h.update(("%s  %s\n" % (hashlib.sha256(z.read(n)).hexdigest(), n)).encode())
print("h1:" + base64.b64encode(h.digest()).decode())
PY
}
checktc() {
  local got
  got="$(h1zip "$1")" || die "读不出工具链 $1"
  [ "$got" = "$PIN" ] || die "工具链 $1 的摘要 $got 与登记的 $PIN 不符"
}

# 输出目录：只清理上次发行构建留下的
if [ -e "$OUT" ]; then
  [ -f "$OUT/.qiao-release" ] || [ -z "$(ls -A "$OUT")" ] || die "$OUT 已存在且不是发行构建的输出，不覆盖"
  rm -rf "$OUT"
fi
mkdir -p "$OUT/build"
: >"$OUT/.qiao-release"

# 构建环境一律显式给出，不读调用者的 go env 配置。模块缓存每次新建，离线材料只含这次构建真正下载的文件。
MC="$(mktemp -d)"
trap 'chmod -R u+w "$MC" 2>/dev/null; rm -rf "$MC"' EXIT
unset GOOS GOARCH GOFLAGS GOEXPERIMENT GOARM GO386
export GOENV=off GOWORK=off GOMODCACHE="$MC" GOTOOLCHAIN="$TOOLCHAIN" GOFLAGS=-mod=readonly \
  CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 SOURCE_DATE_EPOCH="$EPOCH"

# 工具链不在 go.sum 里：无论联网还是离线，都先按 scripts/release/toolchain.sum 核对它的 zip，再让 go 命令用它。
case "${GOPROXY:-}" in
file://*)
  checktc "${GOPROXY#file://}/golang.org/toolchain/@v/$TCV.zip" ;;
*)
  # 联网：不沿用调用者放宽校验的设置（GOENV=off 只挡住配置文件，挡不住环境变量）；离线说明里的 GONOSUMDB 只用于离线。
  unset GOSUMDB GONOSUMDB GONOSUMCHECK GONOPROXY GOPRIVATE GOINSECURE GOVCS
  # 用本机已有的 go 把工具链的 zip 取进这次的模块缓存（在仓库之外执行，不受 go.mod 的版本要求影响），核对后才切换过去。
  (cd "$MC" && GOTOOLCHAIN=local GOFLAGS= go mod download "golang.org/toolchain@$TCV") || die "取不到工具链 $TCV"
  checktc "$MC/cache/download/golang.org/toolchain/@v/$TCV.zip"
  # go 命令自己切换工具链时只留下 .zip；这里多取到的 .info、.mod 与版本列表删掉，离线材料与离线重建的才逐字节相同。
  rm -f "$MC/cache/download/golang.org/toolchain/@v/$TCV.info" "$MC/cache/download/golang.org/toolchain/@v/$TCV.mod" \
    "$MC/cache/download/golang.org/toolchain/@v/list" ;;
esac
go version | grep -q " $TOOLCHAIN " || die "工具链不是 $TOOLCHAIN：$(go version)"
go mod download
go mod verify >/dev/null
checktc "$MC/cache/download/golang.org/toolchain/@v/$TCV.zip"

# 关掉 cgo 后账户与组由纯 Go 读 /etc/passwd、/etc/group：本机接口的组判定照常工作
go test -count=1 -run 'TestSystemGroups|TestRoleOf' ./internal/ipc/ >/dev/null

for a in "${ARCHES[@]}"; do
  for c in "${CMDS[@]}"; do
    GOOS=linux GOARCH="$a" go build -trimpath -buildvcs=true \
      -ldflags "-s -w -buildid= -X $PKG.Version=$V -X $PKG.Commit=${COMMIT:0:12}" \
      -o "$OUT/build/linux-$a/$c" "./cmd/$c"
  done
done
go run ./scripts/release/relkit -version "$V" -commit "$COMMIT" -epoch "$EPOCH" \
  -repo "$ROOT" -build "$OUT/build" -modcache "$MC" -out "$OUT"

echo "发行构建 $V（提交 ${COMMIT:0:12}，工具链 $TOOLCHAIN）→ $OUT"
(cd "$OUT" && cat SHA256SUMS)

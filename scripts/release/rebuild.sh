#!/usr/bin/env bash
# 独立重建比较（M3-A；SC-02，dev/08 第 6 节）。从同一提交做两份全新克隆，各做一次发行构建，逐个比较 SHA-256：
#   甲：原样联网构建（模块与工具链取自模块代理，由 go.sum 与校验和数据库核对）；
#   乙：另一个路径（含空格与中文）、另一个账户（nobody）、另一个时区与 umask、全新的 Go 构建缓存与模块缓存，
#       在没有网络的命名空间里只用甲产出的离线构建材料构建。
# 比较未签名的二进制、三个组件包、SBOM、离线材料、构建说明与 SHA256SUMS，全部相同才算通过。
#
#   RELEASE_VERSION=v1.0.0-rc.1 scripts/release/rebuild.sh [提交，默认 HEAD] [结果文件]
#
# 需要 root（建账户隔离与断网命名空间）。不是 root 时乙退回到同一账户、不断网，结果里写明。
# 两次构建在同一台机器上；“另一台机器上的独立重建”是真机验收项。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
V="${RELEASE_VERSION:?须给出 RELEASE_VERSION，例如 v1.0.0-rc.1}"
REPORT="${2:-}"
GODIR="$(dirname "$(command -v go)")"   # 乙用同一个引导用的 go 命令；真正构建用的工具链取自离线材料
if [ "$(id -u)" = 0 ]; then
  # root 克隆别的账户的仓库时 git 要求登记为可信目录；只对本次运行有效
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$ROOT"
fi
REV="$(git -C "$ROOT" rev-parse "${1:-HEAD}^{commit}")"
WORK="$(mktemp -d /tmp/qiao-rebuild.XXXXXX)"
chmod 755 "$WORK"
cleanup() { chmod -R u+w "$WORK" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
log() { echo "$*" | tee -a "$WORK/report.txt"; }

clone() { # 目标目录
  git clone -q --no-local --no-hardlinks "$ROOT" "$1"
  git -C "$1" checkout -q --detach "$REV"
}

log "== 独立重建比较：$V，提交 $REV"
log "主机：$(uname -sr)，$(uname -m)；$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# ---------- 甲 ----------
A="$WORK/a"
mkdir -p "$A"
clone "$A/src"
log "-- 甲：路径 $A/src，账户 $(id -un)，TZ=${TZ:-（未设）}，umask $(umask)，联网"
(
  cd "$A/src"
  GOCACHE="$A/gocache" RELEASE_OUT="$A/dist" RELEASE_VERSION="$V" scripts/release/build.sh >"$A/build.log" 2>&1
) || { tail -20 "$A/build.log"; echo "甲构建失败" >&2; exit 1; }
log "   甲完成：$(wc -l <"$A/dist/SHA256SUMS") 个分发文件"

# ---------- 乙 ----------
B="$WORK/b/重建 乙"
mkdir -p "$B" "$WORK/b/deps"
clone "$B/src"
tar -xzf "$A"/dist/qiao-deps_"$V".tar.gz -C "$WORK/b/deps" --strip-components=1
ISOLATE=()
WHO="$(id -un)"
NET="联网（未隔离）"
if [ "$(id -u)" = 0 ]; then
  chown -R nobody:nogroup "$WORK/b"
  ISOLATE=(unshare --net -- setpriv --reuid=nobody --regid=nogroup --clear-groups --)
  WHO=nobody
  NET="断网（unshare --net，只有回环）"
fi
log "-- 乙：路径 $B/src，账户 $WHO，TZ=Asia/Shanghai，umask 077，$NET，模块与工具链只取自离线材料"
"${ISOLATE[@]}" env -i PATH="$GODIR:/usr/bin:/bin" HOME="$WORK/b" TZ=Asia/Shanghai LANG=C.UTF-8 \
  GOCACHE="$WORK/b/gocache" GOPROXY="file://$WORK/b/deps" GONOSUMDB=golang.org/toolchain \
  RELEASE_OUT="$B/dist" RELEASE_VERSION="$V" \
  bash -c 'umask 077; cd "$1" && scripts/release/build.sh' _ "$B/src" >"$WORK/b/build.log" 2>&1 \
  || { tail -20 "$WORK/b/build.log"; echo "乙构建失败" >&2; exit 1; }
log "   乙完成：$(wc -l <"$B/dist/SHA256SUMS") 个分发文件"

# ---------- 比较 ----------
log "-- 比较（SHA-256）"
fail=0
cmpdir() { # 标签 甲目录 乙目录
  local f a b
  while IFS= read -r f; do
    a="$(sha256sum "$2/$f" | cut -c1-64)"
    if [ ! -f "$3/$f" ]; then
      log "   不同  $1/$f：乙没有"
      fail=1
      continue
    fi
    b="$(sha256sum "$3/$f" | cut -c1-64)"
    if [ "$a" = "$b" ]; then log "   相同  $1/$f  $a"; else log "   不同  $1/$f  甲 $a  乙 $b"; fail=1; fi
  done < <(cd "$2" && find . -type f ! -name .qiao-release | sed 's|^\./||' | LC_ALL=C sort)
  [ "$(cd "$2" && find . -type f | wc -l)" = "$(cd "$3" && find . -type f | wc -l)" ] || { log "   不同  $1：文件个数不同"; fail=1; }
}
cmpdir 未签名二进制 "$A/dist/build" "$B/dist/build"
mkdir -p "$WORK/cmp/a" "$WORK/cmp/b"
for d in a b; do
  src="$A/dist"
  [ "$d" = b ] && src="$B/dist"
  find "$src" -maxdepth 1 -type f ! -name .qiao-release -exec cp {} "$WORK/cmp/$d/" \;
done
cmpdir 分发文件 "$WORK/cmp/a" "$WORK/cmp/b"
if [ "$fail" = 0 ]; then
  log "结果：全部相同"
else
  log "结果：有不同"
fi
[ -n "$REPORT" ] && cp "$WORK/report.txt" "$REPORT"
exit "$fail"

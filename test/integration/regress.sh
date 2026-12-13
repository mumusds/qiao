#!/usr/bin/env bash
# 实验网全量回归（M3-A 第十批起）：逐个运行 m0a～m3a 的实验脚本，记下每个的退出码、起止时间与程序来源。
#
# 用法（root）：
#   QIAO_DIST=候选包/dist QIAO_RELEASE_FP=发布根指纹 test/integration/regress.sh <输出目录> [脚本名…]
#   脚本名是 install、grants、audit_local 这样的短名（见下面的 LABS）；不给时全部运行，规模实验除外：
#   它要单独点名（scale），业务段时长用 FLOW_MIN 设（24 小时为 1440），结果记进同一份 regress.tsv。
#
# 输出目录里：
#   <短名>/           该脚本的证据输出（脚本的第一个参数）
#   <短名>.console    该脚本的终端输出（含标准错误）
#   regress.tsv       短名、脚本、退出码、开始与结束（UTC）、耗时（秒）、程序来源（脚本输出开头的“程序：”行）
#   candidate.txt     候选包的版本、提交、release.json 的 SHA-256、发布根指纹（不给 QIAO_DIST 时写“当前源码编译”）
#   env.txt           内核、CPU、内存、Go 版本
# 之后用 scripts/release/records.sh 按验收手册（docs/dev/16）生成每个用例的 record.md。
#
# 程序来源：引用 lib/lab.sh 或 lib/bin.sh 的脚本用候选包里的程序；M0 的三个组件实验（relay_ciphertext、smtp_lab、
# tun_leak）测的是上游与测试工具，从源码编译；release、upgrade、egress 自己做发行构建（它们测的就是构建、签名、
# 安装与升级本身）；interrupt 把 qiaod 换成故障注入构建。这些都写在各自输出的开头。
# 每个脚本的临时目录放在 REGRESS_TMP（默认 /var/tmp）下本次新建的 qiao-regress.XXXXXX 里，跑完即删。它顶替 /tmp，
# 权限也与 /tmp 相同（1777）：托盘与 Agent 账户要读得到，firstuse 以普通账户起托盘时 xvfb-run 还要在里面建自己的临时目录。
# 目录每次用 mktemp 新建：以 root 运行，不用别的账户可以抢先建好的固定名字，也不改动 REGRESS_TMP 本身的权限。
set -uo pipefail
cd "$(dirname "$0")/../.."
[ "$(id -u)" = 0 ] || { echo "需要 root" >&2; exit 1; }
[ $# -ge 1 ] || { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
OUT="$1"; shift
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"

LABS=(
  relay_ciphertext:m0a/relay_ciphertext.sh smtp_lab:m0c/smtp_lab.sh tun_leak:m0c/tun_leak.sh
  install:m1a/install_lab.sh paths:m1b/paths_lab.sh grants:m1c/grants_lab.sh
  local:m1d/local_lab.sh site:m1d/site_lab.sh tray:m1d/tray_lab.sh web:m1d/web_lab.sh
  audit:m1e/audit_lab.sh links:m1e/links_lab.sh open:m1f/open_lab.sh
  account:m2a/account_lab.sh business:m2a/business_lab.sh firstuse:m2a/firstuse_lab.sh mail:m2a/mail_lab.sh
  renew:m2a/renew_lab.sh restore:m2a/restore_lab.sh revoke:m2a/revoke_lab.sh rotate:m2a/rotate_lab.sh
  audit_local:m2b/audit_local_lab.sh failover:m2b/failover_lab.sh interrupt:m2b/interrupt_lab.sh
  overload:m2b/overload_lab.sh secrecy:m2b/secrecy_lab.sh underlay:m2b/underlay_lab.sh
  adversary:m3a/adversary_lab.sh propagate:m3a/propagate_lab.sh release:m3a/release_lab.sh upgrade:m3a/upgrade_lab.sh egress:m3a/egress_lab.sh
  scale:m3a/scale_lab.sh
)
declare -A SCRIPT=()
ORDER=()
for e in "${LABS[@]}"; do SCRIPT[${e%%:*}]="test/integration/${e#*:}"; [ "${e%%:*}" = scale ] || ORDER+=("${e%%:*}"); done
if [ $# -gt 0 ]; then
  for n in "$@"; do [ -n "${SCRIPT[$n]:-}" ] || { echo "没有这个脚本：$n（可选：${ORDER[*]} scale）" >&2; exit 2; }; done
  ORDER=("$@")
fi

{
  if [ -n "${QIAO_DIST:-}" ]; then
    python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); print("版本", r["version"]); print("提交", r["commit"])' "$QIAO_DIST/release.json"
    echo "release.json SHA-256 $(sha256sum "$QIAO_DIST/release.json" | cut -d' ' -f1)"
    echo "发布根指纹 ${QIAO_RELEASE_FP:-（未给）}"
  else
    echo "当前源码编译 $(git rev-parse --short=12 HEAD)"
  fi
} >"$OUT/candidate.txt"
{
  echo "内核 $(uname -srm)"
  echo "CPU $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')，逻辑核数 $(nproc)"
  echo "内存 $(awk '/^MemTotal:/ {printf "%.1f GiB", $2 / 1048576}' /proc/meminfo)"
  echo "Go $(GOTOOLCHAIN=auto go env GOVERSION)"
} >"$OUT/env.txt"
[ -f "$OUT/regress.tsv" ] || printf '短名\t脚本\t退出码\t开始（UTC）\t结束（UTC）\t耗时（秒）\t程序\n' >"$OUT/regress.tsv"

scripts/lab/up.sh >/dev/null
TMPROOT="$(mktemp -d "${REGRESS_TMP:-/var/tmp}/qiao-regress.XXXXXX")" || { echo "建不了临时目录（REGRESS_TMP=${REGRESS_TMP:-/var/tmp}）" >&2; exit 1; }
chmod 755 "$TMPROOT"
trap 'rm -rf "${TMPROOT:?}"' EXIT
FAILED=()
for n in "${ORDER[@]}"; do
  s="${SCRIPT[$n]}"
  t="$TMPROOT/$n"; rm -rf "$t"; mkdir -p "$t"; chmod 1777 "$t"
  rm -rf "${OUT:?}/$n"
  echo "== $n（$s）开始 $(date -u '+%H:%M:%S')"
  t0="$(date -u +%s)"; a="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  TMPDIR="$t" "$s" "$OUT/$n" >"$OUT/$n.console" 2>&1
  rc=$?
  t1="$(date -u +%s)"; b="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  prog="$(grep -m1 -o '程序：.*' "$OUT/$n.console" | sed 's/^程序：//' || true)"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$n" "$s" "$rc" "$a" "$b" "$((t1 - t0))" "${prog:-（输出里没有“程序：”行，见该脚本的说明）}" >>"$OUT/regress.tsv"
  echo "   $n 退出码 $rc，$((t1 - t0)) 秒"
  [ "$rc" = 0 ] || FAILED+=("$n")
  rm -rf "$t" 2>/dev/null   # 套接字目录（/tmp/qlab.*）由各脚本自己删，这里不碰别的实验可能正在用的
done
if [ ${#FAILED[@]} -eq 0 ]; then echo "全部通过（${#ORDER[@]} 个脚本）"; else echo "未通过：${FAILED[*]}"; exit 1; fi

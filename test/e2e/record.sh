#!/usr/bin/env bash
# 内网真机验收：为一项用例生成记录骨架（docs/dev/16 第 1.3 节；字段见 docs/dev/08 第 4 节）。
#
# 用法：test/e2e/record.sh <用例编号> <运行编号> [证据根目录]
#   用例编号  T01～T32、X01～X05
#   运行编号  <日期>-real-<序号>，如 20270301-real-01
#   证据根目录 默认是仓库里的 docs/evidence
#
# 在执行这一项的主机上运行（读 /proc 与已装的程序，不需要 root）。写出
#   <证据根目录>/<用例编号>/<运行编号>/record.md   骨架：标题、需求编号、预期取自 docs/dev/16；环境由本机采集
#   <证据根目录>/<用例编号>/<运行编号>/env.txt     采集到的原始输出
# 目录已存在时拒绝，不覆盖已有记录。
# 可选环境变量：GW=网关地址（测 RTT，ping 10 次）；ROLE=本机在拓扑里的角色（G、S、A、B、C）。
# 不采集主机名、账户、地址以外的身份信息，不读任何密钥文件或状态目录的内容。
set -euo pipefail

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -ge 2 ] || usage
CASE="$1"; RUN="$2"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
ROOT="${3:-$REPO/docs/evidence}"
MANUAL="$REPO/docs/dev/16-内网真机验收手册.md"

[[ "$CASE" =~ ^(T(0[1-9]|[12][0-9]|3[0-2])|X0[1-5])$ ]] || { echo "用例编号须是 T01～T32 或 X01～X05：$CASE" >&2; exit 2; }
[[ "$RUN" =~ ^[0-9]{8}-real-[0-9]{2,}$ ]] || { echo "运行编号须形如 20270301-real-01：$RUN" >&2; exit 2; }
[ -f "$MANUAL" ] || { echo "找不到验收手册：$MANUAL" >&2; exit 1; }

DIR="$ROOT/$CASE/$RUN"
[ ! -e "$DIR" ] || { echo "已存在，不覆盖：$DIR" >&2; exit 1; }
mkdir -p "$DIR"

# 手册里这一项的小节：从“### <编号> ”到下一个 ### 或 ## 标题。
section() { awk -v id="$CASE" '
  $0 ~ "^### " id " " { on = 1; print; next }
  on && /^##/ { exit }
  on { print }' "$MANUAL"; }
SEC="$(section)"
[ -n "$SEC" ] || { echo "手册里没有 $CASE 这一节" >&2; rmdir "$DIR"; exit 1; }
TITLE="$(head -1 <<<"$SEC" | sed 's/^### //')"
REQ="$(grep -m1 '^需求：' <<<"$SEC" | sed 's/^需求：//')"
# 预期：从“**预期**”那一行到下一个以 ** 开头的段落之前。
EXPECT="$(awk '/^\*\*预期\*\*/ { on = 1; sub(/^\*\*预期\*\*：?/, ""); if ($0 != "") print; next }
  on && /^\*\*/ { exit } on { print }' <<<"$SEC" | sed '/^$/d')"

# ---- 采集环境 ----
ENV="$DIR/env.txt"
cmd() { # 标题 命令…：命令不存在或失败时照实写下
  { echo "## $1"; shift; "$@" 2>&1 || echo "（失败或不可用：$*）"; echo; } >>"$ENV"
}
: >"$ENV"
cmd "采集时刻（UTC）" date -u '+%Y-%m-%dT%H:%M:%SZ'
cmd "内核" uname -srm
cmd "发行版" sh -c '. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"'
cmd "CPU" sh -c 'grep -m1 "model name" /proc/cpuinfo | cut -d: -f2- | sed "s/^ //"; echo "逻辑核数 $(nproc)"'
cmd "内存" sh -c 'grep -E "^(MemTotal|MemAvailable):" /proc/meminfo'
cmd "已装的程序版本" sh -c 'for p in qiaod qiaoctl qiao-gateway qiao-admin qiao-install; do command -v "$p" >/dev/null && "$p" version; done; true'
cmd "已装的组件（/opt/qiao/*/current）" sh -c 'for c in /opt/qiao/*/current; do [ -e "$c" ] && echo "$c -> $(readlink "$c")"; done; true'
cmd "发布根指纹（本机信任，/var/lib/qiao/installed/trust.json）" sh -c 'command -v python3 >/dev/null && [ -r /var/lib/qiao/installed/trust.json ] && python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))[\"fingerprint\"])" /var/lib/qiao/installed/trust.json || echo "（未装或不可读）"'
cmd "接口与 MTU" sh -c 'ip -o link show | awk -F": " "{print \$2}" | while read -r i; do i="${i%%@*}"; printf "%s mtu %s\n" "$i" "$(cat /sys/class/net/$i/mtu 2>/dev/null)"; done'
cmd "默认路由" sh -c 'ip route show default; ip -6 route show default'
cmd "时钟同步" sh -c 'timedatectl show -p NTPSynchronized -p TimeUSec 2>/dev/null || echo "（无 timedatectl）"'
if [ -n "${GW:-}" ]; then
  cmd "到网关 $GW 的 RTT（ping 10 次）" ping -c 10 -i 0.2 -q "$GW"
fi

ver="$(grep -m1 -oE '\b(qiaod|qiao-gateway|qiao-admin|qiao-install) v[^ ]+ \(commit [0-9a-f]+' "$ENV" | sed 's/ (commit / /' || true)"
join() { awk -v sep="$1" 'NR > 1 { printf "%s", sep } { printf "%s", $0 } END { print "" }'; }
cpu="$(sed -n '/^## CPU/,/^$/p' "$ENV" | sed '1d;/^$/d' | join '，')"
kern="$(sed -n '/^## 内核/{n;p}' "$ENV")"
rtt="$(grep -m1 -E '^rtt|^round-trip' "$ENV" | sed 's/^[^=]*= //' || true)"

{
  echo "# $TITLE · $RUN"
  echo
  echo "按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 $CASE 一节执行。结论只写通过、失败、未执行、证据不足。秘密不进本文件与附件。"
  echo
  echo "| 字段 | 内容 |"
  echo "|---|---|"
  echo "| 运行编号 | $RUN |"
  echo "| 日期 | $(date -u '+%Y-%m-%d')（UTC） |"
  echo "| 执行人 | |"
  echo "| 候选包 / 提交 | ${ver:-（本机没有装本产品的程序；在装了的主机上补填）} |"
  echo "| 需求编号 | $REQ |"
  echo "| 拓扑与环境 | 本机角色 ${ROLE:-（填）}；内核 $kern；CPU $cpu；到网关 RTT ${rtt:+（最小/平均/最大/偏差）}${rtt:-（未测，设 GW=地址再运行）}；其余见 env.txt。参与的其他主机：（填） |"
  echo "| 输入 | 策略版本：；命令：（填） |"
  echo "| 复核人 | |"
  echo
  echo "## 预期"
  echo
  echo "$EXPECT"
  echo
  echo "## 实际"
  echo
  echo "（逐条写观察到的结果；时间写 UTC。）"
  echo
  echo "## 证据"
  echo
  echo "| 文件 | SHA-256 | 说明 |"
  echo "|---|---|---|"
  echo "| env.txt | $(sha256sum "$ENV" | cut -d' ' -f1) | 本机环境（record.sh 采集） |"
  echo
  echo "大的原始样本（长时抓包、压测数据）不入库，在上表写存放位置与 SHA-256（dev/08）。"
  echo
  echo "## 差异与结论"
  echo
  echo "- 与实验网的差异：（填；手册该项写了已知差异）"
  echo "- 结论：（通过 / 失败 / 未执行 / 证据不足）"
} >"$DIR/record.md"

echo "已生成：$DIR/record.md"

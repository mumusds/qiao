#!/usr/bin/env bash
# 内网真机验收：给一次运行的各个环节计时（docs/dev/16 第 1.3 节；NFR-01、T25 等）。
#
# 用法：
#   test/e2e/timer.sh <运行目录> start <名称>   记下开始
#   test/e2e/timer.sh <运行目录> stop <名称>    记下结束，算出耗时
#   test/e2e/timer.sh <运行目录> show           列出全部
#
# 结果在 <运行目录>/timing.tsv：名称、开始（UTC）、结束（UTC）、耗时（秒，保留一位小数）。
# 同一个名称可以计多次（如 T25 的每位使用者、T06 的每一轮），每次 stop 配最近一个未结束的 start。
# 等待审批、解锁、邮件投递的时间单独起名计时（T25）。
set -euo pipefail

usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -ge 2 ] || usage
DIR="$1"; OP="$2"; NAME="${3:-}"
[ -d "$DIR" ] || { echo "运行目录不存在：$DIR" >&2; exit 1; }
TSV="$DIR/timing.tsv"
OPEN="$DIR/.timing-open"
[ -f "$TSV" ] || printf '名称\t开始（UTC）\t结束（UTC）\t耗时（秒）\n' >"$TSV"
touch "$OPEN"

now() { date -u '+%s.%N'; }
iso() { date -u -d "@$1" '+%Y-%m-%dT%H:%M:%S.%3NZ'; }

case "$OP" in
  start)
    [ -n "$NAME" ] || usage
    [[ "$NAME" != *$'\t'* ]] || { echo "名称里不能有制表符" >&2; exit 2; }
    printf '%s\t%s\n' "$NAME" "$(now)" >>"$OPEN"
    echo "开始：$NAME"
    ;;
  stop)
    [ -n "$NAME" ] || usage
    t1="$(now)"
    line="$(awk -F'\t' -v n="$NAME" '$1 == n { l = NR } END { print l + 0 }' "$OPEN")"
    [ "$line" -gt 0 ] || { echo "没有未结束的“$NAME”" >&2; exit 1; }
    t0="$(sed -n "${line}p" "$OPEN" | cut -f2)"
    sed -i "${line}d" "$OPEN"
    d="$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f", b - a }')"
    printf '%s\t%s\t%s\t%s\n' "$NAME" "$(iso "$t0")" "$(iso "$t1")" "$d" >>"$TSV"
    echo "结束：$NAME，耗时 $d 秒"
    ;;
  show)
    column -t -s $'\t' "$TSV" 2>/dev/null || cat "$TSV"
    if [ -s "$OPEN" ]; then echo; echo "未结束：$(cut -f1 "$OPEN" | awk 'NR > 1 { printf "、" } { printf "%s", $0 } END { print "" }')"; fi
    ;;
  *) usage ;;
esac

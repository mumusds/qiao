#!/usr/bin/env bash
# 校验规格基线未被改动，并检查 docs 与根目录 Markdown 中的相对链接可解析。
set -euo pipefail
cd "$(dirname "$0")/.."

BASELINE_SHA="88ed6ec2573cb2f2c7254ea358e129e1065af9c5b745908ef90d550eeea4fef0"
SPEC="docs/spec/加密组网项目开发需求规格说明书-v1.5.md"
got=$(sha256sum "$SPEC" | cut -d' ' -f1)
if [ "$got" != "$BASELINE_SHA" ]; then echo "规格基线摘要不符：$got"; exit 1; fi
echo "ok  规格基线 SHA-256 一致"

fail=0
while IFS= read -r f; do
  # 基线与参考稿原样入库，不检查其内部链接
  case "$f" in docs/spec/*|docs/reference/*) continue ;; esac
  dir=$(dirname "$f")
  while IFS= read -r link; do
    target="${link%%#*}"
    [ -z "$target" ] && continue
    case "$target" in http://*|https://*|mailto:*) continue ;; esac
    if [ ! -e "$dir/$target" ]; then echo "断链 $f -> $link"; fail=1; fi
  done < <(grep -oP '\]\(\K[^)\s]+' "$f" || true)
done < <(git -c core.quotePath=false ls-files -co --exclude-standard '*.md')

if [ $fail -eq 0 ]; then echo "ok  相对链接"; fi
exit $fail

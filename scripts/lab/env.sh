#!/usr/bin/env bash
# qiao 本地实验网公共定义。底层地址取自 RFC 5737 文档测试网段，与组网虚拟段 10.77.0.0/24 无关。
set -euo pipefail

LAB_BRIDGE="qiao-lab0"
LAB_UNDERLAY="192.0.2"          # 192.0.2.0/24
LAB_NODES=(g s a b c)           # G 网关、S 可信管理端（状态签名器 + 测试邮件）、A 笔记本、B 开发机、C GPU 机

lab_ns() { echo "qiao-$1"; }

lab_ip() {
  case "$1" in
    g) echo "${LAB_UNDERLAY}.1" ;;
    s) echo "${LAB_UNDERLAY}.2" ;;
    a) echo "${LAB_UNDERLAY}.10" ;;
    b) echo "${LAB_UNDERLAY}.20" ;;
    c) echo "${LAB_UNDERLAY}.30" ;;
    *) echo "未知节点 $1" >&2; return 1 ;;
  esac
}

lab_require_root() {
  if [ "$(id -u)" -ne 0 ]; then echo "需要 root（sudo make lab-up）" >&2; exit 1; fi
}

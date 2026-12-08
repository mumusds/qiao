#!/usr/bin/env bash
# 检查 qiao 开发依赖。必需项缺失时退出码非零；可选项只提示。
set -uo pipefail
missing=0
need() { if command -v "$1" >/dev/null 2>&1; then echo "ok    $1  ($2)"; else echo "缺少  $1  ($2)"; missing=1; fi; }
opt()  { if command -v "$1" >/dev/null 2>&1; then echo "ok    $1  ($2)"; else echo "可选  $1  未安装 ($2)"; fi; }

need go   "Go；go.mod 的 toolchain 指令会自动获取所需版本"
need git  "版本管理"
need make "构建入口"
need ip   "iproute2：netns 实验网、路由"
need nft  "nftables：主机出站保护 CL-02/CL-04"
opt gcc     "cgo：go test -race 与 mattn/go-sqlite3"
opt ping    "实验网连通检查"
opt python3 "桌面托盘 desktop/qiao_tray"
opt ssh     "T05/T06 真实 SSH 业务流"

echo "Go 工具链： $(GOTOOLCHAIN=${GOTOOLCHAIN:-auto} go version 2>&1)"
if [ -c /dev/net/tun ]; then echo "ok    /dev/net/tun"; else echo "缺少  /dev/net/tun（隧道开发需要）"; missing=1; fi
if python3 -c 'import gi' 2>/dev/null; then echo "ok    python3-gi (PyGObject)"; else echo "可选  python3-gi 未安装（仅托盘开发需要）"; fi
if [ "$(id -u)" -eq 0 ]; then echo "ok    root"; else echo "提示  非 root：lab-up、TUN、nftables 相关测试需 sudo"; fi
exit $missing

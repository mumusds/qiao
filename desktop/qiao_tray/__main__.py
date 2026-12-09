"""qiao-tray 入口。

  python3 -m qiao_tray            托盘（没有托盘宿主时直接打开管理窗）
  python3 -m qiao_tray --window   直接打开管理窗
  python3 -m qiao_tray --dump     不启动图形界面，打印托盘状态与两栏（排障、无头环境）
"""

import argparse
import os
import sys

from . import ipc, model


def main(argv=None):
    p = argparse.ArgumentParser(prog="qiao-tray", description="qiao 托盘与管理窗")
    p.add_argument("--socket", default=os.environ.get("QIAO_SOCKET", ipc.DEFAULT_SOCKET), help="qiaod 本机接口的套接字路径")
    p.add_argument("--window", action="store_true", help="启动后直接打开管理窗")
    p.add_argument("--no-tray", action="store_true", help="不登记托盘图标")
    p.add_argument("--dump", action="store_true", help="打印状态后退出，不启动图形界面")
    p.add_argument("--dump-locked", choices=["yes", "no"], default="yes", help="--dump 时按锁屏或解锁生成气泡文字")
    args = p.parse_args(argv)

    if os.geteuid() == 0 and not args.dump:
        print("qiao-tray 不以 root 运行：请在登录用户的会话里启动。", file=sys.stderr)
        return 2
    if args.dump:
        client = ipc.Client(args.socket)
        try:
            status = client.status()
            events = client.events(0, 0)
        except ipc.IPCError as e:
            print(model.dump(None, e.message))
            return {ipc.FORBIDDEN: 5, ipc.UNAVAILABLE: 7}.get(e.code, 1)
        print(model.dump(status, None, args.dump_locked == "yes", events))
        return 0
    if not (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")):
        print("没有图形会话：无头机请用 qiaoctl，功能相同。", file=sys.stderr)
        return 2
    from .app import App
    return App(args.socket, show_window=args.window or args.no_tray, use_tray=not args.no_tray).run([])


if __name__ == "__main__":
    sys.exit(main())

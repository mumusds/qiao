"""qiao-tray：用户会话中的托盘与管理窗（OPS-03、OPS-04，ADR 0006）。

只通过 qiaod 的本机受限接口读写状态；不保存密钥，不以 root 运行。
"""

APP_ID = "io.qiao.Tray"
# 管理窗是单独的进程（ADR 0006 修订）：托盘经会话总线上的这个名字找到已开着的管理窗。
WINDOW_ID = APP_ID + ".Window"
WINDOW_PATH = "/" + WINDOW_ID.replace(".", "/")

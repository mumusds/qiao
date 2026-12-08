# qiao-tray

用户会话中的桌面托盘与管理窗（Python 3 + PyGObject + GTK 4，见 [ADR 0006](../../docs/adr/0006-桌面托盘-Python-GTK4.md)）。

约束（OPS-03、OPS-04）：只通过 `qiaod` 的本机 IPC 读写状态；不保存密钥；不以 root 运行；崩溃或退出不影响隧道。

实现从任务卡 M1-D 开始，M0-C 先验证 Ubuntu 24.04 的托盘宿主与通知能力。

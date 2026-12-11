# qiao-tray

用户会话中的桌面托盘与管理窗（Python 3 + PyGObject + GTK 4，见 [ADR 0006](../../docs/adr/0006-桌面托盘-Python-GTK4.md)）。外观按设计画布“桌面 · 管理窗”“批准卡片、托盘菜单与气泡”，规则见 [docs/dev/12](../../docs/dev/12-界面设计规范.md)。

约束（OPS-03、OPS-04）：只通过 `qiaod` 的本机受限接口读写状态；不保存密钥；不以 root 运行；崩溃或退出不影响隧道。能做什么由 `qiaod` 按调用者的 OS 账户判定，托盘不做也绕不过权限判断。

| 文件 | 作用 | 依赖图形库 |
|---|---|---|
| `ipc.py` | 本机接口客户端（Unix 套接字上的 HTTP/JSON），与 `internal/ipc` 同一协议；托盘与管理窗共用的轮询 | 否 |
| `model.py` | 显示逻辑：托盘状态、两栏、卡片、气泡（含锁屏脱敏）、操作的构造 | 否 |
| `session.py` | 屏幕是否锁定；问不到时按已锁定处理 | Gio |
| `notify.py` | 气泡（freedesktop 通知规范） | Gio |
| `tray.py` | 托盘图标与菜单（StatusNotifierItem + dbusmenu） | Gio |
| `window.py` | 管理窗、批准卡片、申请窗口 | GTK 4 |
| `app.py` | 托盘进程：轮询、更新图标与菜单、弹气泡，按需起管理窗进程 | Gio |
| `winapp.py` | 管理窗进程：打开时才起、关窗即退出；自己轮询、执行操作 | GTK 4 |

托盘常驻，只用 Gio；管理窗是单独的进程，只在打开时加载 GTK（ADR 0006 修订）。

运行与测试：

```bash
make tray-test          # 单元测试，只用标准库
make tray-gui-test      # 在虚拟显示里建窗并截图（需 python3-gi、gir1.2-gtk-4.0、xvfb、dbus-x11）
python3 -m qiao_tray --dump --socket /run/qiao/qiaod.sock   # 不启动图形界面，打印托盘会显示的内容
```

安装由 `qiao-install client --ui auto|cli|tray` 或 `qiao-install ui --mode …` 完成。真实桌面上的托盘宿主、气泡与锁屏行为待内网真机验证。

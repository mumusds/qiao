"""托盘进程：轮询 qiaod、更新托盘图标与菜单、弹气泡；管理窗交给单独的进程（winapp）。

托盘常驻，只用 Gio，不加载 GTK：空闲时的内存只是解释器加 Gio（ADR 0006 修订）。
管理窗在用户打开时才起，关窗即退出；已经开着时，托盘经会话总线让它切到要看的页面。
网络与接口调用都在工作线程里做，界面只在主循环里更新。托盘崩溃或退出不影响隧道（ADR 0006）。
"""

import os
import sys

from gi.repository import Gio, GLib

from . import APP_ID, WINDOW_ID, WINDOW_PATH, ipc, model, notify, session, tray


def idle(fn, *args):
    """把回调排到主循环里执行一次。"""
    GLib.idle_add(lambda: (fn(*args), False)[1])


def window_argv(socket_path, show):
    """起管理窗进程的命令行：同一个解释器、同一份代码（与启动器一样用隔离模式，从本包所在目录载入）。"""
    lib = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = "import sys; sys.path.insert(0, %r); from qiao_tray.__main__ import main; sys.exit(main())" % lib
    return [sys.executable, "-I", "-c", code, "--socket", socket_path, "--window-only", show]


class App(Gio.Application):
    def __init__(self, socket_path, show_window=False, use_tray=True):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self._socket = socket_path
        self._show_window, self._use_tray = show_window, use_tray
        self._status, self._error = None, None
        self._dnd = False
        self._activated = False
        self._tray = self._notifier = None
        self._poller = ipc.Poller(ipc.Client(socket_path), lambda s, e: idle(self._updated, s, e), lambda ev, s: idle(self._events, ev, s))

    # 单实例：重复启动（应用菜单）只是把管理窗叫出来。
    def do_startup(self):
        Gio.Application.do_startup(self)
        self.hold()
        self._notifier = notify.Notifier(self._notified)
        if self._use_tray:
            self._tray = tray.Tray(self._menu)
        self._poller.start()

    def do_activate(self):
        first, self._activated = not self._activated, True
        if first and not self._show_window and self._tray is not None:
            # 登录时自动启动：有托盘宿主就只留图标。宿主是否存在要等总线应答，稍后再看。
            GLib.timeout_add(1500, self._fallback_window)
            return
        self.open_window()

    def _fallback_window(self):
        """没有托盘宿主时没有图标可点：直接打开管理窗并说明原因。"""
        if self._tray is None or not self._tray.available:
            self.open_window("notray")
        return False

    def open_window(self, show="main"):
        """打开管理窗并切到 show（main、pending、devices、events、request、open:<申请编号>、notray）。"""
        if self._window_running():
            Gio.DBusActionGroup.get(self.get_dbus_connection(), WINDOW_ID, WINDOW_PATH).activate_action("show", GLib.Variant("s", show))
            return
        try:
            Gio.Subprocess.new(window_argv(self._socket, show), Gio.SubprocessFlags.NONE)  # GLib 自己回收子进程
        except GLib.Error as e:
            print("qiao-tray：打不开管理窗：%s" % e.message, file=sys.stderr)

    def _window_running(self):
        bus = self.get_dbus_connection()
        if bus is None:
            return False
        try:
            r = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
                              GLib.Variant("(s)", (WINDOW_ID,)), GLib.VariantType("(b)"), Gio.DBusCallFlags.NONE, 1000, None)
        except GLib.Error:
            return False
        return r.unpack()[0]

    def do_shutdown(self):
        self._poller.stop()
        if self._tray is not None:
            self._tray.close()
        Gio.Application.do_shutdown(self)

    # ---- 主循环里的更新 ----

    def _updated(self, status, error):
        self._status, self._error = status, error
        state, tip = model.tray_state(status, error)
        if self._tray is not None:
            self._tray.update(state, tip, model.menu(status, self._dnd))

    def _events(self, events, status):
        if self._dnd:
            return
        locked = session.is_locked()
        sent_locked = False
        for e in events:
            note = model.notification(e, status, locked)
            if note is None:
                continue
            if locked:
                if sent_locked:
                    continue  # 锁屏时多条事件只提示一次，不暴露数量与种类
                sent_locked = True
            self._notifier.show(note, locked=locked)

    # ---- 用户操作 ----

    def _menu(self, key):
        if key in ("open", "pending", "devices", "events", "request"):
            self.open_window("main" if key == "open" else key)
        elif key == "dnd":
            self._dnd = not self._dnd
            self._updated(self._status, self._error)
        elif key == "quit":
            # 退出托盘时一并关掉管理窗，和两者同在一个进程时一样。
            if self._window_running():
                Gio.DBusActionGroup.get(self.get_dbus_connection(), WINDOW_ID, WINDOW_PATH).activate_action("quit", None)
            self.quit()

    def _notified(self, key, subject):
        """点了气泡：只打开详情。此刻若仍锁屏，不显示卡片。"""
        if session.is_locked():
            return
        self.open_window("open:" + subject if key == "review" else "events")

"""应用主体：轮询 qiaod、更新托盘与管理窗、弹气泡、执行操作。

网络与接口调用都在工作线程里做，界面只在主循环里更新。托盘崩溃或退出不影响隧道（ADR 0006）。
"""

import threading

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk  # noqa: E402

from . import APP_ID, ipc, model, notify, session, tray, window  # noqa: E402

_ERRORS = {
    ipc.FORBIDDEN: "当前账户无权执行这个操作（需属于 qiao-operator 组）。",
    ipc.CONFLICT: "申请已经变化或已被处理，没有执行。请重新查看后再决定。",
    ipc.UNAVAILABLE: "连不上本机服务 qiaod：服务没有运行时，本机不放行任何访问。",
}


class App(Gtk.Application):
    def __init__(self, socket_path, show_window=False, use_tray=True):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self._client = ipc.Client(socket_path)
        self._show_window, self._use_tray = show_window, use_tray
        self._status, self._error = None, None
        self._after = None  # 只为启动之后的新事件弹气泡
        self._log = []  # 事件收件箱：启动时取一次已有的，之后并入新到的
        self._dnd = False
        self._win = self._tray = self._notifier = None
        self._stop = threading.Event()

    # 单实例：重复启动只是把已有实例的窗口叫出来。
    def do_startup(self):
        Gtk.Application.do_startup(self)
        window.load_css()
        self.hold()
        self._notifier = notify.Notifier(self._notified)
        if self._use_tray:
            self._tray = tray.Tray(self._menu)
        threading.Thread(target=self._poll, daemon=True).start()

    def do_activate(self):
        first = self._win is None
        if first and not self._show_window and self._tray is not None:
            # 登录时自动启动：有托盘宿主就只留图标。宿主是否存在要等总线应答，稍后再看。
            self._show_window = True
            GLib.timeout_add(1500, self._fallback_window)
            return
        self.open_window()

    def _fallback_window(self):
        """没有托盘宿主时没有图标可点：直接打开管理窗并说明原因。"""
        if self._tray is None or not self._tray.available:
            self.open_window()
            if self._win is not None and self._status is not None:
                self._win.message("这个桌面没有托盘宿主（未启用 AppIndicator 类扩展），所以直接打开了管理窗。也可以从应用菜单打开 qiao。")
        return False

    def open_window(self):
        if self._win is None:
            self._win = window.MainWindow(self, self._row_action, self._request, self._refresh, self._open_request)
            self._win.connect("close-request", self._closed)
            self._win.update(self._status, self._error)
            self._win.set_events(self._log)
        self._win.present()

    def _closed(self, _win):
        self._win = None
        return False

    def do_shutdown(self):
        self._stop.set()
        if self._tray is not None:
            self._tray.close()
        Gtk.Application.do_shutdown(self)

    # ---- 轮询（工作线程） ----

    def _poll(self):
        while not self._stop.is_set():
            try:
                status = self._client.status()
                error = None
            except ipc.IPCError as e:
                status, error = None, e.message
            window.idle(self._updated, status, error)
            if status is None:
                self._stop.wait(3)
                continue
            if self._after is None:
                self._after = status.get("event_seq", 0)
                try:
                    # 收件箱要有启动之前的事件；它们只进列表，不弹气泡。
                    window.idle(self._logged, self._client.events(0, 0))
                except ipc.IPCError:
                    pass
            try:
                events = self._client.events(self._after, 10)
            except ipc.IPCError:
                self._stop.wait(3)
                continue
            # 服务端的长轮询在没有事件时会等待；这里再留一个下限，应答异常地快时也不空转。
            self._stop.wait(0.2)
            if events:
                self._after = max([self._after] + [e.get("seq", 0) for e in events])
                try:
                    status = self._client.status()
                except ipc.IPCError:
                    continue
                window.idle(self._updated, status, None)
                window.idle(self._logged, events)
                window.idle(self._events, events, status)

    def _refresh(self):
        def work():
            try:
                status, error = self._client.status(), None
            except ipc.IPCError as e:
                status, error = None, e.message
            window.idle(self._updated, status, error)
        threading.Thread(target=work, daemon=True).start()

    # ---- 主循环里的更新 ----

    def _updated(self, status, error):
        self._status, self._error = status, error
        state, tip = model.tray_state(status, error)
        if self._tray is not None:
            self._tray.update(state, tip, model.menu(status, self._dnd))
        if self._win is not None:
            self._win.update(status, error)

    def _logged(self, events):
        self._log = model.merge_events(self._log, events)
        if self._win is not None:
            self._win.set_events(self._log)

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
            self._notifier.show(note)

    # ---- 用户操作 ----

    def _menu(self, key):
        if key == "open":
            self.open_window()
        elif key == "pending":
            self.open_window()
            self._win.show_filter("inbound", "pending")
        elif key == "devices":
            self.open_window()
            self._win.show_view("devices")
        elif key == "events":
            self.open_window()
            self._win.show_view("events")
        elif key == "request":
            self.open_window()
            self._request()
        elif key == "dnd":
            self._dnd = not self._dnd
            self._updated(self._status, self._error)
        elif key == "quit":
            self.quit()

    def _notified(self, key, subject):
        """点了气泡：只打开详情。此刻若仍锁屏，不显示卡片。"""
        if session.is_locked():
            return
        self.open_window()
        if key == "review":
            self._open_request(subject)
        else:
            self._win.show_view("events")

    def _open_request(self, request_id):
        row = self._find("inbound", request_id)
        if row is not None:
            self._card(row)
        elif self._win is not None:
            self._win.message("这条申请已经不在了：可能已被撤回、过期或处理过。", "warn")

    def _find(self, column, request_id):
        for r in (self._status or {}).get(column) or []:
            if r.get("request_id") == request_id:
                return r
        return None

    def _card(self, row):
        window.CardWindow(self._win, self._status, row, self._decide).present()

    def _request(self, peer=None):
        if self._status is not None:
            window.RequestWindow(self._win, self._status, self._run, peer).present()

    def _row_action(self, key, row):
        if key in ("review", "detail"):
            self._card(row)
        elif key == "check":
            self._run(None, check=row["request_id"])
        elif key == "shorten":
            window.ShortenWindow(self._win, row, lambda k: self._shorten(row, k)).present()
        else:
            ask = model.confirm_text(key, row)
            if ask is None:
                self._run(model.simple_op(key, row))
            else:
                window.ConfirmWindow(self._win, ask[0], ask[1], ask[2], lambda: self._run(model.simple_op(key, row))).present()

    def _shorten(self, row, key):
        try:
            op = model.shorten_op(row, key)
        except ValueError as e:
            self._done(str(e))
            return
        self._run(op)

    def _decide(self, kind, row, duration):
        try:
            op = model.approve_op(row, duration) if kind == "approve" else model.simple_op("deny", row)
        except ValueError as e:
            self._done(str(e))
            return
        self._run(op)

    def _locate(self, request_id):
        if self._win is not None:
            self._win.locate("outbound", request_id)
            self._win.message(model.DUP_TEXT, "warn")

    def _run(self, op, check=None):
        dup = model.duplicate_of(self._status, op)
        if dup:
            self._locate(dup)
            return

        def work():
            try:
                if check:
                    res = self._client.check(check)
                    message, tone = model.check_text(res), model.check_tone(res)
                else:
                    self._client.do(op)
                    message, tone = model.done_text(op), "ok"
            except ipc.IPCError as e:
                dup = model.duplicate_id(e.message) if e.code == ipc.CONFLICT else None
                if dup:
                    window.idle(self._locate, dup)
                    window.idle(self._refresh)
                    return
                message, tone = "没有执行：" + (_ERRORS.get(e.code) or e.message), "bad"
            window.idle(self._done, message, tone)
        threading.Thread(target=work, daemon=True).start()

    def _done(self, message, tone="bad"):
        if self._win is not None:
            self._win.message(message, tone)
        self._refresh()

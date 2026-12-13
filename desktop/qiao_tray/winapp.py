"""管理窗进程：用户打开管理窗时才起，关掉管理窗即退出（ADR 0006 修订）。

自己连 qiaod：取状态与事件、执行操作，和托盘进程互不依赖，托盘崩溃不带走正在看的窗口。
单实例：已开着时，再起的进程把要看的页面交给它后退出；托盘则直接经会话总线调它的 show 动作。
"""

import threading

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk  # noqa: E402

from . import WINDOW_ID, ipc, model, window  # noqa: E402

_ERRORS = {
    ipc.FORBIDDEN: "当前账户无权执行这个操作（需属于 qiao-operator 组）。",
    ipc.CONFLICT: "申请已经变化或已被处理，没有执行。请重新查看后再决定。",
    ipc.UNAVAILABLE: "连不上本机服务 qiaod：服务没有运行时，本机不放行任何访问。",
}

NOTRAY_TEXT = "这个桌面没有托盘宿主（未启用 AppIndicator 类扩展），所以直接打开了管理窗。也可以从应用菜单打开 qiao。"


class WindowApp(Gtk.Application):
    def __init__(self, socket_path, flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE):
        super().__init__(application_id=WINDOW_ID, flags=flags)
        self._client = ipc.Client(socket_path)
        self._status, self._error = None, None
        self._known = False  # 第一次状态（或取不到的原因）到了没有；到之前不开窗，免得先闪一下“连不上”
        self._todo = []  # 状态到之前收到的 show
        self._log = []  # 事件收件箱：启动时取一次已有的，之后并入新到的
        self._win = None
        self._held = False
        self._poller = ipc.Poller(self._client, lambda s, e: window.idle(self._updated, s, e),
                                  lambda ev, _s: window.idle(self._logged, ev), lambda ev: window.idle(self._logged, ev))

    def do_startup(self):
        Gtk.Application.do_startup(self)
        window.load_css()
        self.hold()  # 窗口开出来之前不让应用因为“没有窗口”而退出
        self._held = True
        show = Gio.SimpleAction.new("show", GLib.VariantType.new("s"))
        show.connect("activate", lambda _a, v: self.show(v.get_string()))
        self.add_action(show)
        quit_ = Gio.SimpleAction.new("quit", None)
        quit_.connect("activate", lambda *_a: self.quit())
        self.add_action(quit_)
        self._poller.start()

    def do_command_line(self, cmdline):
        args = cmdline.get_arguments()[1:]
        self.show(args[0] if args else "main")
        return 0

    def do_activate(self):
        self.show("main")

    def do_shutdown(self):
        self._poller.stop()
        Gtk.Application.do_shutdown(self)

    def show(self, what):
        """打开管理窗并切到 what：main、pending、devices、events、request、open:<申请编号>、notray。"""
        if not self._known:
            self._todo.append(what)
            return
        self._open()
        view, _, arg = what.partition(":")
        if view == "pending":
            self._win.show_filter("inbound", "pending")
        elif view in ("devices", "events"):
            self._win.show_view(view)
        elif view == "request":
            self._request()
        elif view == "open":
            self._open_request(arg)
        elif view == "notray" and self._status is not None:
            self._win.message(NOTRAY_TEXT)

    def _open(self):
        if self._win is None:
            self._win = window.MainWindow(self, self._row_action, self._request, self._poller.refresh, self._open_request)
            self._win.connect("close-request", self._closed)
            self._win.update(self._status, self._error)
            self._win.set_events(self._log)
            if self._held:
                self._held = False
                self.release()  # 从此关掉最后一个窗口，进程就退出
        self._win.present()

    def _closed(self, _win):
        self._win = None
        return False

    # ---- 主循环里的更新 ----

    def _updated(self, status, error):
        self._status, self._error = status, error
        if not self._known:
            self._known = True
            todo, self._todo = self._todo or ["main"], []
            for what in todo:
                self.show(what)
            return
        if self._win is not None:
            self._win.update(status, error)

    def _logged(self, events):
        self._log = model.merge_events(self._log, events)
        if self._win is not None:
            self._win.set_events(self._log)

    # ---- 用户操作 ----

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
                    self._poller.refresh()
                    return
                message, tone = "没有执行：" + (_ERRORS.get(e.code) or e.message), "bad"
            except Exception as e:  # noqa: BLE001 应答形状不对之类：也要让用户看到结果
                message, tone = "结果不明：处理本机服务的应答时出错（%s）。请刷新后查看。" % e, "bad"
            window.idle(self._done, message, tone)

        threading.Thread(target=work, daemon=True).start()

    def _done(self, message, tone="bad"):
        if self._win is not None:
            self._win.message(message, tone)
        self._poller.refresh()

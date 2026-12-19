"""气泡通知（freedesktop 通知规范）。锁屏时的脱敏在 model.notification 里完成，这里只负责发送。"""

from gi.repository import Gio, GLib

_NAME = "org.freedesktop.Notifications"
_PATH = "/org/freedesktop/Notifications"


class Notifier:
    def __init__(self, on_action):
        """on_action(键, 参数)：用户点了气泡。只用来打开详情，气泡里不直接放行（ADR 0006）。"""
        self._on_action = on_action
        self._actions = {}
        self._locked_id = 0  # 锁屏通用提示的通知编号；后来的替换它
        self._bus = None
        try:
            self._bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            self._bus.signal_subscribe(_NAME, _NAME, "ActionInvoked", _PATH, None, Gio.DBusSignalFlags.NONE, self._invoked)
            self._bus.signal_subscribe(_NAME, _NAME, "NotificationClosed", _PATH, None, Gio.DBusSignalFlags.NONE, self._closed)
        except GLib.Error:
            self._bus = None

    def show(self, note, locked=False):
        """note 是 model.notification 的返回值。发送失败不抛错：通知只是提醒，状态以管理窗为准。

        locked：锁屏时的通用提示。后来的替换先前那一条（replaces_id），锁屏上始终只有一条，不暴露数量。
        """
        if self._bus is None or note is None:
            return False
        replaces = self._locked_id if locked else 0
        actions = ["default", "查看详情"] if note.get("action") else []
        hints = {"urgency": GLib.Variant("y", 2 if note.get("urgent") else 1), "desktop-entry": GLib.Variant("s", "qiao-tray")}
        try:
            r = self._bus.call_sync(_NAME, _PATH, _NAME, "Notify",
                                    GLib.Variant("(susssasa{sv}i)", ("qiao", replaces, "network-vpn-symbolic", note["title"], note["body"], actions, hints, -1)),
                                    GLib.VariantType.new("(u)"), Gio.DBusCallFlags.NONE, 2000, None)
        except GLib.Error:
            return False
        nid = r.unpack()[0]
        if locked:
            self._locked_id = nid
        if note.get("action"):
            self._actions[nid] = note["action"]
        return True

    def _invoked(self, _bus, _sender, _path, _iface, _signal, params):
        nid, _key = params.unpack()
        action = self._actions.pop(nid, None)
        if action:
            self._on_action(*action)

    def _closed(self, _bus, _sender, _path, _iface, _signal, params):
        nid = params.unpack()[0]
        self._actions.pop(nid, None)
        if nid == self._locked_id:
            self._locked_id = 0

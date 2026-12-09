"""屏幕是否锁定（OPS-04、T21）。

判断不了时按“已锁定”处理：宁可少显示，不在锁屏上露出对方、端口等细节。
"""

from gi.repository import Gio, GLib


def _call(bus_type, name, path, iface, method, args, reply):
    try:
        bus = Gio.bus_get_sync(bus_type, None)
        return bus.call_sync(name, path, iface, method, args, GLib.VariantType.new(reply), Gio.DBusCallFlags.NO_AUTO_START, 800, None)
    except GLib.Error:
        return None


def _logind():
    """logind 记录的本用户图形会话的 LockedHint。托盘作为用户服务运行，不在会话的 cgroup 里，所以经 user/self 找会话。"""
    props = "org.freedesktop.DBus.Properties"
    r = _call(Gio.BusType.SYSTEM, "org.freedesktop.login1", "/org/freedesktop/login1/user/self", props, "Get",
              GLib.Variant("(ss)", ("org.freedesktop.login1.User", "Display")), "(v)")
    if r is None:
        return None
    try:
        _, path = r.unpack()[0]
    except (TypeError, ValueError):
        return None
    if not path or path == "/":
        return None
    r = _call(Gio.BusType.SYSTEM, "org.freedesktop.login1", path, props, "Get",
              GLib.Variant("(ss)", ("org.freedesktop.login1.Session", "LockedHint")), "(v)")
    return None if r is None else bool(r.unpack()[0])


def _screensaver():
    for name, path in (("org.gnome.ScreenSaver", "/org/gnome/ScreenSaver"), ("org.freedesktop.ScreenSaver", "/org/freedesktop/ScreenSaver")):
        r = _call(Gio.BusType.SESSION, name, path, name, "GetActive", None, "(b)")
        if r is not None:
            return bool(r.unpack()[0])
    return None


def is_locked():
    """任一来源说锁定就是锁定；都答“未锁定”才算未锁定；都问不到按锁定处理。"""
    answers = [a for a in (_logind(), _screensaver()) if a is not None]
    if not answers:
        return True
    return any(answers)

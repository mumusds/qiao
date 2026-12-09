"""托盘图标：StatusNotifierItem 规范，菜单走 com.canonical.dbusmenu。

没有托盘宿主（未装或未启用 AppIndicator 类扩展）时 available 为假，由应用菜单打开同一个管理窗。
"""

import os

from gi.repository import Gio, GLib

from . import model

_WATCHER = "org.kde.StatusNotifierWatcher"
_ITEM_PATH = "/StatusNotifierItem"
_MENU_PATH = "/MenuBar"

_ITEM_XML = """<node><interface name="org.kde.StatusNotifierItem">
<property name="Category" type="s" access="read"/><property name="Id" type="s" access="read"/>
<property name="Title" type="s" access="read"/><property name="Status" type="s" access="read"/>
<property name="IconName" type="s" access="read"/><property name="IconThemePath" type="s" access="read"/>
<property name="AttentionIconName" type="s" access="read"/><property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
<property name="ItemIsMenu" type="b" access="read"/><property name="Menu" type="o" access="read"/>
<method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
<method name="SecondaryActivate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
<method name="ContextMenu"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
<method name="Scroll"><arg type="i" direction="in"/><arg type="s" direction="in"/></method>
<signal name="NewIcon"/><signal name="NewAttentionIcon"/><signal name="NewToolTip"/><signal name="NewTitle"/>
<signal name="NewStatus"><arg type="s"/></signal>
</interface></node>"""

_MENU_XML = """<node><interface name="com.canonical.dbusmenu">
<property name="Version" type="u" access="read"/><property name="Status" type="s" access="read"/>
<property name="TextDirection" type="s" access="read"/><property name="IconThemePath" type="as" access="read"/>
<method name="GetLayout"><arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/>
<arg type="u" direction="out"/><arg type="(ia{sv}av)" direction="out"/></method>
<method name="GetGroupProperties"><arg type="ai" direction="in"/><arg type="as" direction="in"/><arg type="a(ia{sv})" direction="out"/></method>
<method name="GetProperty"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
<method name="Event"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="u" direction="in"/></method>
<method name="EventGroup"><arg type="a(isvu)" direction="in"/><arg type="ai" direction="out"/></method>
<method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method>
<method name="AboutToShowGroup"><arg type="ai" direction="in"/><arg type="ai" direction="out"/><arg type="ai" direction="out"/></method>
<signal name="LayoutUpdated"><arg type="u"/><arg type="i"/></signal>
<signal name="ItemsPropertiesUpdated"><arg type="a(ia{sv})"/><arg type="a(ias)"/></signal>
</interface></node>"""

ICON_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icons")


class Tray:
    def __init__(self, on_menu):
        """on_menu(键)：用户点了菜单项或图标（键为 open）。"""
        self._on_menu = on_menu
        self._state, self._tip = model.TRAY_DOWN, "qiao"
        self._items = [("open", "打开管理窗", True)]
        self._revision = 1
        self._bus = None
        self.available = False
        try:
            self._bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        except GLib.Error:
            return
        self._name = "org.kde.StatusNotifierItem-%d-1" % os.getpid()
        item = Gio.DBusNodeInfo.new_for_xml(_ITEM_XML).interfaces[0]
        menu = Gio.DBusNodeInfo.new_for_xml(_MENU_XML).interfaces[0]
        self._ids = []
        try:
            self._ids.append(self._bus.register_object(_ITEM_PATH, item, self._item_call, self._item_get, None))
            self._ids.append(self._bus.register_object(_MENU_PATH, menu, self._menu_call, self._menu_get, None))
        except GLib.Error:
            # 登记不上（总线异常、路径被占）就当没有托盘：应用照常运行，由管理窗承担全部功能。
            self.close()
            return
        self._own = Gio.bus_own_name_on_connection(self._bus, self._name, Gio.BusNameOwnerFlags.NONE, None, None)
        # 宿主随时可能出现或消失（扩展被启用、桌面重启）：每次出现都重新登记。
        self._watch = Gio.bus_watch_name_on_connection(self._bus, _WATCHER, Gio.BusNameWatcherFlags.NONE, self._appeared, self._vanished)

    def close(self):
        """撤下图标与菜单。"""
        if self._bus is None:
            return
        for i in self._ids:
            self._bus.unregister_object(i)
        self._ids = []
        for attr, undo in (("_watch", Gio.bus_unwatch_name), ("_own", Gio.bus_unown_name)):
            if getattr(self, attr, None):
                undo(getattr(self, attr))
                setattr(self, attr, None)
        self._bus = None
        self.available = False

    def _appeared(self, *_):
        try:
            self._bus.call_sync(_WATCHER, "/StatusNotifierWatcher", _WATCHER, "RegisterStatusNotifierItem",
                                GLib.Variant("(s)", (self._name,)), None, Gio.DBusCallFlags.NONE, 2000, None)
            self.available = True
        except GLib.Error:
            self.available = False

    def _vanished(self, *_):
        self.available = False

    def update(self, state, tip, items):
        """换图标、悬停文字与菜单。"""
        changed = (state, tip) != (self._state, self._tip)
        self._state, self._tip = state, tip
        if items != self._items:
            self._items = list(items)
            self._revision += 1
            self._emit(_MENU_PATH, "com.canonical.dbusmenu", "LayoutUpdated", GLib.Variant("(ui)", (self._revision, 0)))
        if changed:
            for sig in ("NewIcon", "NewAttentionIcon", "NewToolTip"):
                self._emit(_ITEM_PATH, "org.kde.StatusNotifierItem", sig, None)
            self._emit(_ITEM_PATH, "org.kde.StatusNotifierItem", "NewStatus", GLib.Variant("(s)", (self._status(),)))

    def _emit(self, path, iface, signal, params):
        if self._bus is None:
            return
        try:
            self._bus.emit_signal(None, path, iface, signal, params)
        except GLib.Error:
            pass

    def _status(self):
        return "NeedsAttention" if self._state == model.TRAY_ATTENTION else "Active"

    def _item_get(self, _conn, _sender, _path, _iface, prop):
        icon = "qiao-tray-" + self._state
        return {
            "Category": GLib.Variant("s", "Communications"),
            "Id": GLib.Variant("s", "qiao-tray"),
            "Title": GLib.Variant("s", "qiao"),
            "Status": GLib.Variant("s", self._status()),
            "IconName": GLib.Variant("s", icon),
            "AttentionIconName": GLib.Variant("s", icon),
            "IconThemePath": GLib.Variant("s", ICON_DIR),
            "ToolTip": GLib.Variant("(sa(iiay)ss)", (icon, [], "qiao", self._tip)),
            "ItemIsMenu": GLib.Variant("b", False),
            "Menu": GLib.Variant("o", _MENU_PATH),
        }.get(prop)

    def _item_call(self, _conn, _sender, _path, _iface, method, _params, invocation):
        if method in ("Activate", "SecondaryActivate"):
            self._on_menu("open")
        invocation.return_value(None)

    # 菜单：根节点 0，条目编号从 1 起，与 self._items 的下标对应。

    def _props(self, i):
        key, text, enabled = self._items[i - 1]
        return {"label": GLib.Variant("s", text), "enabled": GLib.Variant("b", bool(enabled and key)), "visible": GLib.Variant("b", True)}

    def _layout(self):
        children = [GLib.Variant("(ia{sv}av)", (i, self._props(i), [])) for i in range(1, len(self._items) + 1)]
        return (0, {"children-display": GLib.Variant("s", "submenu")}, children)

    def _menu_get(self, _conn, _sender, _path, _iface, prop):
        return {"Version": GLib.Variant("u", 3), "Status": GLib.Variant("s", "normal"), "TextDirection": GLib.Variant("s", "ltr"),
                "IconThemePath": GLib.Variant("as", [])}.get(prop)

    def _click(self, i, event):
        if event == "clicked" and 1 <= i <= len(self._items):
            key, _, enabled = self._items[i - 1]
            if key and enabled:
                self._on_menu(key)

    def _menu_call(self, _conn, _sender, _path, _iface, method, params, invocation):
        args = params.unpack()
        if method == "GetLayout":
            invocation.return_value(GLib.Variant("(u(ia{sv}av))", (self._revision, self._layout())))
        elif method == "GetGroupProperties":
            ids = args[0] or range(1, len(self._items) + 1)
            out = [(i, self._props(i)) for i in ids if 1 <= i <= len(self._items)]
            invocation.return_value(GLib.Variant("(a(ia{sv}))", (out,)))
        elif method == "GetProperty":
            i, name = args
            v = self._props(i).get(name) if 1 <= i <= len(self._items) else None
            invocation.return_value(GLib.Variant("(v)", (v or GLib.Variant("s", ""),)))
        elif method == "Event":
            self._click(args[0], args[1])
            invocation.return_value(None)
        elif method == "EventGroup":
            for i, event, _data, _ts in args[0]:
                self._click(i, event)
            invocation.return_value(GLib.Variant("(ai)", ([],)))
        elif method == "AboutToShow":
            invocation.return_value(GLib.Variant("(b)", (False,)))
        elif method == "AboutToShowGroup":
            invocation.return_value(GLib.Variant("(aiai)", ([], [])))
        else:
            invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", method)

"""实验用的桌面通知服务：在会话总线上占用 org.freedesktop.Notifications，把收到的每条通知（标题、正文）
追加写进文件，作为托盘确实发出了通知的旁证。只用于 test/integration，不进发行包。

用法：python3 -I notifyd.py 输出文件（在 dbus-run-session 里运行；占到名字后在输出文件里写一行 READY）
"""

import sys

from gi.repository import Gio, GLib

XML = """<node><interface name="org.freedesktop.Notifications">
<method name="Notify"><arg type="s" direction="in"/><arg type="u" direction="in"/><arg type="s" direction="in"/>
<arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="as" direction="in"/><arg type="a{sv}" direction="in"/>
<arg type="i" direction="in"/><arg type="u" direction="out"/></method>
<method name="CloseNotification"><arg type="u" direction="in"/></method>
<method name="GetCapabilities"><arg type="as" direction="out"/></method>
<method name="GetServerInformation"><arg type="s" direction="out"/><arg type="s" direction="out"/>
<arg type="s" direction="out"/><arg type="s" direction="out"/></method>
<signal name="NotificationClosed"><arg type="u"/><arg type="u"/></signal>
<signal name="ActionInvoked"><arg type="u"/><arg type="s"/></signal>
</interface></node>"""


def main():
    out = sys.argv[1]
    counter = [0]

    def write(line):
        with open(out, "a") as f:
            f.write(line + "\n")

    def on_call(_conn, _sender, _path, _iface, method, params, inv):
        if method == "Notify":
            _app, _rid, _icon, title, body, _actions, _hints, _timeout = params.unpack()
            counter[0] += 1
            write(f"{title}\t{body}")
            inv.return_value(GLib.Variant("(u)", (counter[0],)))
        elif method == "GetCapabilities":
            inv.return_value(GLib.Variant("(as)", (["body", "actions"],)))
        elif method == "GetServerInformation":
            inv.return_value(GLib.Variant("(ssss)", ("lab-notifyd", "qiao", "1", "1.2")))
        else:
            inv.return_value(None)

    node = Gio.DBusNodeInfo.new_for_xml(XML)
    loop = GLib.MainLoop()

    def on_bus(conn, _name):
        conn.register_object("/org/freedesktop/Notifications", node.interfaces[0], on_call, None, None)

    Gio.bus_own_name(Gio.BusType.SESSION, "org.freedesktop.Notifications", Gio.BusNameOwnerFlags.NONE,
                     on_bus, lambda *_: write("READY"), lambda *_: loop.quit())
    loop.run()


if __name__ == "__main__":
    main()

"""托盘空闲内存与管理窗打开时间（M3-A 第十四批）。

用法：dbus-run-session -- xvfb-run -a -s "-screen 0 1280x800x24" python3.12 measure.py <含 qiao_tray 的目录> <标签> [次数]

- 假的本机服务：desktop/qiao_tray/tests/test_ipc 里的那个（示例数据）。
- 假的托盘宿主：在会话总线上登记 org.kde.StatusNotifierWatcher，托盘就只留图标、不自己开窗（和有宿主的桌面一样）。
- 打开管理窗：像宿主那样经 com.canonical.dbusmenu 点“打开管理窗”；从发出点击到虚拟显示上出现一个可见的、标题为 qiao 的顶层窗口，用 Xlib 轮询。
- 内存：/proc/<pid>/status 的 VmRSS；托盘进程与（拆分之后的）管理窗进程分开记。
"""

import ctypes
import os
import subprocess
import sys
import threading
import time

from gi.repository import Gio, GLib

REPO = os.environ.get("QIAO_DESKTOP", "/home/user/qiao/desktop")  # 取假的本机服务用
sys.path.insert(0, REPO)
from qiao_tray.tests import test_ipc  # noqa: E402

pkg, tag = sys.argv[1], sys.argv[2]
rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 2
tmp = "/tmp/qiao-traymeasure-%d" % os.getpid()
os.makedirs(tmp, exist_ok=True)
sock = os.path.join(tmp, "qiaod.sock")
srv = test_ipc._Server(sock, test_ipc._Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()

# ---- 假的托盘宿主 ----
WATCHER_XML = """<node><interface name="org.kde.StatusNotifierWatcher">
<method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
<property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
</interface></node>"""
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
items = []


def _call(conn, sender, path, iface, method, params, inv):
    items.append((sender, params.unpack()[0]))
    inv.return_value(None)


bus.register_object("/StatusNotifierWatcher", Gio.DBusNodeInfo.new_for_xml(WATCHER_XML).interfaces[0], _call, lambda *a: GLib.Variant("b", True), None)
Gio.bus_own_name_on_connection(bus, "org.kde.StatusNotifierWatcher", Gio.BusNameOwnerFlags.NONE, None, None)


def pump(ms):
    loop = GLib.MainLoop()
    GLib.timeout_add(ms, loop.quit)
    loop.run()


# ---- Xlib：找可见的 qiao 顶层窗口 ----
X = ctypes.cdll.LoadLibrary("libX11.so.6")
X.XOpenDisplay.restype = ctypes.c_void_p
X.XOpenDisplay.argtypes = [ctypes.c_char_p]
X.XDefaultRootWindow.restype = ctypes.c_ulong
X.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
X.XQueryTree.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.POINTER(ctypes.c_ulong)), ctypes.POINTER(ctypes.c_uint)]
X.XFetchName.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_char_p)]
X.XFree.argtypes = [ctypes.c_void_p]
X.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]


class Attrs(ctypes.Structure):
    _fields_ = [("x", ctypes.c_int), ("y", ctypes.c_int), ("width", ctypes.c_int), ("height", ctypes.c_int), ("border_width", ctypes.c_int),
                ("depth", ctypes.c_int), ("visual", ctypes.c_void_p), ("root", ctypes.c_ulong), ("class_", ctypes.c_int), ("bit_gravity", ctypes.c_int),
                ("win_gravity", ctypes.c_int), ("backing_store", ctypes.c_int), ("backing_planes", ctypes.c_ulong), ("backing_pixel", ctypes.c_ulong),
                ("save_under", ctypes.c_int), ("colormap", ctypes.c_ulong), ("map_installed", ctypes.c_int), ("map_state", ctypes.c_int),
                ("all_event_masks", ctypes.c_long), ("your_event_mask", ctypes.c_long), ("do_not_propagate_mask", ctypes.c_long),
                ("override_redirect", ctypes.c_int), ("screen", ctypes.c_void_p)]


X.XGetWindowAttributes.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(Attrs)]
dpy = X.XOpenDisplay(None)
root = X.XDefaultRootWindow(dpy)


def qiao_visible():
    r, p, n = ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_uint()
    kids = ctypes.POINTER(ctypes.c_ulong)()
    X.XSync(dpy, 0)
    if not X.XQueryTree(dpy, root, ctypes.byref(r), ctypes.byref(p), ctypes.byref(kids), ctypes.byref(n)):
        return False
    found = False
    for i in range(n.value):
        w = kids[i]
        a = Attrs()
        if not X.XGetWindowAttributes(dpy, w, ctypes.byref(a)) or a.map_state != 2 or a.width < 200:
            continue
        name = ctypes.c_char_p()
        if X.XFetchName(dpy, w, ctypes.byref(name)) and name.value == b"qiao":
            found = True
        if name:
            X.XFree(name)
    if kids:
        X.XFree(kids)
    return found


def rss(pid):
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("VmRSS"):
                    return int(line.split()[1]) / 1024
    except OSError:
        pass
    return None


def gtk_loaded(pid):
    try:
        with open("/proc/%d/maps" % pid) as f:
            return "libgtk-4" in f.read()
    except OSError:
        return None


def window_pids():
    out = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                with open("/proc/%s/cmdline" % p, "rb") as f:
                    if b"--window-only" in f.read().split(b"\0"):
                        out.append(int(p))
            except OSError:
                pass
    return out


def click_open(item_name):
    bus.call_sync(item_name, "/MenuBar", "com.canonical.dbusmenu", "Event", GLib.Variant("(isvu)", (2, "clicked", GLib.Variant("s", ""), 0)), None, Gio.DBusCallFlags.NONE, 2000, None)


def wait_visible(want, limit=10.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < limit:
        if qiao_visible() == want:
            return time.monotonic() - t0
        time.sleep(0.005)
    return None


code = "import sys; sys.path.insert(0, %r); from qiao_tray.__main__ import main; sys.exit(main())" % pkg
for n in range(rounds):
    items.clear()
    t = subprocess.Popen([sys.executable, "-I", "-c", code, "--socket", sock], env=dict(os.environ, GSK_RENDERER="cairo", GTK_A11Y="none"))
    for _ in range(100):
        pump(50)
        if items:
            break
    pump(5000)  # 稳定下来：轮询到状态、图标更新
    idle = rss(t.pid)
    shown_early = qiao_visible()
    t0 = time.monotonic()
    click_open(items[0][0])
    dt = None
    while time.monotonic() - t0 < 10:
        pump(5)
        if qiao_visible():
            dt = time.monotonic() - t0
            break
    pump(1500)
    wp = window_pids()
    print("%s 第%d遍：托盘空闲 %.1f MiB（载入 GTK：%s）；空闲时已有窗口：%s；点“打开管理窗”到窗口可见 %s 毫秒；窗口开着时托盘 %.1f MiB%s"
          % (tag, n + 1, idle, gtk_loaded(t.pid), shown_early, "%.0f" % (dt * 1000) if dt is not None else "超时", rss(t.pid),
             "，管理窗进程 %s MiB（载入 GTK：%s）" % (" ".join("%.1f" % (rss(p) or 0) for p in wp), " ".join(str(gtk_loaded(p)) for p in wp)) if wp else "，没有单独的管理窗进程"))
    if wp:
        # 关窗（经管理窗进程的 quit 动作，等同关掉最后一个窗口）后再开一次：又是新起一个进程。
        Gio.DBusActionGroup.get(bus, "io.qiao.Tray.Window", "/io/qiao/Tray/Window").activate_action("quit", None)
        pump(200)
        for _ in range(100):
            pump(50)
            if not window_pids() and not qiao_visible():
                break
        after = rss(t.pid)
        t0 = time.monotonic()
        click_open(items[0][0])
        dt2 = None
        while time.monotonic() - t0 < 10:
            pump(5)
            if qiao_visible():
                dt2 = time.monotonic() - t0
                break
        print("%s 第%d遍：关窗后管理窗进程退出、托盘 %.1f MiB；再开一次到窗口可见 %s 毫秒" % (tag, n + 1, after, "%.0f" % (dt2 * 1000) if dt2 is not None else "超时"))
        Gio.DBusActionGroup.get(bus, "io.qiao.Tray.Window", "/io/qiao/Tray/Window").activate_action("quit", None)
        pump(500)
    t.terminate()
    t.wait(5)
    for p in window_pids():
        os.kill(p, 9)
    pump(500)
srv.shutdown()
srv.server_close()
os.unlink(sock)
os.rmdir(tmp)

"""界面冒烟：在虚拟显示里真的建出管理窗、卡片、申请窗口，渲染成 PNG；经会话总线读回托盘图标与菜单。

需要 GTK 4 与一个显示（xvfb 即可）。不代替真实桌面上的验证：托盘宿主、气泡、锁屏行为待内网真机验证。
用法：dbus-run-session -- xvfb-run -a python3 -m qiao_tray.tests.gui_smoke 输出目录
"""

import os
import sys
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk  # noqa: E402

from qiao_tray import model, notify, session, tray, window  # noqa: E402
from qiao_tray.tests import fixture  # noqa: E402

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
failed = []


def check(name, cond):
    print(("  通过  " if cond else "  未通过  ") + name)
    if not cond:
        failed.append(name)


def pump(ms=400):
    loop = GLib.MainLoop()
    GLib.timeout_add(ms, loop.quit)
    loop.run()


def shot(win, name):
    win.present()
    pump()
    w, h = win.get_width(), win.get_height()
    snap = Gtk.Snapshot()
    Gtk.WidgetPaintable.new(win).snapshot(snap, w, h)
    node = snap.to_node()
    ok = node is not None and win.get_renderer().render_texture(node, None).save_to_png(os.path.join(out, name + ".png"))
    check("渲染 %s（%dx%d）" % (name, w, h), bool(ok) and w > 100 and h > 100)


def texts(widget, acc=None):
    acc = [] if acc is None else acc
    if isinstance(widget, Gtk.Label):
        acc.append(widget.get_label())
    if isinstance(widget, Gtk.Button) and widget.get_label():
        acc.append(widget.get_label())
    child = widget.get_first_child()
    while child is not None:
        texts(child, acc)
        child = child.get_next_sibling()
    return acc


def buttons(widget, acc=None):
    acc = [] if acc is None else acc
    if isinstance(widget, Gtk.Button) and not isinstance(widget, Gtk.ToggleButton) and widget.get_label():
        acc.append(widget)
    child = widget.get_first_child()
    while child is not None:
        buttons(child, acc)
        child = child.get_next_sibling()
    return acc


def toggles_of(widget, acc=None):
    acc = [] if acc is None else acc
    if isinstance(widget, Gtk.ToggleButton):
        acc.append(widget)
    child = widget.get_first_child()
    while child is not None:
        toggles_of(child, acc)
        child = child.get_next_sibling()
    return acc


def call(bus, path, iface, method, args):
    """向本进程登记的对象发一次总线调用。对象由主循环应答，所以不能用同步调用。"""
    res, loop = [], GLib.MainLoop()

    def done(b, r):
        try:
            res.append(b.call_finish(r).unpack())
        except GLib.Error as e:
            res.append(e)
        loop.quit()
    bus.call(bus.get_unique_name(), path, iface, method, args, None, Gio.DBusCallFlags.NONE, 2000, None, done)
    loop.run()
    if isinstance(res[0], GLib.Error):
        raise res[0]
    return res[0]


def run(app):
    try:
        body(app)
    except Exception as e:  # 出错也要退出主循环，别把测试挂住
        import traceback
        traceback.print_exc()
        failed.append("异常：%r" % e)
    app.quit()


def body(app):
    window.load_css()
    st = fixture.status()
    actions = []
    opened = []
    win = window.MainWindow(app, lambda k, r: actions.append((k, r["request_id"])), lambda dev=None: actions.append(("request", dev or "")), lambda: actions.append(("refresh", "")), opened.append)
    win.update(st)
    check("打开管理窗先看到组网里的电脑", win.view == "devices")
    win.show_view("grants")
    shot(win, "tray-window")
    t = " ".join(texts(win))
    check("管理窗两栏、筛选计数与来源标签都在", all(s in t for s in ("我访问别人", "别人访问我", "待处理 2", "已允许 1", "对端签名", "本机观察", "本机已生效", "签名器签署")))
    check("管理窗不出现“离线”，也没有直接批准的按钮", "离线" not in t and not any(b.get_label().startswith("允许") or b.get_label() == "批准" for b in buttons(win)))
    for b in buttons(win):
        if b.get_label() == "查看并处理":
            b.emit("clicked")
    check("点“查看并处理”只是打开卡片", actions == [("review", "req-5a1f")])
    check("每一行都有“详情”或“查看并处理”", sum(1 for b in buttons(win) if b.get_label() in ("详情", "查看并处理")) == 6)

    # 设备页：本机指纹完整可复制；每台设备的路径与在线状态各带来源。
    win.show_view("devices")
    shot(win, "tray-devices")
    t = " ".join(texts(win))
    check("设备页：本机身份指纹完整显示", fixture.FP_B in t and "身份指纹" in t and "证书指纹" in t)
    check("设备页：路径（本机观察）与在线状态（网关上报）分开标注", all(x in t for x in ("直连", "经自有网关中继", "本机观察", "近期在线", "网关上报", "状态未知")) and "离线" not in t)
    check("设备页：仅在成员目录里的设备写明不能申请", "不能申请" in t and fixture.FP_C in t)
    check("设备页：每台电脑列出已获得的授权端口", all(x in t for x in ("我可访问", "tcp/8080 · 剩", "可访问我", "tcp/443 · 永久，可随时撤回", "udp/5353 · 待本机处理")))
    apply = [b for b in buttons(win._devices) if b.get_label() == "申请访问"]
    check("设备页：有规则的电脑各有一个“申请访问”，仅目录的没有", len(apply) == 2)
    apply[1].emit("clicked")
    check("点“申请访问”带出这台电脑", actions[-1] == ("request", "dev-c"))
    pre = window.RequestWindow(win, st, lambda op: None, "dev-c")
    check("申请窗预选了这台电脑，时长默认永久", pre._peers[pre._peer.get_selected()]["device_id"] == "dev-c" and model.DURATIONS[pre._dur.get_selected()][0] == "permanent")
    labels = [b.get_label() for b in buttons(pre)]
    check("申请窗按钮靠右，主操作在最右", labels[-3:] == ["取消", "存为草稿", "发出申请"])
    pre.close()

    # 事件页：收件箱；未处理的申请可从这里打开。
    now = st["updated_at"]
    win.set_events(model.merge_events([], [
        {"id": 1, "seq": 3, "kind": "request_new", "subject": "req-5a1f", "created": now - 60, "updated": now - 60, "count": 1},
        {"id": 3, "seq": 5, "kind": "path_down", "subject": "dev-c", "detail": "到对端的数据路径持续不通", "created": now - 500, "updated": now - 400, "count": 3, "resolved": now - 100},
        {"id": 4, "seq": 6, "kind": "apply_failed", "subject": "req-9d02", "detail": "规则未能下发", "created": now - 30, "updated": now - 30, "count": 1},
        {"id": 5, "seq": 7, "kind": "ipc_denied", "detail": "账户 1001 试图批准申请，已拒绝", "created": now - 20, "updated": now - 20, "count": 2}]))
    win.show_view("events")
    shot(win, "tray-events")
    t = " ".join(texts(win))
    check("事件页：列出申请、未生效、断线、越权四类，并标明状态", all(x in t for x in ("新的访问申请", "规则未生效", "持续断线", "越权尝试", "已恢复", "仍在发生", "本机记录")))
    check("事件页签上显示未处理条数", win._tabs["events"].get_label() == "事件 · 2")
    for b in buttons(win._inbox):
        if b.get_label() == "查看并处理":
            b.emit("clicked")
    check("事件页：从事件打开对应的申请", opened == ["req-5a1f"])

    # 提示条：成功与失败外观不同；Esc、Ctrl+F、Ctrl+数字。
    win.message("已阻断：本机不再放行这条访问。", "ok")
    check("成功提示显示在窗口内", win._banner.get_visible() and win._banner.has_css_class("ok"))
    win._key(Gdk.KEY_Escape, False)
    check("Esc 关掉提示条", not win._banner.get_visible())
    win._key(Gdk.KEY_2, True)
    check("Ctrl+2 到访问页", win.view == "grants")
    win._search.set_text("构建机")
    pump(50)
    check("查找只留下匹配的行", "req-80c3" not in " ".join(texts(win)) and "构建机 02" in " ".join(texts(win)))
    win._key(Gdk.KEY_Escape, False)
    check("Esc 清空查找", win._search.get_text() == "")
    win._key(Gdk.KEY_n, True)
    win._key(Gdk.KEY_F5, False)
    check("Ctrl+N 申请访问、F5 刷新", actions[-2:] == [("request", ""), ("refresh", "")])

    asked = []
    title, text, act = model.confirm_text("cancel", st["outbound"][0])
    ask = window.ConfirmWindow(win, title, text, act, lambda: asked.append(1))
    shot(ask, "tray-confirm")
    check("确认框默认焦点在“取消”", ask.get_focus() is not None and ask.get_focus().get_label() == "取消")
    for b in buttons(ask):
        if b.get_label() == "不再需要":
            b.emit("clicked")
    pump(50)
    check("确认后才执行", asked == [1])

    picked = []
    short_row = dict(st["inbound"][1], not_after=int(time.time()) + 5 * 3600)
    sw = window.ShortenWindow(win, short_row, picked.append)
    shot(sw, "tray-shorten")
    t = " ".join(texts(sw))
    check("缩短窗：写明现在的截止与后果，默认焦点在“取消”", "剩 " in t and "对方重新申请" in t
          and sw.get_focus() is not None and sw.get_focus().get_label() == "取消")
    toggles = {b.get_label(): b for b in toggles_of(sw)}
    check("缩短窗：只有比现在更早的选项可选", toggles["1 小时"].get_sensitive() and not toggles["8 小时"].get_sensitive()
          and not toggles["24 小时"].get_sensitive() and "永久" not in toggles)
    check("缩短窗按钮靠右：取消、缩短", [b.get_label() for b in buttons(sw)][-2:] == ["取消", "缩短为 1 小时"])
    for b in buttons(sw):
        if b.get_label() == "缩短为 1 小时":
            b.emit("clicked")
    pump(50)
    check("缩短交出所选时长", picked == ["1h"] and model.shorten_op(short_row, picked[0])["seconds"] == 3600)

    detail = window.CardWindow(win, st, st["outbound"][0], lambda *a: actions.append(("decide", "")))
    shot(detail, "tray-detail")
    check("详情卡只读：没有允许与拒绝", detail.get_title() == "访问详情" and not any(b.get_label().startswith("允许") or b.get_label() == "拒绝" for b in buttons(detail)))
    detail.close()

    empty_st = fixture.status()
    empty_st["outbound"], empty_st["inbound"], empty_st["pending_in"] = [], [], 0
    win.update(empty_st)
    shot(win, "tray-window-empty")
    t = " ".join(texts(win))
    check("空状态说明下一步", "申请访问…" in t and "Ctrl+N" in t and "同意之前本机不放行" in t)
    win.update(st)

    decided = []
    card = window.CardWindow(win, st, st["inbound"][0], lambda *a: decided.append(a))
    shot(card, "tray-card")
    t = " ".join(texts(card)).replace("\n", "")
    check("卡片显示双方完整指纹、范围与时长说明", fixture.FP_A in t and fixture.FP_B in t and "udp/5353" in t and "对方申请 8 小时" in t)
    check("卡片默认按对方申请的时长", any(b.get_label() == "允许 8 小时" for b in buttons(card)))
    check("卡片按钮靠右：稍后、拒绝、允许", [b.get_label() for b in buttons(card)][-3:] == ["稍后", "拒绝", "允许 8 小时"])
    for b in buttons(card):
        if b.get_label() == "允许 8 小时":
            b.emit("clicked")
    pump(100)
    check("批准带出卡片上那一份申请", len(decided) == 1 and decided[0][0] == "approve" and decided[0][2] == "8h"
          and model.approve_op(decided[0][1], decided[0][2])["expect_digest"] == fixture.DIGEST)

    ro = fixture.status(caller="read")
    win.update(ro)
    card = window.CardWindow(win, ro, ro["inbound"][0], lambda *a: decided.append(a))
    shot(card, "tray-card-readonly")
    check("只读账户：卡片可看，允许与拒绝不可点", all(not b.get_sensitive() for b in buttons(card) if b.get_label() in ("允许 8 小时", "拒绝")))
    check("只读账户：管理窗的操作按钮不可点", all(not b.get_sensitive() for b in buttons(win) if b.get_label() in ("立即阻断", "撤回申请", "申请访问…")))
    card.close()

    win.update(st)
    sent = []
    req = window.RequestWindow(win, st, sent.append)
    shot(req, "tray-request")
    check("申请窗口只列与本机有规则的设备", len(req._peers) == 2 and all(p["related"] for p in req._peers))
    req._port.set_text("99999")
    req._submit(False)
    check("端口不合法：不发出，窗口内提示", sent == [] and "端口" in req._err.get_label())
    req._port.set_text("22")
    req._submit(False)
    check("合法申请交给本机接口，默认永久", sent == [{"kind": "request", "peer": "dev-a", "proto": "tcp", "port": 22, "seconds": 0}])
    # 重复申请（UX-03）：已有有效授权的同一端口，不发出，管理窗定位并高亮原来那条。
    win.out._buttons["pending"].set_active(True)
    located = []
    dup = window.RequestWindow(win, st, lambda op: (located.append(model.duplicate_of(st, op)), win.locate("outbound", located[-1])))
    dup._port.set_text("8080")
    dup._submit(False)
    win.message(model.DUP_TEXT, "warn")
    pump()
    hit, r = [], win.out._list.get_first_child()
    while r is not None:
        if r.has_css_class("located"):
            hit.append(r)
        r = r.get_next_sibling()
    shot(win, "tray-located")
    check("重复申请：不发出，定位到原来那条并高亮，筛选回到“全部”", located == ["req-71aa"] and len(hit) == 1 and win.out.filter == "all"
          and "tcp/8080" in " ".join(texts(hit[0])) and win._banner.get_label() == model.DUP_TEXT)
    req3 = window.RequestWindow(win, st, sent.append)
    req3._port.set_text("8080")
    req3._note.set_text("部署新版本")
    req3._submit(False)
    check("申请说明随申请发出", sent[-1].get("note") == "部署新版本")
    # 对方的动态码（勘误 D4）：可选，输入不回显；格式不对不发出；存草稿时不带。
    req4 = window.RequestWindow(win, st, sent.append)
    shot(req4, "tray-request-otp")
    check("申请窗有“对方的动态码”，输入不回显", "对方的动态码（可选）" in " ".join(texts(req4)) and not req4._otp.get_visibility())
    n = len(sent)
    req4._port.set_text("8080")
    req4._otp.set_text("12345")
    req4._submit(False)
    check("动态码位数不对：不发出，窗口内提示", len(sent) == n and "6 位数字" in req4._err.get_label())
    req4._otp.set_text("123456")
    req4._submit(False)
    check("动态码随申请交给本机接口", sent[-1].get("otp") == "123456" and sent[-1]["port"] == 8080)
    req5 = window.RequestWindow(win, st, sent.append)
    req5._port.set_text("8080")
    req5._otp.set_text("123456")
    req5._submit(True)
    check("存为草稿不带动态码", sent[-1]["kind"] == "draft" and "otp" not in sent[-1])
    noted = window.CardWindow(win, st, dict(st["inbound"][0], note="部署新版本，用一小时"), lambda *a: None)
    shot(noted, "tray-card-note")
    t = " ".join(texts(noted))
    check("卡片显示对方写的说明并注明只供参考", "部署新版本，用一小时" in t and "只供参考" in t)
    noted.close()
    # 全部端口（ADR 0016）：默认不勾；勾上后端口框停用并出现警示说明，发出的是 any/0。
    req2 = window.RequestWindow(win, st, sent.append)
    check("“全部端口”默认不勾，端口框可用", not req2._all.get_active() and req2._port.get_sensitive() and req2._all_note.get_label() == "")
    req2._all.set_active(True)
    pump()
    shot(req2, "tray-request-all")
    check("勾上全部端口：端口与协议停用，并写明后果", not req2._port.get_sensitive() and not req2._proto.get_sensitive() and "全部 TCP 与 UDP 端口" in req2._all_note.get_label())
    check("勾上全部端口：动态码框停用", not req2._otp.get_sensitive())
    req2._otp.set_text("123456")
    req2._submit(False)
    check("全部端口的申请发出 any/0", sent[-1] == {"kind": "request", "peer": "dev-a", "proto": "any", "port": 0, "seconds": 0})
    # 可点选的端口（ADR 0015 修订）：状态里有中央规则时，点名的端口列成按钮；没有“任意端口”的规则时不能手填别的端口。
    rule = lambda rid, src, dst, proto, port, mx=0: {"rule_id": rid, "grant_generation": 1, "src": src, "dst": dst, "proto": proto, "port": port, "max_seconds": mx}  # noqa: E731
    st_rules = dict(st, central_rules=[rule("r1", "dev-b", "dev-a", "tcp", 22, 8 * 3600), rule("r2", "*", "dev-a", "tcp", 8080),
                                       rule("r3", "dev-b", "dev-a", "udp", 53), rule("r5", "dev-b", "dev-c", "tcp", 0, 3600)])
    pick = window.RequestWindow(win, st_rules, sent.append)
    pump()
    shot(pick, "tray-request-ports")
    labels = [b.get_label() for _c, b in pick._chip_buttons]
    check("申请窗列出中央规则点名的端口，带上限或现有记录的阶段", labels == ["SSH · tcp/22 · 已送达 · 待对端批准", "HTTP · tcp/8080 · ✓ 已允许", "udp/53 · 可永久"]
          and pick._chips.get_visible())
    check("没有“全部端口”的规则：复选框停用；没有任意端口的规则：写明只能选列出的端口", not pick._all.get_sensitive() and "只允许上面列出的端口" in pick._free_note.get_label())
    pick._chip_buttons[2][1].emit("clicked")
    pump(100)
    check("点一下端口按钮：协议与端口填好", ["tcp", "udp"][pick._proto.get_selected()] == "udp" and pick._port.get_text() == "53")
    pick._port.set_text("54")
    n = len(sent)
    pick._submit(False)
    check("中央规则没有的端口：不发出，窗口内说明原因", len(sent) == n and "没有允许" in pick._err.get_label())
    pick._port.set_text("53")
    pick._submit(False)
    check("点选的端口照常发出", sent[-1] == {"kind": "request", "peer": "dev-a", "proto": "udp", "port": 53, "seconds": 0})
    pick2 = window.RequestWindow(win, st_rules, sent.append, "dev-c")
    pump()
    check("换一台设备：按钮随之重建；该协议有任意端口的规则时可以手填并写明上限", pick2._chip_buttons == [] and not pick2._chips.get_visible()
          and pick2._port.get_sensitive() and "tcp 可以填任意端口（单次至多 1 小时）" in pick2._free_note.get_label())
    pick2._port.set_text("12345")
    pick2._submit(False)
    check("手填的端口照常发出", sent[-1] == {"kind": "request", "peer": "dev-c", "proto": "tcp", "port": 12345, "seconds": 0})
    wild = window.RequestWindow(win, dict(st, central_rules=[rule("w", "*", "*", "any", 0)]), sent.append)
    pump()
    check("通配规则：没有按钮，手填与“全部端口”都可用", wild._chip_buttons == [] and wild._all.get_sensitive() and wild._port.get_sensitive())
    wild.close()
    all_row = dict(st["inbound"][0], proto="any", port=0)
    card_all = window.CardWindow(win, st, all_row, lambda *a: None)
    shot(card_all, "tray-card-all")
    check("全部端口的批准卡片写明后果", "全部 TCP 与 UDP 端口" in " ".join(texts(card_all)) and "any/0" not in " ".join(texts(card_all)))
    card_all.close()

    win.update(None, "连不上本机服务 qiaod：服务没有运行时，本机不放行任何访问")
    shot(win, "tray-window-down")
    check("服务未运行：明确提示，不显示旧数据", "不放行" in " ".join(texts(win)) and "req-5a1f" not in " ".join(texts(win)))

    # 托盘：没有宿主时 available 为假；图标与菜单经总线可读。
    clicked = []
    tr = tray.Tray(clicked.append)
    pump(300)
    state, tip = model.tray_state(st)
    tr.update(state, tip, model.menu(st))
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    props = "org.freedesktop.DBus.Properties"
    icon = call(bus, "/StatusNotifierItem", props, "Get", GLib.Variant("(ss)", ("org.kde.StatusNotifierItem", "IconName")))[0]
    stat = call(bus, "/StatusNotifierItem", props, "Get", GLib.Variant("(ss)", ("org.kde.StatusNotifierItem", "Status")))[0]
    check("有待处理时图标与状态切到提醒", icon == "qiao-tray-attention" and stat == "NeedsAttention"
          and os.path.exists(os.path.join(tray.ICON_DIR, icon + ".svg")))
    _rev, layout = call(bus, "/MenuBar", "com.canonical.dbusmenu", "GetLayout", GLib.Variant("(iias)", (0, -1, [])))
    labels = [c[1]["label"] for c in layout[2]]
    check("托盘菜单：%s" % " / ".join(labels), labels[:5] == ["待我处理　1", "打开管理窗", "事件", "申请访问…", "勿扰　关"])
    for i in (2, 6):
        call(bus, "/MenuBar", "com.canonical.dbusmenu", "Event", GLib.Variant("(isvu)", (i, "clicked", GLib.Variant("s", ""), 0)))
    pump(100)
    check("点菜单项回到应用；说明行不可点", clicked == ["open"])
    check("这个环境没有托盘宿主：如实报告不可用", tr.available is False)
    again = tray.Tray(clicked.append)
    check("托盘登记不上（路径已被占用）时不抛错，退回没有托盘", again.available is False and again._bus is None)
    tr.close()
    check("问不到锁屏状态时按已锁定处理", session.is_locked() is True)
    n = notify.Notifier(lambda *a: None)
    check("没有通知服务时发送失败但不抛错", n.show(model.notification({"kind": "request_new", "subject": "req-5a1f"}, st, True)) is False)
    win.close()


app = Gtk.Application(application_id="io.qiao.TraySmoke", flags=Gio.ApplicationFlags.NON_UNIQUE)
app.connect("activate", run)
app.run([])


def _fake_service():
    import tempfile
    import threading

    from qiao_tray.tests import test_ipc

    tmp = tempfile.TemporaryDirectory()
    path = os.path.join(tmp.name, "qiaod.sock")
    srv = test_ipc._Server(path, test_ipc._Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    test_ipc._Handler.seen.clear()
    return tmp, path, srv


def _restart(path):
    import threading

    from qiao_tray.tests import test_ipc

    srv = test_ipc._Server(path, test_ipc._Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _stop(srv, path):
    srv.shutdown()
    srv.server_close()
    if os.path.exists(path):
        os.unlink(path)


def window_procs():
    """本会话里正在运行的管理窗进程（命令行带 --window-only）。"""
    out = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        if b"--window-only" in argv:
            out.append(int(pid))
    return out


def window_app():
    """管理窗进程对着一个假的本机服务跑几秒：第一份状态到了才开窗、执行一次操作、服务消失后的显示、服务回来后自动重连（T21）。"""
    from qiao_tray import winapp
    from qiao_tray.tests import test_ipc

    tmp, path, srv = _fake_service()
    a = winapp.WindowApp(path, flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE | Gio.ApplicationFlags.NON_UNIQUE)
    seen = {}

    def step1():
        seen["window"] = a._win is not None and "推理服务器" in " ".join(texts(a._win))
        seen["events"] = a._win is not None and a._win.view == "events"
        a.show("open:req-gone")
        seen["gone"] = "已经不在了" in a._win._banner.get_label()
        a._decide("approve", a._status["inbound"][0], "1h")
        return False

    def step2():
        ops = [x for x in test_ipc._Handler.seen if isinstance(x, dict)]
        seen["ops"] = ops
        seen["op"] = ops == [{"kind": "approve", "id": "req-5a1f", "seconds": 3600, "expect_revision": 2, "expect_digest": fixture.DIGEST}]
        _stop(srv, path)
        a._poller.refresh()
        return False

    def step3():
        seen["down"] = a._status is None and a._win is not None and "不放行" in " ".join(texts(a._win))
        # 本机服务重启：同一个套接字路径上重新起服务，管理窗不用重开就该重连上。
        seen["srv2"] = _restart(path)
        GLib.timeout_add(300, step4)
        return False

    def step4():
        if a._status is not None and "推理服务器" in " ".join(texts(a._win)):
            seen["back"] = True
            a._win.close()  # 关掉管理窗，进程（这里是应用）随之结束
            return False
        return True  # 轮询线程失败后每 3 秒重试一次；继续等

    GLib.timeout_add(1200, step1)
    GLib.timeout_add(2000, step2)
    GLib.timeout_add(3000, step3)
    GLib.timeout_add(12000, lambda: (a.quit(), False)[1])
    a.run(["qiao-tray", "events"])
    if seen.get("srv2"):
        _stop(seen["srv2"], path)
    check("管理窗进程：状态到了才开窗，开在要求的页面（事件）", seen.get("window") and seen.get("events"))
    check("管理窗进程：要打开的申请已不在时如实提示", seen.get("gone"))
    check("管理窗进程：批准经工作线程发到本机服务，带修订与摘要", seen.get("op"))
    if not seen.get("op"):
        print("    实际发出：%r" % seen.get("ops"))
    check("管理窗进程：服务消失后窗口转为未连接", seen.get("down"))
    check("管理窗进程：服务重启后自动重连，窗口恢复；关窗即退出", seen.get("back"))
    tmp.cleanup()


def tray_app():
    """托盘进程对着假的本机服务：没有托盘宿主时自己起管理窗进程；之后点菜单只让它切页面，不再起第二个；退出托盘一并关掉管理窗。"""
    from qiao_tray import WINDOW_ID
    from qiao_tray import app as tray_app

    tmp, path, srv = _fake_service()
    a = tray_app.App(path, show_window=False, use_tray=True)
    a.set_flags(Gio.ApplicationFlags.NON_UNIQUE)
    seen = {}

    def owned():
        bus = a.get_dbus_connection()
        r = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
                          GLib.Variant("(s)", (WINDOW_ID,)), GLib.VariantType("(b)"), Gio.DBusCallFlags.NONE, 1000, None)
        return r.unpack()[0]

    root = os.geteuid() == 0  # 托盘起的管理窗进程拒绝以 root 运行：以 root 跑本测试时只测托盘自己

    def step1():
        seen["tray"] = a._tray is not None and a._tray._state == model.TRAY_ATTENTION
        if root:
            GLib.timeout_add(100, step3)
        else:
            GLib.timeout_add(200, step2)
        return False

    def step2():
        if not owned():
            return True  # 1.5 秒后发现没有托盘宿主，起管理窗进程；还在起
        seen["spawned"] = len(window_procs())
        a._menu("pending")
        a._menu("events")
        a._menu("open")
        GLib.timeout_add(1500, step3)
        return False

    def step3():
        seen["one"] = len(window_procs())
        _stop(srv, path)
        GLib.timeout_add(4000, step4)
        return False

    def step4():
        seen["down"] = a._status is None and a._tray._state == model.TRAY_DOWN
        a._menu("quit")
        return False

    if root:
        a._fallback_window = lambda: False  # 1.5 秒后的“没有宿主就开窗”在 root 下起不来子进程，不做
    GLib.timeout_add(1200, step1)
    GLib.timeout_add(20000, lambda: (a.quit(), False)[1])
    a.run([])
    gone = False
    for _ in range(50):
        if not window_procs():
            gone = True
            break
        time.sleep(0.1)
    check("托盘进程：启动后轮询到状态，图标随之更新", seen.get("tray"))
    if root:
        print("  跳过  以 root 运行：管理窗进程拒绝以 root 启动，起进程、转交页面、随托盘退出三项不测（firstuse、egress 实验以普通账户覆盖）")
    else:
        check("托盘进程：没有托盘宿主，自己起了管理窗进程（%s 个）" % seen.get("spawned"), seen.get("spawned") == 1)
        check("托盘进程：管理窗开着时再点菜单只切页面，不另起进程（%s 个）" % seen.get("one"), seen.get("one") == 1)
    check("托盘进程：服务消失后图标转为未连接", seen.get("down"))
    if not root:
        check("托盘进程：退出托盘一并关掉管理窗进程", gone)
    for pid in window_procs():
        os.kill(pid, 9)
    tmp.cleanup()


try:
    window_app()
    tray_app()
except Exception as e:  # noqa: BLE001
    import traceback
    traceback.print_exc()
    failed.append("异常：%r" % e)
print("未通过 %d 项" % len(failed) if failed else "全部通过")
sys.exit(1 if failed else 0)

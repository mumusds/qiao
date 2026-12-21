"""管理窗与批准卡片（GTK 4）。布局按设计画布“桌面 · 管理窗”“批准卡片”。

这里只排版与收集操作；显示什么由 model 决定，能不能做由 qiaod 决定。
"""

import os

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402

from . import model  # noqa: E402

_CSS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "style.css")


def load_css():
    display = Gdk.Display.get_default()
    if display is None:
        return
    provider = Gtk.CssProvider()
    provider.load_from_path(_CSS)
    Gtk.StyleContext.add_provider_for_display(display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


def label(text, *classes, wrap=False, selectable=False, xalign=0.0):
    w = Gtk.Label(label=text, xalign=xalign)
    for c in classes:
        w.add_css_class(c)
    if wrap:
        w.set_wrap(True)
        w.set_wrap_mode(2)  # 按字符折行：指纹没有空格
        w.set_max_width_chars(46)
    w.set_selectable(selectable)
    if "chip" in classes or "src" in classes:
        w.set_valign(Gtk.Align.CENTER)
    return w


def box(vertical=False, spacing=8, margin=0, *classes):
    w = Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL, spacing=spacing)
    for side in ("top", "bottom", "start", "end"):
        getattr(w, "set_margin_" + side)(margin)
    for c in classes:
        w.add_css_class(c)
    return w


def on_key(widget, handler):
    """给窗口挂键盘快捷键。handler(keyval, ctrl) 返回 True 表示已处理。"""
    ctl = Gtk.EventControllerKey()
    ctl.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    ctl.connect("key-pressed", lambda _c, keyval, _code, state: bool(handler(keyval, bool(state & Gdk.ModifierType.CONTROL_MASK))))
    widget.add_controller(ctl)


def clear(container):
    # 焦点在要拆掉的部件里（例如可选中的指纹）时先移开：GTK 4 拆掉持有焦点的部件会报
    # gtk_widget_is_ancestor 断言失败，每次刷新一次。
    root = container.get_root()
    focus = root.get_focus() if root is not None else None
    if focus is not None and focus.is_ancestor(container):
        root.set_focus(None)
    while (child := container.get_first_child()) is not None:
        container.remove(child)


def scrolled(child):
    w = Gtk.ScrolledWindow()
    w.set_vexpand(True)
    w.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    w.set_child(child)
    return w


def empty(text):
    w = label(text, "dim", "small", "empty", wrap=True)
    w.set_max_width_chars(40)
    return w


def button(text, handler, *classes):
    b = Gtk.Button(label=text)
    for c in classes:
        b.add_css_class(c)
    b.connect("clicked", lambda _b: handler())
    return b


class Column:
    """两栏中的一栏：标题、筛选、列表。"""

    def __init__(self, title, subtitle, key, on_action):
        self.key, self.filter, self.query = key, "all", ""
        self.located = None  # 定位到的那条（UX-03 重复申请时“直接定位原行”），高亮几秒
        self._located_token = 0
        self._shown = None  # 上一次画出来的内容
        self._on_action = on_action
        self._rows, self._can_operate, self._has_peers = [], False, False
        self.widget = box(True, 0, 0, "panel")
        self.widget.set_hexpand(True)
        head = box(False, 8, 14)
        head.append(label(title, "title"))
        head.append(label(subtitle, "dim", "small"))
        self.widget.append(head)
        self._filters = box(False, 4, 0)
        self._filters.set_margin_start(12)
        self._filters.set_margin_bottom(8)
        self._buttons = {}
        group = None
        for fkey, _ in model.FILTERS:
            b = Gtk.ToggleButton()
            b.add_css_class("flat")
            if group is None:
                group = b
                b.set_active(True)
            else:
                b.set_group(group)
            b.connect("toggled", self._toggled, fkey)
            self._buttons[fkey] = b
            self._filters.append(b)
        self.widget.append(self._filters)
        self._list = Gtk.ListBox()
        self._list.set_selection_mode(Gtk.SelectionMode.NONE)
        scroll = Gtk.ScrolledWindow()
        scroll.set_vexpand(True)
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_child(self._list)
        self.widget.append(scroll)

    def _toggled(self, b, fkey):
        if b.get_active() and fkey != self.filter:
            self.filter = fkey
            self._render()

    def update(self, rows, can_operate, has_peers=False):
        self._rows, self._can_operate, self._has_peers = rows or [], can_operate, has_peers
        # 定时刷新时显示的内容没变就不重建：重建会带走键盘焦点
        shown = (self._rows, can_operate, has_peers, [(model.row_view(r), model.row_actions(r)) for r in self._rows])
        if shown != self._shown:
            self._shown = shown
            self._render()

    def set_query(self, text):
        self.query = text
        self._render()

    def locate(self, request_id):
        """切到“全部”，高亮那一行并把焦点移过去（列表随之滚到它）。8 秒后取消高亮。"""
        self.located = request_id
        self._located_token += 1
        token = self._located_token
        if self.filter != "all":
            self._buttons["all"].set_active(True)
        else:
            self._render()
        row = self._list.get_first_child()
        while row is not None and not row.has_css_class("located"):
            row = row.get_next_sibling()
        if row is not None:
            row.grab_focus()

        def clear():
            if token == self._located_token:
                self.located = None
                self._render()
        GLib.timeout_add(8000, lambda: (clear(), False)[1])

    def _render(self):
        c = model.counts(self._rows)
        for fkey, text in model.FILTERS:
            self._buttons[fkey].set_label("%s %d" % (text, c[fkey]))
        clear(self._list)
        shown = [r for r in model.search(self._rows, self.query) if model.match(self.filter, r)]
        if not shown:
            self._list.append(empty(model.empty_text(self.key, self.filter, self.query, self._has_peers, self._can_operate)))
            return
        for r in shown:
            self._list.append(self._row(r))
            if self.located and r.get("request_id") == self.located:
                self._list.get_last_child().add_css_class("located")

    def _row(self, r):
        v = model.row_view(r)
        outer = box(True, 4, 0)
        top = box(False, 8, 0)
        top.append(label(v["peer"], "title"))
        top.append(label(v["stage"], "chip", v["tone"]))
        outer.append(top)
        outer.append(label(v["scope"], "mono", "dim"))
        line = box(False, 8, 0)
        line.append(label(v["detail"], "small", "dim", wrap=True))
        line.append(label(v["source"], "src"))
        outer.append(line)
        row = box(False, 12, 0)
        outer.set_hexpand(True)
        row.append(outer)
        if v["actions"]:
            acts = box(False, 6, 0)
            acts.set_valign(Gtk.Align.CENTER)
            # 次要的在左、主要的在右：“详情”排最前
            for akey, text in sorted(v["actions"], key=lambda a: a[0] != "detail"):
                b = button(text, lambda akey=akey, r=r: self._on_action(akey, r),
                           *(["danger"] if akey in ("withdraw", "cancel") else ["primary"] if akey == "review" else ["quiet"] if akey == "detail" else []))
                # 查看卡片不改变任何状态，只读账户也可以打开。
                if akey not in ("review", "detail") and not self._can_operate:
                    b.set_sensitive(False)
                    b.set_tooltip_text("当前账户只能查看：操作需属于 qiao-operator 组")
                acts.append(b)
            row.append(acts)
        return row


class MainWindow(Gtk.ApplicationWindow):
    """管理窗：访问（两栏）、设备（本机身份与各设备的路径）、事件（收件箱）。

    快捷键：Ctrl+F 查找，Ctrl+N 申请访问，Ctrl+1/2/3 切换页签，F5 刷新，Esc 清空查找或关闭提示。
    """

    VIEWS = [("devices", "设备"), ("grants", "访问"), ("events", "事件")]

    def __init__(self, app, on_action, on_request, on_refresh=None, on_open=None):
        super().__init__(application=app, title="qiao")
        self.add_css_class("qiao")
        self.set_default_size(1020, 680)
        self._on_request, self._on_refresh, self._on_open = on_request, on_refresh, on_open
        self._status, self._events, self._hide = None, [], 0
        self._down = None  # 正显示着的“连不上本机服务”提示；连上后收起
        self._devices_shown = ()  # 设备页上一次画出来的内容
        self._events_shown = None  # 事件页上一次画出来的内容
        bar = Gtk.HeaderBar()
        self._who = label("qiao", "title")
        self._conn = label("", "chip")
        left = box(False, 10, 0)
        left.append(self._who)
        left.append(self._conn)
        bar.pack_start(left)
        tabs = box(False, 2, 0, "tabs")
        self._tabs = {}
        group = None
        for key, text in self.VIEWS:
            b = Gtk.ToggleButton(label=text)
            b.add_css_class("flat")
            if group is None:
                group = b
                b.set_active(True)
            else:
                b.set_group(group)
            b.connect("toggled", self._tabbed, key)
            self._tabs[key] = b
            tabs.append(b)
        bar.set_title_widget(tabs)
        self._request = button("申请访问…", on_request, "primary")
        bar.pack_end(self._request)
        self._search = Gtk.SearchEntry()
        self._search.set_placeholder_text("查找名称、地址、端口或指纹（Ctrl+F）")
        self._search.set_width_chars(26)
        self._search.connect("search-changed", self._searched)
        bar.pack_end(self._search)
        self.set_titlebar(bar)

        root = box(True, 0, 0)
        self._banner = label("", "banner", wrap=True)
        self._banner.set_max_width_chars(90)
        self._banner.set_margin_top(12)
        self._banner.set_margin_start(16)
        self._banner.set_margin_end(16)
        self._banner.set_visible(False)
        root.append(self._banner)
        self._stack = Gtk.Stack()
        self._stack.set_vexpand(True)
        cols = box(False, 14, 16)
        cols.set_homogeneous(True)
        self.out = Column("我访问别人", "出站 · 等对方同意", "outbound", on_action)
        self.inn = Column("别人访问我", "入站 · 需要我同意", "inbound", on_action)
        cols.append(self.out.widget)
        cols.append(self.inn.widget)
        self._devices = box(True, 12, 16)
        self._stack.add_named(scrolled(self._devices), "devices")
        self._stack.add_named(cols, "grants")
        self._inbox = box(True, 0, 16)
        self._stack.add_named(scrolled(self._inbox), "events")
        root.append(self._stack)
        self._foot = box(False, 18, 0, "foot")
        root.append(self._foot)
        self.set_child(root)
        on_key(self, self._key)

    # ---- 键盘 ----

    def _key(self, keyval, ctrl):
        if ctrl and keyval in (Gdk.KEY_f, Gdk.KEY_F):
            self._search.grab_focus()
            return True
        if ctrl and keyval in (Gdk.KEY_n, Gdk.KEY_N):
            if self._request.get_sensitive():
                self._on_request()
            return True
        if ctrl and keyval in (Gdk.KEY_1, Gdk.KEY_2, Gdk.KEY_3):
            self.show_view(self.VIEWS[keyval - Gdk.KEY_1][0])
            return True
        if keyval == Gdk.KEY_F5:
            if self._on_refresh:
                self._on_refresh()
            return True
        if keyval == Gdk.KEY_Escape:
            if self._search.get_text():
                self._search.set_text("")
                return True
            if self._banner.get_visible():
                self.message("")
                return True
        return False

    def _tabbed(self, b, key):
        if b.get_active():
            self._stack.set_visible_child_name(key)
            self.set_focus(b)  # 焦点留在页签上：不让页面里第一段可复制的指纹显示成选中

    def show_view(self, key):
        self._tabs[key].set_active(True)

    @property
    def view(self):
        return self._stack.get_visible_child_name()

    def _searched(self, entry):
        for col in (self.out, self.inn):
            col.set_query(entry.get_text())
        self._render_devices()

    def locate(self, column, request_id):
        """定位到一行：切到授权页、清掉会挡住它的搜索词，再交给那一栏高亮。"""
        self.show_view("grants")
        if self._search.get_text():
            self._search.set_text("")
            self._searched(self._search)
        (self.inn if column == "inbound" else self.out).locate(request_id)

    def show_filter(self, column, flt):
        self.show_view("grants")
        col = self.inn if column == "inbound" else self.out
        col._buttons[flt].set_active(True)

    def message(self, text, tone="bad"):
        """窗口内的提示条：操作结果显示在这里，不弹模态框。成功的提示几秒后自己消失，失败的留着直到下一次操作。"""
        self._hide += 1
        self._banner.set_label(text or "")
        self._banner.set_visible(bool(text))
        for c in ("ok", "warn"):
            self._banner.remove_css_class(c)
        if tone in ("ok", "warn"):
            self._banner.add_css_class(tone)
        if text and tone == "ok":
            token = self._hide
            GLib.timeout_add(5000, lambda: (self.message("") if token == self._hide else None, False)[1])

    # ---- 内容 ----

    def update(self, status, error=None):
        self._status = status
        state, _tip = model.tray_state(status, error)
        self._conn.set_label(model.TRAY_TEXT[state])
        for c in ("ok", "warn", "bad"):
            self._conn.remove_css_class(c)
        self._conn.add_css_class({model.TRAY_OK: "ok", model.TRAY_DOWN: "bad"}.get(state, "warn"))
        can = bool(status) and status.get("caller") == "operate"
        self._request.set_sensitive(can)
        if can:
            tip = "选择设备与端口，向对方申请（Ctrl+N）"
        elif status is None:
            tip = "连不上本机服务 qiaod，暂时不能申请"
        else:
            tip = "当前账户只能查看：操作需属于 qiao-operator 组"
        self._request.set_tooltip_text(tip)
        if status is None:
            self._who.set_label("qiao")
            down = error or "连不上本机服务 qiaod：服务没有运行时，本机不放行任何访问。"
            if down != self._down:  # 断线期间每次重试都会到这里：文字没变就不重设，免得盖掉别的提示
                self._down = down
                self.message(down)
            self.out.update([], False)
            self.inn.update([], False)
        else:
            if self._down is not None:  # 连上了：收起“连不上”的提示条
                if self._banner.get_label() == self._down:
                    self.message("")
                self._down = None
            me = status.get("self", {})
            self._who.set_label("%s · %s" % (model.name_of(me.get("name"), "", me.get("device_id")), me.get("ip", "")))
            has_peers = any(p.get("related") for p in status.get("peers") or [])
            self.out.update(status.get("outbound"), can, has_peers)
            self.inn.update(status.get("inbound"), can, has_peers)
        n = (status or {}).get("pending_in", 0)
        self._tabs["grants"].set_label("访问 · 待我处理 %d" % n if n else "访问")
        self._render_devices()
        self._render_events()
        clear(self._foot)
        for name, value, tone, src in model.footer(status):
            item = box(False, 6, 0)
            item.append(label(name, "dim", "small"))
            item.append(label(value, "small", "mono", *([tone] if tone else [])))
            item.append(label(src, "src"))
            self._foot.append(item)
        if status is not None:
            # 只在确有不能申请的设备时提示：默认规则下全部设备都可以申请（ADR 0016），不必多说。
            n = sum(1 for p in status.get("peers") or [] if not p.get("related"))
            if n:
                spacer = Gtk.Box()
                spacer.set_hexpand(True)
                self._foot.append(spacer)
                self._foot.append(label("另有 %d 台设备不能申请（管理员的访问策略没有允许）" % n, "dim", "small"))

    def set_events(self, events):
        self._events = events or []
        self._render_events()

    def _render_devices(self):
        d = model.devices(self._status) if self._status is not None else None
        # 显示的内容没变就不重建：重建会带走键盘焦点和正在选中的指纹
        shown = (d, self._search.get_text(), self._request.get_sensitive())
        if shown == self._devices_shown:
            return
        self._devices_shown = shown
        clear(self._devices)
        if d is None:
            self._devices.append(empty("连不上本机服务，看不到设备信息。"))
            return
        me = d["self"]
        blk = box(True, 6, 0, "panel", "pad")
        head = box(False, 10, 0)
        head.append(label("本机", "dim", "small"))
        head.append(label(me["name"], "title"))
        head.append(label(me["ip"], "mono", "dim"))
        blk.append(head)
        for name, value in (("身份指纹", me["fingerprint"]), ("证书指纹", me["cert_fingerprint"])):
            line = box(False, 10, 0)
            k = label(name, "dim", "small")
            k.set_valign(Gtk.Align.START)
            line.append(k)
            line.append(label(value or "—", "fp", wrap=True, selectable=True))
            blk.append(line)
        blk.append(label("别人核对你的设备时看身份指纹：它不随续证改变；证书指纹每次续证都会变。名称可以改，不是身份。", "small", "dim", wrap=True))
        if me["alert"]:
            blk.append(label(me["alert"], "small", "bad", wrap=True))
        self._devices.append(blk)
        peers = model.search_devices(d["peers"], self._search.get_text())
        panel = box(True, 0, 0, "panel")
        head = box(False, 8, 14)
        head.append(label("组网里的电脑", "title"))
        head.append(label("%d 台 · 点“申请访问”向对方要一个端口" % len(peers), "dim", "small"))
        panel.append(head)
        lst = Gtk.ListBox()
        lst.set_selection_mode(Gtk.SelectionMode.NONE)
        if not peers:
            lst.append(empty("没有符合“%s”的设备。" % self._search.get_text() if self._search.get_text() else "还没有与本机相关的设备。中央策略里有规则之后，它们会出现在这里。"))
        can = self._request.get_sensitive()
        for x in peers:
            row = box(False, 12, 0)
            body = box(True, 4, 0)
            body.set_hexpand(True)
            top = box(False, 8, 0)
            top.append(label(x["name"], "title"))
            top.append(label(x["ip"], "mono", "dim"))
            body.append(top)
            line = box(False, 8, 0)
            line.append(label(x["path"], "small", x["path_tone"]))
            line.append(label(x["path_source"], "src"))
            if x["related"]:
                line.append(label(x["online"], "small", x["online_tone"]))
                line.append(label(x["online_source"], "src"))
            body.append(line)
            if x["reason"]:
                body.append(label(x["reason"], "small", "dim", wrap=True))
            # 已获得的授权端口：我能访问它的、它能访问我的，各一行
            for title, items, none in (("我可访问", x["out"], "还没有授权的端口"), ("可访问我", x["in"], "")):
                if not items and (not none or not x["related"]):
                    continue
                ports = box(False, 6, 0)
                ports.append(label(title, "small", "dim"))
                for g in items:
                    ports.append(label("%s · %s" % (g["scope"], g["text"]), "chip", g["tone"]))
                if not items:
                    ports.append(label(none, "small", "dim"))
                body.append(ports)
            body.append(label(x["fingerprint"], "fp", "dim", wrap=True, selectable=True))
            row.append(body)
            if x["related"]:
                b = button("申请访问", lambda dev=x["device_id"]: self._on_request(dev))
                b.set_valign(Gtk.Align.CENTER)
                b.set_sensitive(can)
                if not can:
                    b.set_tooltip_text("当前账户只能查看：操作需属于 qiao-operator 组")
                row.append(b)
            lst.append(row)
        panel.append(lst)
        self._devices.append(panel)

    def _render_events(self):
        rows = model.inbox(self._events, self._status)
        shown = repr(rows)
        if shown == self._events_shown:  # 内容没变不重建：免得每次轮询都清掉键盘焦点
            return
        self._events_shown = shown
        clear(self._inbox)
        n = sum(1 for x in rows if not x["resolved"] and x["kind"] != "ipc_denied")
        self._tabs["events"].set_label("事件 · %d" % n if n else "事件")
        panel = box(True, 0, 0, "panel")
        head = box(False, 8, 14)
        head.append(label("事件", "title"))
        head.append(label("新的申请、规则未生效、证明异常、同步失败、持续断线、越权尝试", "dim", "small"))
        head.append(label("本机记录", "src"))
        panel.append(head)
        lst = Gtk.ListBox()
        lst.set_selection_mode(Gtk.SelectionMode.NONE)
        if not rows:
            lst.append(empty("没有事件。出现需要你知道的情况时，这里会留下记录，托盘也会提示。"))
        for x in rows:
            row = box(False, 10, 0)
            t = label(x["time"], "mono", "dim")
            t.set_valign(Gtk.Align.START)
            row.append(t)
            body = box(True, 2, 0)
            body.set_hexpand(True)
            top = box(False, 8, 0)
            top.append(label(x["title"], "title"))
            top.append(label(x["state"], "chip", x["tone"]))
            body.append(top)
            if x["detail"]:
                body.append(label(x["detail"], "small", "dim", wrap=True))
            row.append(body)
            if x["open"] and self._on_open:
                b = button("查看并处理", lambda rid=x["open"]: self._on_open(rid), "primary")
                b.set_valign(Gtk.Align.CENTER)
                row.append(b)
            lst.append(row)
        panel.append(lst)
        self._inbox.append(panel)


class ConfirmWindow(Gtk.Window):
    """放弃已有的东西之前问一句。默认焦点在“取消”上；Esc 关闭。"""

    def __init__(self, parent, title, body, action, on_yes):
        super().__init__(title=title, transient_for=parent, modal=True)
        self.add_css_class("qiao")
        self.set_default_size(420, -1)
        self.set_resizable(False)
        root = box(True, 12, 20)
        root.append(label(title, "big"))
        root.append(label(body, "small", "dim", wrap=True))
        acts = box(False, 8, 0)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        acts.append(spacer)
        cancel = button("取消", self.close)
        acts.append(cancel)
        acts.append(button(action, lambda: (self.close(), on_yes()), "danger"))
        root.append(acts)
        self.set_child(root)
        self.set_focus(cancel)
        on_key(self, lambda keyval, _ctrl: keyval == Gdk.KEY_Escape and (self.close() or True))


class ShortenWindow(Gtk.Window):
    """缩短一条已允许的入站访问（UX-07）。只列比现在的截止更早的选项；默认焦点在“取消”，Esc 关闭。"""

    def __init__(self, parent, row, on_pick):
        v = model.shorten_view(row)
        super().__init__(title="缩短访问时长", transient_for=parent, modal=True)
        self.add_css_class("qiao")
        self.set_default_size(420, -1)
        self.set_resizable(False)
        self._key = v["default"]
        root = box(True, 12, 20)
        root.append(label(v["headline"], "big"))
        root.append(label(v["current"], "small", "dim"))
        opts = box(False, 6, 0)
        group = None
        for key, _sec, text in model.DURATIONS[:-1]:
            b = Gtk.ToggleButton(label=text)
            b.add_css_class("flat")
            if group is None:
                group = b
            else:
                b.set_group(group)
            if key not in v["keys"]:
                b.set_sensitive(False)
                b.set_tooltip_text("不比现在的截止更早")
            b.set_active(key == self._key)
            b.connect("toggled", self._picked, key)
            opts.append(b)
        root.append(opts)
        self._until = label("", "small")
        root.append(self._until)
        root.append(label(v["note"], "small", "dim", wrap=True))
        acts = box(False, 8, 0)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        acts.append(spacer)
        cancel = button("取消", self.close)
        acts.append(cancel)
        self._go = button("", lambda: (self.close(), on_pick(self._key)), "danger")
        acts.append(self._go)
        root.append(acts)
        self.set_child(root)
        self.set_focus(cancel)
        on_key(self, lambda keyval, _ctrl: keyval == Gdk.KEY_Escape and (self.close() or True))
        self._refresh()

    def _picked(self, b, key):
        if b.get_active():
            self._key = key
            self._refresh()

    def _refresh(self):
        text = dict((k, t) for k, _s, t in model.DURATIONS).get(self._key, "")
        self._go.set_label("缩短为 " + text)
        self._until.set_label(model.shorten_until(self._key))


class CardWindow(Gtk.Window):
    """批准卡片（UX-02）。批准针对的是打开卡片时那一份申请：修订号与摘要随操作一起送出。"""

    def __init__(self, parent, status, row, on_decide):
        c = model.card(status, row)
        super().__init__(title=c["title"], transient_for=parent, modal=True)
        self.add_css_class("qiao")
        self.set_default_size(520, -1)
        self.set_resizable(False)
        self._row, self._on_decide = row, on_decide
        can_operate = status.get("caller") == "operate"
        on_key(self, lambda keyval, _ctrl: keyval == Gdk.KEY_Escape and (self.close() or True))
        root = box(True, 12, 20)
        head = box(False, 8, 0)
        head.append(label(c["title"], "dim", "small"))
        head.append(label("%s · 修订 %s" % (c["id"], c["revision"]), "mono", "dim"))
        root.append(head)
        line = box(False, 8, 0)
        line.append(label(c["headline"], "big"))
        line.append(label(c["scope"], "big", "accent"))
        root.append(line)
        for side in (c["source"], c["destination"]):
            blk = box(True, 4, 0, "block")
            blk.append(label(side["role"], "dim", "small"))
            who = box(False, 10, 0)
            who.append(label(side["name"], "title"))
            who.append(label(side["ip"], "mono", "dim"))
            blk.append(who)
            blk.append(label(model.fp_wrap(side["fingerprint"]), "fp", selectable=True))
            root.append(blk)
        hint = box(False, 8, 0)
        hint.append(label(c["hint"], "small", "dim", wrap=True))
        hint.append(label("对端签名", "src"))
        root.append(hint)
        if c.get("note"):
            # 申请说明（UX-02）：对方写的一句话，只供参考；核对以名称、地址与指纹为准。
            blk = box(True, 4, 0, "block")
            blk.append(label(c["note_source"], "dim", "small"))
            blk.append(label(c["note"], wrap=True, selectable=True))
            root.append(blk)
        if c.get("warning"):
            root.append(label(c["warning"], "small", "warn", wrap=True))
        state = "%s · %s" % (c["stage"], c["effective"])
        if c["path"]:
            state += " · 数据路径：" + c["path"]
        root.append(label(state, "small", "dim", wrap=True))

        self._key = c["default"]
        self._until = label("", "small", "dim")
        self._allow = None
        if c["can_decide"]:
            root.append(label("允许多久", "title"))
            opts = box(False, 6, 0)
            group = None
            for key, _sec, text in model.duration_options(row):
                b = Gtk.ToggleButton(label=text)
                b.add_css_class("flat")
                if group is None:
                    group = b
                else:
                    b.set_group(group)
                if key not in c["durations"]:
                    b.set_sensitive(False)
                    b.set_tooltip_text(c["duration_note"] or "不可选")
                b.set_active(key == self._key)
                b.connect("toggled", self._picked, key)
                opts.append(b)
            root.append(opts)
            root.append(label(c["duration_note"] or "%s；%s" % (c["asked"], c["cap"]), "small", "dim"))
            root.append(self._until)
        else:
            root.append(label("%s；%s" % (c["asked"], c["cap"]), "small", "dim"))
            root.append(label(c["span"], "small"))
        acts = box(False, 8, 0)
        if c["can_decide"]:
            self._allow = button("", lambda: self._decide("approve"), "primary")
            deny = button("拒绝", lambda: self._decide("deny"), "danger")
            if not can_operate:
                for b in (self._allow, deny):
                    b.set_sensitive(False)
                    b.set_tooltip_text("当前账户只能查看：操作需属于 qiao-operator 组")
                root.append(label("当前账户只能查看。批准或拒绝需属于 qiao-operator 组。", "small", "warn", wrap=True))
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        acts.append(spacer)
        later = button("稍后" if c["can_decide"] else "关闭", self.close)
        acts.append(later)
        if c["can_decide"]:
            acts.append(deny)
            acts.append(self._allow)
        root.append(acts)
        self.set_child(root)
        # 默认焦点放在“稍后”：回车不会误批准，也不会把指纹显示成选中状态。
        self.set_focus(later)
        self._refresh()

    def _picked(self, b, key):
        if b.get_active():
            self._key = key
            self._refresh()

    def _refresh(self):
        if self._allow is None:
            return
        text = dict((k, t) for k, _s, t in model.duration_options(self._row)).get(self._key, "")
        self._allow.set_label("允许" + (" " + text if text else ""))
        self._until.set_label(model.until_text(self._key, row=self._row))

    def _decide(self, kind):
        self._on_decide(kind, self._row, self._key)
        self.close()


class RequestWindow(Gtk.Window):
    """申请访问：只能选与本机有中央规则的设备；没有规则的申请 qiaod 会拒绝并说明原因。"""

    def __init__(self, parent, status, on_submit, peer=None):
        super().__init__(title="申请访问", transient_for=parent, modal=True)
        self.add_css_class("qiao")
        self.set_default_size(440, -1)
        self.set_resizable(False)
        self._on_submit = on_submit
        self._peers = [p for p in status.get("peers") or [] if p.get("related")]
        root = box(True, 10, 20)
        root.append(label("申请访问另一台设备的端口", "big"))
        root.append(label("对方的所有者在自己的设备上同意后才会放行。", "small", "dim", wrap=True))
        if not self._peers:
            root.append(label("还没有可申请的设备：组网里没有别的设备，或中央策略没有允许本机申请。规则由管理员在后台网站提出、签署后生效。", "small", "warn", wrap=True))
        root.append(label("设备", "small", "dim"))
        self._peer = Gtk.DropDown.new_from_strings(["%s · %s" % (model.name_of(p.get("name"), "", p.get("device_id")), p.get("ip", "")) for p in self._peers] or ["没有可申请的设备"])
        root.append(self._peer)
        self._fp = label("", "fp", "dim", selectable=True)
        root.append(self._fp)
        root.append(label("按指纹确认这是你要访问的那台设备；名称可以改。", "small", "dim", wrap=True))
        for i, p in enumerate(self._peers):
            if peer and p.get("device_id") == peer:
                self._peer.set_selected(i)
        self._peer.connect("notify::selected", lambda *_: self._show_fp())
        self._status = status
        self._choices = None
        # 可点选的端口（ADR 0015 修订）：中央规则点名的端口列成按钮，点一下填好协议与端口。换设备时重建。
        self._chips_title = label("中央策略允许申请的端口（点选）", "small", "dim")
        root.append(self._chips_title)
        self._chips = Gtk.FlowBox()
        self._chips.set_selection_mode(Gtk.SelectionMode.NONE)
        self._chips.set_max_children_per_line(3)
        self._chips.set_column_spacing(6)
        self._chips.set_row_spacing(6)
        root.append(self._chips)
        self._chip_buttons = []
        line = box(False, 8, 0)
        self._proto = Gtk.DropDown.new_from_strings(["tcp", "udp"])
        self._port = Gtk.Entry()
        self._port.set_placeholder_text("端口，例如 22")
        self._port.set_hexpand(True)
        self._port.set_max_length(5)
        self._port.set_input_purpose(Gtk.InputPurpose.DIGITS)
        self._port.connect("activate", lambda *_: self._submit(False))
        self._port.connect("changed", lambda *_: self._err.set_label(""))
        line.append(self._proto)
        line.append(self._port)
        root.append(label("协议与端口", "small", "dim"))
        root.append(line)
        self._free_note = label("", "small", "dim", wrap=True)
        root.append(self._free_note)
        self._proto.connect("notify::selected", lambda *_: self._sync_choices())
        # 全部端口（ADR 0016）：默认不勾。勾上后端口框停用，并用警示色写明后果。
        self._all = Gtk.CheckButton(label="全部端口（TCP 与 UDP）")
        self._all.connect("toggled", lambda *_: self._toggle_all())
        root.append(self._all)
        self._all_note = label("", "small", "warn", wrap=True)
        root.append(self._all_note)
        root.append(label("时长", "small", "dim"))
        self._dur = Gtk.DropDown.new_from_strings([t for _k, _s, t in model.DURATIONS])
        self._dur.set_selected([k for k, _s, _t in model.DURATIONS].index(model.DEFAULT_REQUEST))
        root.append(self._dur)
        root.append(label("永久指直到任一方撤回；中央策略有上限时以上限为准。", "small", "dim", wrap=True))
        root.append(label("说明（可选）", "small", "dim"))
        self._note = Gtk.Entry()
        self._note.set_placeholder_text("写给对方的一句话，例如用途")
        self._note.set_max_length(model.NOTE_MAX)
        self._note.connect("activate", lambda *_: self._submit(False))
        root.append(self._note)
        # 对方的动态码（勘误 D4）：对方启用了凭动态码批准时，填上就不必等对方点允许。输入不回显。
        root.append(label("对方的动态码（可选）", "small", "dim"))
        self._otp = Gtk.Entry()
        self._otp.set_placeholder_text("对方设备在你认证器里的 6 位数字")
        self._otp.set_max_length(model.OTP_DIGITS)
        self._otp.set_input_purpose(Gtk.InputPurpose.DIGITS)
        self._otp.set_visibility(False)
        self._otp.connect("activate", lambda *_: self._submit(False))
        self._otp.connect("changed", lambda *_: self._err.set_label(""))
        root.append(self._otp)
        root.append(label("只限具体端口；没通过时申请照常等对方处理。", "small", "dim", wrap=True))
        self._err = label("", "small", "bad", wrap=True)
        root.append(self._err)
        acts = box(False, 8, 0)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        acts.append(spacer)
        acts.append(button("取消", self.close))
        draft = button("存为草稿", lambda: self._submit(True))
        draft.set_sensitive(bool(self._peers))
        acts.append(draft)
        send = button("发出申请", lambda: self._submit(False), "primary")
        send.set_sensitive(bool(self._peers))
        acts.append(send)
        root.append(acts)
        self.set_child(root)
        self._show_fp()
        if self._peers:
            self.set_focus(self._port)
        on_key(self, lambda keyval, _ctrl: keyval == Gdk.KEY_Escape and (self.close() or True))

    def _show_fp(self):
        i = self._peer.get_selected()
        self._fp.set_label(model.fp_wrap(self._peers[i].get("fingerprint", "")) if i < len(self._peers) else "")
        self._show_choices()

    def _show_choices(self):
        """按选中的设备重建端口按钮，并定出能不能手填、能不能勾“全部端口”。"""
        i = self._peer.get_selected()
        self._choices = model.requestable(self._status, self._peers[i]["device_id"]) if i < len(self._peers) else None
        while (c := self._chips.get_first_child()) is not None:
            self._chips.remove(c)
        self._chip_buttons = []
        ports = (self._choices or {}).get("ports") or []
        for c in ports:
            text = "%s · %s" % (c["text"], c["state"] or c["limit"])
            b = button(text, lambda c=c: self._pick(c))
            b.set_tooltip_text("%s：%s" % (c["text"], c["limit"]) + ("；现有记录：" + c["state"] if c["state"] else ""))
            self._chips.append(b)
            self._chip_buttons.append((c, b))
        self._chips_title.set_visible(bool(ports))
        self._chips.set_visible(bool(ports))
        if self._choices is not None:
            if not self._choices["all"]:
                self._all.set_active(False)
            self._all.set_sensitive(bool(self._choices["all"]))
            self._all.set_tooltip_text("" if self._choices["all"] else "中央策略没有允许向这台设备申请全部端口")
        self._sync_choices()

    def _sync_choices(self):
        """手填端口只在中央规则允许该协议任意端口时可用；否则只能点选上面的端口。"""
        if self._choices is None or self._all.get_active():
            self._free_note.set_label("")
            return
        proto = ["tcp", "udp"][self._proto.get_selected()]
        free = self._choices["free"].get(proto)
        self._port.set_sensitive(bool(free) or bool(self._choices["ports"]))
        if free:
            self._free_note.set_label("%s 可以填任意端口（%s）。" % (proto, free))
        elif self._choices["ports"]:
            self._free_note.set_label("中央策略只允许上面列出的端口；填别的端口发不出。")
        else:
            self._free_note.set_label("中央策略没有允许向这台设备申请 %s 端口。" % proto)

    def _pick(self, c):
        self._all.set_active(False)
        self._proto.set_selected(["tcp", "udp"].index(c["proto"]))
        self._port.set_text(str(c["port"]))
        self._err.set_label("")

    def _toggle_all(self):
        on = self._all.get_active()
        self._proto.set_sensitive(not on)
        self._port.set_sensitive(not on)
        self._otp.set_sensitive(not on)  # 全部端口须由对方查看后批准，动态码不适用
        self._all_note.set_label("对方同意后，本机能访问它的全部 TCP 与 UDP 端口。只需要个别服务时，请填具体端口。" if on else "")
        self._err.set_label("")
        if not on:
            self._sync_choices()
        else:
            self._free_note.set_label("")

    def _submit(self, draft):
        i = self._peer.get_selected()
        # 先按本机看到的中央规则核对：发不出的申请在窗口里就说明原因。最终判定仍在 qiaod。
        why = model.request_allowed(self._choices, ["tcp", "udp"][self._proto.get_selected()], self._port.get_text().strip(), self._all.get_active())
        if why:
            self._err.set_label(why)
            return
        try:
            op = model.request_op(self._peers[i]["device_id"] if i < len(self._peers) else "", ["tcp", "udp"][self._proto.get_selected()],
                                  self._port.get_text().strip(), model.DURATIONS[self._dur.get_selected()][0], draft,
                                  all_ports=self._all.get_active(), note=self._note.get_text(),
                                  otp="" if draft or self._all.get_active() else self._otp.get_text())
        except ValueError as e:
            self._err.set_label(str(e))
            return
        self._on_submit(op)
        self.close()


def idle(fn, *args):
    """把回调排到主循环里执行一次。"""
    GLib.idle_add(lambda: (fn(*args), False)[1])

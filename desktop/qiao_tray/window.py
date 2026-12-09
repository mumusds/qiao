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
        self._on_action = on_action
        self._rows, self._can_operate = [], False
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

    def update(self, rows, can_operate):
        self._rows, self._can_operate = rows or [], can_operate
        self._render()

    def set_query(self, text):
        self.query = text
        self._render()

    def _render(self):
        c = model.counts(self._rows)
        for fkey, text in model.FILTERS:
            self._buttons[fkey].set_label("%s %d" % (text, c[fkey]))
        while (child := self._list.get_first_child()) is not None:
            self._list.remove(child)
        shown = [r for r in model.search(self._rows, self.query) if model.match(self.filter, r)]
        if not shown:
            self._list.append(label("这里没有内容。" if not self.query else "没有符合“%s”的行。" % self.query, "dim", "small"))
            return
        for r in shown:
            self._list.append(self._row(r))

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
        if v["actions"]:
            acts = box(False, 6, 0)
            for akey, text in v["actions"]:
                b = button(text, lambda akey=akey, r=r: self._on_action(akey, r), *(["danger"] if akey in ("withdraw", "cancel") else []))
                # 查看卡片不改变任何状态，只读账户也可以打开。
                if akey != "review" and not self._can_operate:
                    b.set_sensitive(False)
                    b.set_tooltip_text("当前账户只能查看：操作需属于 qiao-operator 组")
                acts.append(b)
            outer.append(acts)
        return outer


class MainWindow(Gtk.ApplicationWindow):
    def __init__(self, app, on_action, on_request):
        super().__init__(application=app, title="qiao")
        self.add_css_class("qiao")
        self.set_default_size(980, 640)
        self._on_request = on_request
        bar = Gtk.HeaderBar()
        self._who = label("qiao", "title")
        self._conn = label("", "chip")
        left = box(False, 10, 0)
        left.append(self._who)
        left.append(self._conn)
        bar.set_title_widget(Gtk.Label(label=""))
        bar.pack_start(left)
        self._request = button("申请访问…", on_request, "primary")
        bar.pack_end(self._request)
        self._search = Gtk.SearchEntry()
        self._search.set_placeholder_text("按名称、地址、端口或指纹查找")
        self._search.connect("search-changed", self._searched)
        bar.pack_end(self._search)
        self.set_titlebar(bar)

        root = box(True, 0, 0)
        self._banner = label("", "banner", wrap=True)
        self._banner.set_margin_top(12)
        self._banner.set_margin_start(16)
        self._banner.set_margin_end(16)
        self._banner.set_visible(False)
        root.append(self._banner)
        cols = box(False, 14, 16)
        cols.set_vexpand(True)
        cols.set_homogeneous(True)
        self.out = Column("我访问别人", "出站", "outbound", on_action)
        self.inn = Column("别人访问我", "入站 · 需要我同意", "inbound", on_action)
        cols.append(self.out.widget)
        cols.append(self.inn.widget)
        root.append(cols)
        self._foot = box(False, 18, 0, "foot")
        root.append(self._foot)
        self.set_child(root)

    def _searched(self, entry):
        for col in (self.out, self.inn):
            col.set_query(entry.get_text())

    def show_filter(self, column, flt):
        col = self.inn if column == "inbound" else self.out
        col._buttons[flt].set_active(True)

    def message(self, text):
        """窗口内的提示条：操作失败的原因显示在这里，不弹模态框。"""
        self._banner.set_label(text or "")
        self._banner.set_visible(bool(text))

    def update(self, status, error=None):
        state, _tip = model.tray_state(status, error)
        self._conn.set_label(model.TRAY_TEXT[state])
        for c in ("ok", "warn", "bad"):
            self._conn.remove_css_class(c)
        self._conn.add_css_class({model.TRAY_OK: "ok", model.TRAY_DOWN: "bad"}.get(state, "warn"))
        can = bool(status) and status.get("caller") == "operate"
        self._request.set_sensitive(can)
        self._request.set_tooltip_text(None if can else "当前账户只能查看：操作需属于 qiao-operator 组")
        if status is None:
            self._who.set_label("qiao")
            self.message(error or "连不上本机服务 qiaod：服务没有运行时，本机不放行任何访问。")
            self.out.update([], False)
            self.inn.update([], False)
        else:
            me = status.get("self", {})
            self._who.set_label("%s · %s" % (model.name_of(me.get("name"), "", me.get("device_id")), me.get("ip", "")))
            self.out.update(status.get("outbound"), can)
            self.inn.update(status.get("inbound"), can)
        while (child := self._foot.get_first_child()) is not None:
            self._foot.remove(child)
        for name, value, tone, src in model.footer(status):
            item = box(False, 6, 0)
            item.append(label(name, "dim", "small"))
            item.append(label(value, "small", "mono", *([tone] if tone else [])))
            item.append(label(src, "src"))
            self._foot.append(item)
        if status is not None:
            n = sum(1 for p in status.get("peers") or [] if not p.get("related"))
            spacer = Gtk.Box()
            spacer.set_hexpand(True)
            self._foot.append(spacer)
            self._foot.append(label("成员目录另有 %d 台（没有规则，不能申请）" % n if n else "只显示与本机有规则的设备", "dim", "small"))


class CardWindow(Gtk.Window):
    """批准卡片（UX-02）。批准针对的是打开卡片时那一份申请：修订号与摘要随操作一起送出。"""

    def __init__(self, parent, status, row, on_decide):
        super().__init__(title="访问申请", transient_for=parent, modal=True)
        self.add_css_class("qiao")
        self.set_default_size(520, -1)
        self.set_resizable(False)
        self._row, self._on_decide = row, on_decide
        can_operate = status.get("caller") == "operate"
        c = model.card(status, row)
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
            blk.append(label(side["fingerprint"], "fp", wrap=True, selectable=True))
            root.append(blk)
        hint = box(False, 8, 0)
        hint.append(label(c["hint"], "small", "dim", wrap=True))
        hint.append(label("对端签名", "src"))
        root.append(hint)
        root.append(label("%s · %s · %s" % (c["direction"], c["stage"], c["effective"]), "small", "dim", wrap=True))
        if c["path"]:
            root.append(label("数据路径：" + c["path"], "small", "dim"))

        self._key = c["default"]
        self._until = label("", "small", "dim")
        self._allow = None
        if c["can_decide"]:
            root.append(label("允许多久", "title"))
            root.append(label("%s；%s" % (c["asked"], c["cap"]), "small", "dim"))
            opts = box(False, 6, 0)
            group = None
            for key, _sec, text in model.DURATIONS:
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
            if c["duration_note"]:
                root.append(label(c["duration_note"], "small", "dim"))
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
            acts.append(self._allow)
            acts.append(deny)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        acts.append(spacer)
        later = button("稍后" if c["can_decide"] else "关闭", self.close)
        acts.append(later)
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
        text = dict((k, t) for k, _s, t in model.DURATIONS).get(self._key, "")
        self._allow.set_label("允许" + (" " + text if text else ""))
        self._until.set_label(model.until_text(self._key))

    def _decide(self, kind):
        self._on_decide(kind, self._row, self._key)
        self.close()


class RequestWindow(Gtk.Window):
    """申请访问：只能选与本机有中央规则的设备；没有规则的申请 qiaod 会拒绝并说明原因。"""

    def __init__(self, parent, status, on_submit):
        super().__init__(title="申请访问", transient_for=parent, modal=True)
        self.add_css_class("qiao")
        self.set_default_size(440, -1)
        self.set_resizable(False)
        self._on_submit = on_submit
        self._peers = [p for p in status.get("peers") or [] if p.get("related")]
        root = box(True, 10, 20)
        root.append(label("申请访问另一台设备的端口", "big"))
        root.append(label("对方的所有者在自己的设备上同意后才会放行。", "small", "dim", wrap=True))
        root.append(label("设备", "small", "dim"))
        self._peer = Gtk.DropDown.new_from_strings(["%s · %s" % (model.name_of(p.get("name"), "", p.get("device_id")), p.get("ip", "")) for p in self._peers] or ["没有可申请的设备"])
        root.append(self._peer)
        self._fp = label("", "fp", wrap=True, selectable=True)
        root.append(self._fp)
        self._peer.connect("notify::selected", lambda *_: self._show_fp())
        line = box(False, 8, 0)
        self._proto = Gtk.DropDown.new_from_strings(["tcp", "udp"])
        self._port = Gtk.Entry()
        self._port.set_placeholder_text("端口，例如 22")
        self._port.set_hexpand(True)
        line.append(self._proto)
        line.append(self._port)
        root.append(label("协议与端口", "small", "dim"))
        root.append(line)
        root.append(label("时长", "small", "dim"))
        self._dur = Gtk.DropDown.new_from_strings([t for _k, _s, t in model.DURATIONS])
        self._dur.set_selected(1)
        root.append(self._dur)
        self._err = label("", "small", "bad", wrap=True)
        root.append(self._err)
        acts = box(False, 8, 0)
        send = button("发出申请", lambda: self._submit(False), "primary")
        send.set_sensitive(bool(self._peers))
        acts.append(send)
        draft = button("存为草稿", lambda: self._submit(True))
        draft.set_sensitive(bool(self._peers))
        acts.append(draft)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        acts.append(spacer)
        acts.append(button("取消", self.close))
        root.append(acts)
        self.set_child(root)
        self._show_fp()

    def _show_fp(self):
        i = self._peer.get_selected()
        self._fp.set_label(self._peers[i].get("fingerprint", "") if i < len(self._peers) else "")

    def _submit(self, draft):
        i = self._peer.get_selected()
        try:
            op = model.request_op(self._peers[i]["device_id"] if i < len(self._peers) else "", ["tcp", "udp"][self._proto.get_selected()],
                                  self._port.get_text().strip(), model.DURATIONS[self._dur.get_selected()][0], draft)
        except ValueError as e:
            self._err.set_label(str(e))
            return
        self._on_submit(op)
        self.close()


def idle(fn, *args):
    """把回调排到主循环里执行一次。"""
    GLib.idle_add(lambda: (fn(*args), False)[1])

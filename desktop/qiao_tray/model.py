"""显示逻辑：把本机接口给出的状态变成托盘、管理窗、卡片、气泡要显示的内容。

纯函数，不依赖图形库，可在无头环境里测试。规则（规格 UX-02～UX-06）：
- 每个状态带来源（本机观察 / 对端签名 / 网关上报），不合并成一个灯；
- 没有证据不说“离线”；
- 卡片上的指纹完整显示，名称只是标签；
- 屏幕锁定时气泡不含对方、端口等细节，也不提供任何操作；
- 批准只能针对操作者看到的那一份申请（修订号与摘要）。
"""

import time

DURATIONS = [("1h", 3600, "1 小时"), ("8h", 8 * 3600, "8 小时"), ("24h", 24 * 3600, "24 小时"), ("permanent", 0, "永久")]

SERVICES = {22: "SSH", 80: "HTTP", 443: "HTTPS", 3389: "远程桌面", 5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 8080: "HTTP", 11434: "模型服务"}

PATH_TEXT = {"direct": "直连", "relay": "经自有网关中继", "none": "没有可用数据路径"}
ONLINE_TEXT = {"online": "近期在线", "stale": "状态陈旧", "unknown": "状态未知"}
SERVICE_TEXT = {
    "open": "有服务应答",
    "refused": "对端主机拒绝连接（该端口没有服务在监听）",
    "timeout": "无响应（对端未放行、服务挂起或被对端防火墙丢弃）",
    "no_path": "没有可用数据路径",
    "not_allowed": "本机此刻不放行，未检查",
    "unsupported": "这种协议不支持连接检查",
}
EVENT_TEXT = {
    "request_new": "新的访问申请",
    "apply_failed": "规则未生效",
    "proof": "中央状态证明",
    "sync_failed": "同步失败",
    "path_down": "持续断线",
    "ipc_denied": "越权尝试",
}

PENDING = ("wait_me", "wait_peer", "queued", "draft", "apply_failed")
ALLOWED = ("allowed", "suspended", "wait_notify")
FILTERS = [("all", "全部"), ("pending", "待处理"), ("allowed", "已允许"), ("ended", "已结束")]

# 托盘图标的四种状态（画板“批准卡片与托盘”）。
TRAY_OK, TRAY_ATTENTION, TRAY_LIMITED, TRAY_DOWN = "ok", "attention", "limited", "down"
TRAY_TEXT = {TRAY_OK: "已连接", TRAY_ATTENTION: "有待处理", TRAY_LIMITED: "连接受限", TRAY_DOWN: "未连接"}


def for_text(seconds):
    for _, sec, text in DURATIONS:
        if sec == seconds:
            return text
    h, rem = divmod(int(seconds), 3600)
    return ("%d 小时" % h if h else "") + ("%d 分钟" % (rem // 60) if rem // 60 or not h else "")


def target(proto, port):
    s = "%s/%d" % (proto, port)
    if proto == "tcp" and port in SERVICES:
        return "%s · %s" % (SERVICES[port], s)
    return s


def name_of(name, ip, device_id=""):
    """显示名优先；名称不是身份，身份看指纹。"""
    return name or ip or device_id


def match(flt, row):
    stage = row.get("stage")
    if flt in ("", "all"):
        return True
    if flt == "pending":
        return stage in PENDING
    if flt == "allowed":
        return stage in ALLOWED
    if flt == "ended":
        return stage == "ended"
    return False


def counts(rows):
    return {key: sum(1 for r in rows if match(key, r)) for key, _ in FILTERS}


def search(rows, text):
    """按名称、地址、协议端口或指纹筛选（UX-03）。"""
    q = text.strip().lower()
    if not q:
        return list(rows)
    out = []
    for r in rows:
        hay = " ".join([r.get("peer_name", ""), r.get("peer_ip", ""), r.get("peer", ""), r.get("peer_fingerprint", ""),
                        "%s/%s" % (r.get("proto", ""), r.get("port", "")), str(r.get("port", ""))]).lower()
        if q in hay:
            out.append(r)
    return out


def allowed_durations(row):
    """在中央上限与申请时长之内可批准的选项；返回 (选项键列表, 说明)。与 qiaoctl 相同（UX-06）。"""
    limit = row.get("seconds", 0)
    cap = row.get("cap_seconds", 0)
    note = ""
    if row.get("has_rule") and cap != 0 and (limit == 0 or cap < limit):
        limit = cap
        note = "中央策略上限 " + for_text(cap)
    elif limit != 0:
        note = "对方申请 " + for_text(limit)
    keys = [k for k, sec, _ in DURATIONS if limit == 0 or (sec != 0 and sec <= limit)]
    if note and len(keys) < len(DURATIONS):
        note = "更长的选项不可选：" + note
    else:
        note = ""
    return keys, note


def default_duration(row):
    """默认选中对方申请的时长（在可选范围内），否则选可选项里最长的。"""
    keys, _ = allowed_durations(row)
    for k, sec, _ in DURATIONS:
        if sec == row.get("seconds") and k in keys:
            return k
    return keys[-1] if keys else None


def clock(ts, now=None):
    """本机时区的时间；同一天只写时刻。"""
    now = time.time() if now is None else now
    a, b = time.localtime(ts), time.localtime(now)
    if (a.tm_year, a.tm_yday) == (b.tm_year, b.tm_yday):
        return "今天 " + time.strftime("%H:%M", a)
    return time.strftime("%m-%d %H:%M", a)


def left(seconds):
    seconds = max(0, int(seconds))
    if seconds >= 3600:
        return "%d 小时 %d 分" % (seconds // 3600, seconds % 3600 // 60)
    if seconds >= 60:
        return "%d 分钟" % (seconds // 60)
    return "%d 秒" % seconds


def span(row, now=None):
    """同时给出“剩多久”和“到何时”（UX-06）。"""
    now = time.time() if now is None else now
    if not row.get("not_before"):
        return "申请 " + for_text(row.get("seconds", 0))
    end = row.get("not_after", 0)
    if end == 0:
        return "永久，可随时撤回"
    if end <= now:
        return "已于 %s 到期" % clock(end, now)
    return "剩 %s，到%s" % (left(end - now), clock(end, now))


def source_of(row):
    """这一行的状态凭什么成立（UX-04）。出口的“已允许”来自对端签名的回执；其余是本机的记录与判定。"""
    if row.get("direction") == "out" and row.get("stage") in ("allowed", "suspended"):
        return "对端签名"
    if row.get("direction") == "in" and row.get("stage") in ("wait_me",):
        return "对端签名"
    if row.get("direction") == "in" and row.get("stage") in ("allowed", "wait_notify"):
        return "本机已生效"
    return "本机观察"


def row_view(row, now=None):
    """管理窗里一行要显示的内容。"""
    now = time.time() if now is None else now
    detail = span(row, now) if row.get("stage") != "ended" else "最近更新 " + clock(row.get("updated", 0), now)
    if not row.get("effective") and row.get("reason") and row.get("stage") not in ("ended", "wait_me", "wait_peer", "queued", "draft"):
        detail += " · " + row["reason"]
    if row.get("service"):
        detail += " · 服务：" + SERVICE_TEXT.get(row["service"].get("state"), "未知")
    tone = {"allowed": "ok", "wait_notify": "ok", "wait_me": "warn", "wait_peer": "warn", "queued": "warn", "draft": "off",
            "suspended": "warn", "apply_failed": "bad", "ended": "off"}.get(row.get("stage"), "off")
    return {
        "id": row.get("request_id", ""),
        "peer": name_of(row.get("peer_name"), row.get("peer_ip"), row.get("peer")),
        "scope": "%s · %s" % (row.get("peer_ip") or row.get("peer", ""), "%s/%s" % (row.get("proto"), row.get("port"))),
        "stage": row.get("stage_text") or row.get("stage", ""),
        "tone": tone,
        "detail": detail,
        "source": source_of(row),
        "actions": row_actions(row),
    }


def row_actions(row):
    """这一行此刻能做的操作：(键, 文字)。能否执行最终由 qiaod 按调用者账户判定。"""
    stage, inbound = row.get("stage"), row.get("direction") == "in"
    if inbound:
        if stage == "wait_me":
            return [("review", "查看并处理")]
        if stage in ("allowed", "suspended", "wait_notify", "apply_failed"):
            return [("withdraw", "立即阻断")]
    else:
        if stage == "draft":
            return [("submit", "发出申请"), ("cancel", "取消")]
        if stage in ("queued", "wait_peer"):
            return [("cancel", "撤回申请")]
        if stage == "allowed":
            return [("check", "检查连接"), ("cancel", "不再需要")]
        if stage == "suspended":
            return [("cancel", "不再需要")]
    if stage == "ended":
        return [("delete", "从列表删除")]
    return []


def card(status, row, now=None):
    """批准卡片（UX-02）：双方名称、地址、完整指纹、方向、范围、时长。指纹不截断。"""
    me = status.get("self", {})
    inbound = row.get("direction") == "in"
    peer = {"role": "来源（对方）" if inbound else "目的（对方）", "name": name_of(row.get("peer_name"), row.get("peer_ip"), row.get("peer")),
            "ip": row.get("peer_ip", ""), "fingerprint": row.get("peer_fingerprint") or "（没有这台设备的已验签身份）", "device_id": row.get("peer", "")}
    mine = {"role": "目的（本机）" if inbound else "来源（本机）", "name": name_of(me.get("name"), me.get("ip"), me.get("device_id")),
            "ip": me.get("ip", ""), "fingerprint": me.get("fingerprint", ""), "device_id": me.get("device_id", "")}
    if not row.get("has_rule"):
        cap = "中央策略没有覆盖这次访问的规则（不会放行）"
    elif row.get("cap_seconds", 0) == 0:
        cap = "中央上限：不限"
    else:
        cap = "中央上限：" + for_text(row["cap_seconds"])
    keys, note = allowed_durations(row)
    path = ""
    for p in status.get("peers") or []:
        if p.get("device_id") == row.get("peer") and p.get("related"):
            path = PATH_TEXT.get(p.get("path"), "") + "（本机观察）"
    return {
        "title": "访问申请",
        "id": row.get("request_id", ""),
        "revision": row.get("revision", 0),
        "digest": row.get("digest", ""),
        "headline": ("%s 想访问本机的" if inbound else "本机想访问 %s 的") % peer["name"],
        "scope": "%s/%s" % (row.get("proto"), row.get("port")),
        "direction": "入站（对方访问本机）" if inbound else "出站（本机访问对方）",
        "source": peer if inbound else mine,
        "destination": mine if inbound else peer,
        "hint": "名称可以改。请按指纹确认对方是你认识的那台设备。",
        "asked": "对方申请 " + for_text(row.get("seconds", 0)) if inbound else "申请 " + for_text(row.get("seconds", 0)),
        "cap": cap,
        "durations": keys,
        "duration_note": note,
        "default": default_duration(row),
        "stage": row.get("stage_text", ""),
        "span": span(row, now),
        "effective": "本机此刻放行" if row.get("effective") else "本机此刻不放行" + ("：" + row["reason"] if row.get("reason") else ""),
        "path": path,
        "can_decide": inbound and row.get("stage") == "wait_me" and bool(keys) and bool(row.get("digest")),
    }


def until_text(key, now=None):
    """选中某个时长后，卡片上显示的“到何时为止”。"""
    now = time.time() if now is None else now
    for k, sec, _ in DURATIONS:
        if k == key:
            return "一直有效，可随时撤回。" if sec == 0 else "到%s为止，可随时撤回。" % clock(now + sec, now)
    return ""


def approve_op(row, key):
    """构造批准操作。必须带操作者所见申请的修订号与摘要：其间申请变了，qiaod 会拒绝（T22）。"""
    keys, _ = allowed_durations(row)
    if key not in keys:
        raise ValueError("这个时长超出了可批准的范围")
    if not row.get("digest"):
        raise ValueError("这条申请没有可核对的摘要，不能批准")
    seconds = dict((k, s) for k, s, _ in DURATIONS)[key]
    return {"kind": "approve", "id": row["request_id"], "seconds": seconds,
            "expect_revision": row["revision"], "expect_digest": row["digest"]}


def simple_op(kind, row):
    """拒绝、撤回、取消、发出草稿、删除。收紧类操作不带修订与摘要：不该被“申请已变化”拦住。"""
    op = {"kind": kind, "id": row["request_id"], "seconds": 0}
    if kind == "delete":
        op["direction"] = row.get("direction", "")
    return op


def request_op(peer, proto, port, key, draft=False):
    if proto not in ("tcp", "udp"):
        raise ValueError("协议须为 tcp 或 udp")
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError("端口须为 1～65535 的数字") from None
    if not 1 <= port <= 65535:
        raise ValueError("端口须为 1～65535 的数字")
    if not str(peer).strip():
        raise ValueError("请选择要访问的设备")
    seconds = dict((k, s) for k, s, _ in DURATIONS).get(key)
    if seconds is None:
        raise ValueError("请选择时长")
    return {"kind": "draft" if draft else "request", "peer": str(peer).strip(), "proto": proto, "port": port, "seconds": seconds}


def tray_state(status, error=None):
    """托盘图标的状态与悬停文字。status 为 None 表示连不上 qiaod。"""
    if status is None:
        return TRAY_DOWN, "qiao · 未连接：" + (error or "本机服务没有运行，本机不放行任何访问")
    me = status.get("self", {})
    head = "qiao · %s · 策略 v%s" % (name_of(me.get("name"), me.get("ip"), me.get("device_id")), status.get("policy_version", 0))
    if not status.get("proof_valid_until") or status.get("proof_problem"):
        return TRAY_LIMITED, head + " · 中央状态证明不可用，业务访问全部暂停"
    if status.get("unfinished"):
        return TRAY_LIMITED, head + " · 有规则未能生效，相关范围保持阻断"
    if status.get("gateway") != "connected":
        return TRAY_LIMITED, head + " · 到网关的隧道不通（本机观察）"
    n = status.get("pending_in", 0)
    if n:
        return TRAY_ATTENTION, head + " · %d 条申请待我处理" % n
    return TRAY_OK, head + " · 已连接"


def menu(status, dnd=False):
    """托盘菜单项：(键, 文字, 是否可点)。"""
    items = []
    if status is None:
        items.append(("", "未连接本机服务", False))
    else:
        n = status.get("pending_in", 0)
        items.append(("pending", "待我处理　%d" % n, n > 0))
    items.append(("open", "打开管理窗", True))
    items.append(("request", "申请访问…", status is not None and status.get("caller") == "operate"))
    items.append(("dnd", "勿扰　" + ("开" if dnd else "关"), True))
    if status is not None:
        me = status.get("self", {})
        items.append(("", "%s · %s · 策略 v%s" % (name_of(me.get("name"), "", me.get("device_id")), me.get("ip", ""), status.get("policy_version", 0)), False))
    items.append(("quit", "退出托盘（不影响组网）", True))
    return items


def footer(status, now=None):
    """管理窗底部状态条：每一项带来源。"""
    if status is None:
        return [("本机服务", "未运行", "bad", "本机观察")]
    out = [("网关隧道", "已连接" if status.get("gateway") == "connected" else "不通", "ok" if status.get("gateway") == "connected" else "bad", "本机观察"),
           ("策略", "v%s" % status.get("policy_version", 0), "", "签名器签署")]
    if status.get("proof_valid_until") and not status.get("proof_problem"):
        out.append(("状态证明有效至", time.strftime("%H:%M:%S", time.localtime(status["proof_valid_until"])), "ok", "签名器签署"))
    else:
        out.append(("状态证明", "不可用：" + (status.get("proof_problem") or "尚未取得"), "bad", "本机观察"))
    if status.get("unfinished"):
        out.append(("规则下发", "未完成，相关范围保持阻断", "bad", "本机观察"))
    return out


def notification(event, status, locked):
    """把一条事件变成气泡。返回 None 表示不弹；否则 {title, body, action, urgent}。

    屏幕锁定时（或判断不了是否锁定时）只说“有待处理的组网事件”，不带对方、端口，也不带操作（OPS-04、T21）。
    """
    kind = event.get("kind")
    if kind not in ("request_new", "apply_failed", "proof", "path_down", "sync_failed") or event.get("resolved"):
        return None
    if locked:
        return {"title": "有待处理的组网事件", "body": "解锁后在 qiao 里查看。", "action": None, "urgent": False}
    if kind == "request_new":
        row = None
        for r in (status or {}).get("inbound") or []:
            if r.get("request_id") == event.get("subject"):
                row = r
        if row is None or row.get("stage") != "wait_me":
            return None
        return {"title": "%s 申请访问 %s/%s" % (name_of(row.get("peer_name"), row.get("peer_ip"), row.get("peer")), row.get("proto"), row.get("port")),
                "body": "申请 %s。点击查看完整指纹后再决定。" % for_text(row.get("seconds", 0)),
                "action": ("review", event.get("subject")), "urgent": False}
    return {"title": EVENT_TEXT[kind], "body": event.get("detail", ""), "action": ("open", ""), "urgent": kind in ("apply_failed", "proof")}


def dump(status, error=None, locked=True, events=()):
    """无图形环境下的文本输出（--dump）：托盘状态、两栏、气泡文字。排障与测试用。"""
    state, tip = tray_state(status, error)
    lines = ["托盘：%s（%s）" % (TRAY_TEXT[state], tip)]
    if status is None:
        return "\n".join(lines)
    lines.append("调用者角色：%s" % {"operate": "可操作", "read": "只读"}.get(status.get("caller"), "未知"))
    for title, key in (("我访问别人", "outbound"), ("别人访问我", "inbound")):
        rows = status.get(key) or []
        c = counts(rows)
        lines.append("%s · 全部 %d · 待处理 %d · 已允许 %d · 已结束 %d" % (title, c["all"], c["pending"], c["allowed"], c["ended"]))
        for r in rows:
            v = row_view(r)
            lines.append("  %s  %s  %s  [%s]  %s  〔%s〕  %s" % (v["id"], v["peer"], v["scope"], v["stage"], v["detail"], v["source"],
                                                           " / ".join(t for _, t in v["actions"])))
    for name, value, _, src in footer(status):
        lines.append("%s：%s〔%s〕" % (name, value, src))
    for e in events:
        n = notification(e, status, locked)
        if n:
            lines.append("气泡（%s）：%s｜%s" % ("锁屏" if locked else "已解锁", n["title"], n["body"]))
    return "\n".join(lines)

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
# 申请时默认选的时长：永久（直到任一方撤回）。负责人决定，见 ADR 0015；中央上限更短时以上限为准。
DEFAULT_REQUEST = "permanent"
# 申请说明（UX-02）的字符上限；字符规则由 qiaod 按显示名的规则核对。
NOTE_MAX = 200

SERVICES = {22: "SSH", 80: "HTTP", 443: "HTTPS", 3389: "远程桌面", 5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 8080: "HTTP", 11434: "模型服务"}

PATH_TEXT = {"direct": "直连", "relay": "经自有网关中继", "none": "没有可用数据路径", "idle": "尚未连接 · 发出申请时建立"}

# 全部端口（ADR 0016）：协议写 any、端口为 0。
PROTO_ANY = "any"
ALL_PORTS_TEXT = "全部端口"
ALL_PORTS_WARNING = "这是“全部端口”的申请：允许后，对方能访问这台电脑的全部 TCP 与 UDP 端口。"
ONLINE_TEXT = {"online": "近期在线", "stale": "状态陈旧", "unknown": "状态未知"}
# 健康项（NET-01，故障表 L385～391）。句子与 internal/ipc/health.go 相同。
RELAY_TEXT = {"available": ("可经网关中继", ""), "off": ("网关没有开启中继", "warn"), "unreachable": ("无法中继", "bad")}
NO_DATA_PATH = "没有可用数据路径：到网关隧道（UDP）不通，也没有直连；控制通路（HTTPS）正常。首版不能只靠 HTTPS 组网"
NO_DATA_PATH_FIX = "放行本机到网关隧道端口的 UDP 出站（只放行 HTTPS 的网络不受支持）；本机的拒绝与阻断照常可用"
# 存储故障（T12）。
# 运行中的组网网段冲突（规格 L220），与 internal/ipc 的 ConflictText、ConflictFix 同句。
CONFLICT_TEXT = "冲突范围内的对端暂停组网通信，发往它们的明文由出站保护挡住"
CONFLICT_FIX = "调整冲突的本机网络，或让管理员为组网换一个网段；冲突消失后自动恢复"
STORAGE_TEXT = {
    "gateway": ("网关存储故障：网关的库写不进，取不到新的状态证明", "由网关管理员腾出网关状态目录所在磁盘的空间或修复磁盘；恢复后自动补取"),
    "local": ("本机库写不进（磁盘已满或读写出错）：新的申请与批准暂停", "腾出本机状态目录所在磁盘的空间；恢复可写后自动继续。本机的拒绝与阻断照常生效"),
}
SERVICE_TEXT = {
    "open": "有服务应答",
    "refused": "对端主机拒绝连接（该端口没有服务在监听）",
    "timeout": "无响应（对端未放行、服务挂起或被对端防火墙丢弃）",
    "no_path": "没有可用数据路径",
    "not_allowed": "本机此刻不放行，未检查",
    "unsupported": "这种协议不支持连接检查",
}
# 状态类事件：未恢复期间显示“仍在发生”，并弹气泡（同类按设备与原因合并，见 qiaod）。
ONGOING = ("apply_failed", "proof", "sync_failed", "path_down", "halt", "storage", "audit", "conflict", "identity_mismatch")
EVENT_TEXT = {
    "request_new": "新的访问申请",
    "apply_failed": "规则未生效",
    "proof": "中央状态证明",
    "sync_failed": "同步失败",
    "path_down": "持续断线",
    "ipc_denied": "越权尝试",
    "halt": "全部暂停",
    "storage": "存储故障",
    "audit": "审计日志",
    "conflict": "网段冲突",
    "identity_mismatch": "身份不符",
    "otp_approved": "凭动态码允许",
    "otp_locked": "动态码已锁定",
    "otp_refused": "动态码未通过",
}

# 一次性记录：发生过就记一条，没有“恢复”一说；不计入事件页签上的未处理条数。
RECORDS = ("ipc_denied", "otp_approved", "otp_locked", "otp_refused")
# 凭动态码批准相关、要让本机的人知道的事（勘误 D4）：不是人点的批准、动态码途径被锁定（目的端），
# 以及自己带码发出的申请没有通过（来源端：申请窗早已关掉，不提醒就只能去翻事件页）。各弹一次气泡。
OTP_NOTIFY = ("otp_approved", "otp_locked", "otp_refused")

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
    # 与 control.DurationText 同一种写法：小时、分钟、秒三段，空格分隔，为零的段不写。
    seconds = int(seconds)
    if seconds <= 0:
        return "0 秒"
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return " ".join(t for n, t in ((h, "%d 小时" % h), (m, "%d 分钟" % m), (s, "%d 秒" % s)) if n)


def scope_text(proto, port):
    """协议端口的短写法：tcp/22；全部端口写成文字。"""
    if proto == PROTO_ANY:
        return ALL_PORTS_TEXT
    return "%s/%s" % (proto, port)


def target(proto, port):
    if proto == PROTO_ANY:
        return ALL_PORTS_TEXT + "（TCP 与 UDP）"
    s = "%s/%d" % (proto, port)
    if proto == "tcp" and port in SERVICES:
        return "%s · %s" % (SERVICES[port], s)
    return s


def fp_wrap(fp):
    """把完整指纹排成整齐的两行（在第 8 组之后换行），不截断、不改内容。只用于显示。"""
    head, sep, body = (fp or "").partition(":")
    groups = body.split("-")
    if not sep or len(groups) != 16:
        return fp or ""
    return "%s:%s-\n%s" % (head, "-".join(groups[:8]), "-".join(groups[8:]))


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
                        scope_text(r.get("proto", ""), r.get("port", "")), str(r.get("port", ""))]).lower()
        if q in hay:
            out.append(r)
    return out


# 上限比最短一档（1 小时）还短时的唯一选项：按上限批准。
LIMIT_KEY = "limit"


def _limit(row):
    """可批准的最长时长（秒，0 = 不限）与它的来由。"""
    limit = row.get("seconds", 0)
    cap = row.get("cap_seconds", 0)
    if row.get("has_rule") and cap != 0 and (limit == 0 or cap < limit):
        return cap, "中央策略上限 " + for_text(cap)
    return limit, ("对方申请 " + for_text(limit) if limit != 0 else "")


def duration_options(row):
    """卡片上的时长选项 (键, 秒, 文字)。固定四档之外，上限比 1 小时还短时加一档“按上限”，否则这样的申请没法批准。"""
    limit, _ = _limit(row)
    if limit != 0 and limit < DURATIONS[0][1]:
        return [(LIMIT_KEY, limit, for_text(limit))] + DURATIONS
    return list(DURATIONS)


def allowed_durations(row):
    """在中央上限与申请时长之内可批准的选项；返回 (选项键列表, 说明)。与 qiaoctl 相同（UX-06）。"""
    limit, note = _limit(row)
    keys = [k for k, sec, _ in duration_options(row) if limit == 0 or (sec != 0 and sec <= limit)]
    if note and len(keys) < len(DURATIONS):
        note = "更长的选项不可选：" + note
    else:
        note = ""
    return keys, note


def default_duration(row):
    """默认选中对方申请的时长（在可选范围内），否则选可选项里最长的。"""
    keys, _ = allowed_durations(row)
    for k, sec, _ in duration_options(row):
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
    if seconds >= 86400:
        return "%d 天 %d 小时" % (seconds // 86400, seconds % 86400 // 3600)
    if seconds >= 3600:
        return "%d 小时 %d 分" % (seconds // 3600, seconds % 3600 // 60)
    if seconds >= 60:
        return "%d 分钟" % (seconds // 60)
    return "%d 秒" % seconds


def safe_deadline(status, now=None):
    """控制面离线时：已建连接靠本机已验证的证明运行到它的截止。没有有效证明时为空。"""
    now = time.time() if now is None else now
    end = status.get("proof_valid_until") or 0
    if not end or status.get("proof_problem") or end <= now:
        return ""
    return "已建连接可用到安全截止 %s（剩余 %s）" % (time.strftime("%H:%M:%S", time.localtime(end)), left(end - now))


def signer_late(status, now=None):
    """签名器可能停机：证明多久没续签、还剩多久业务全部暂停。"""
    now = time.time() if now is None else now
    text = "签名器可能停机：证明已 %s没有续签" % left(now - (status.get("proof_issued_at") or now))
    end = status.get("proof_valid_until") or 0
    if end > now:
        text += "，%s后业务访问全部暂停" % left(end - now)
    return text


def audit_text(status):
    """审计队列最要紧的一种情况与处置（AUD-04、规格 L322）：(文字, 处置, 色调)；都正常时文字为空。"""
    a = (status or {}).get("audit") or {}
    if a.get("full"):
        return ("本地已无法记账：审计队列已满，新的申请与批准暂停；已生效的授权、拒绝与撤回照常",
                "恢复与网关的同步后自动上传并腾出队列；也可调大 qiaod 的 --audit-max-bytes", "bad")
    if a.get("rejected"):
        return ("网关拒收本机的审计日志（%s），被拒的批次留在本机每轮重试，业务不受影响" % a["rejected"],
                "请网关管理员在网站“审计”页查看拒收诊断；原因是签发时间在将来时，先校准本机时钟", "warn")
    if a.get("backlog"):
        text = "中央积压：%d 批审计日志没有传到网关" % a.get("unsent", 0)
        if a.get("oldest"):
            text += "（最早 %s）" % time.strftime("%m-%d %H:%M", time.localtime(a["oldest"]))
        return text, "网关恢复接收后自动补传；请网关管理员检查网关存储", "warn"
    if a.get("warn") and a.get("max_bytes"):
        return ("审计队列即将满：已用 %d%%，%d 批没有传到网关" % (a.get("bytes", 0) * 100 // a["max_bytes"], a.get("unsent", 0)),
                "恢复与网关的同步后自动上传；满了以后新的申请与批准会暂停", "warn")
    return "", "", ""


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
        "scope": "%s · %s" % (row.get("peer_ip") or row.get("peer", ""), scope_text(row.get("proto"), row.get("port"))),
        "stage": row.get("stage_text") or row.get("stage", ""),
        "tone": tone,
        "detail": detail,
        "source": source_of(row),
        "actions": row_buttons(row),
    }


def shorten_options(row, now=None):
    """缩短时可选的时长（从现在起再放行多久，UX-07）：与批准同一组选项，只列比现在的截止更早的。"""
    now = time.time() if now is None else now
    end = row.get("not_after", 0)
    return [k for k, sec, _ in DURATIONS if sec and (end == 0 or now + sec < end)]


def row_actions(row, now=None):
    """这一行此刻能做的操作：(键, 文字)。能否执行最终由 qiaod 按调用者账户判定。"""
    stage, inbound = row.get("stage"), row.get("direction") == "in"
    if inbound:
        if stage == "wait_me":
            return [("review", "查看并处理")]
        if stage in ("allowed", "suspended", "wait_notify") and shorten_options(row, now):
            return [("shorten", "缩短"), ("withdraw", "立即阻断")]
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


def row_buttons(row):
    """一行上的全部按钮：能做的操作，加上“详情”（只读，谁都能看；待我处理的行已有“查看并处理”）。"""
    acts = row_actions(row)
    if not any(k == "review" for k, _ in acts):
        acts = acts + [("detail", "详情")]
    return acts


def confirm_text(key, row):
    """需要先问一句再做的操作：(标题, 说明, 按钮文字)；不需要确认时返回 None。

    只对“放弃已有的东西”问：不再需要一条已允许的访问、从列表删除记录。
    立即阻断是收紧操作，要快，不加确认；撤回尚未批准的申请也不问。
    """
    who = name_of(row.get("peer_name"), row.get("peer_ip"), row.get("peer"))
    scope = scope_text(row.get("proto"), row.get("port"))
    if key == "cancel" and row.get("stage") in ("allowed", "suspended"):
        return ("不再需要这条访问？", "本机到 %s 的 %s 会立即停止放行。以后再要访问，需要重新申请并等对方同意。" % (who, scope), "不再需要")
    if key == "delete":
        return ("从列表删除这条记录？", "只删除本机列表里这条已结束的记录（%s · %s），不影响任何正在生效的访问。" % (who, scope), "删除")
    return None


DONE_TEXT = {
    "request": "申请已发出，等对方在自己的设备上同意。",
    "draft": "已存为草稿，还没有发出。",
    "submit": "申请已发出，等对方在自己的设备上同意。",
    "approve": "已允许。本机规则生效后对方才连得上，状态见“别人访问我”。",
    "deny": "已拒绝这条申请。",
    "withdraw": "已阻断：本机不再放行这条访问。",
    "shorten": "已缩短：到点本机停止放行，对方收到更新的回执后显示同一截止。",
    "cancel": "已撤回。",
    "delete": "已从列表删除。",
    "edit": "已修改。",
}


def done_text(op):
    """一次操作成功后在窗口里说的一句话。"""
    op = op or {}
    if op.get("otp") and op.get("kind") in ("request", "submit"):
        return "申请已发出，已附动态码：通过后这一行直接变为已允许；没通过则照常等对方处理，见事件页。"
    return DONE_TEXT.get(op.get("kind"), "已完成。")


def check_text(result):
    """连接检查的结果写成一句话（本机观察）。"""
    state = (result or {}).get("state") or ((result or {}).get("service") or {}).get("state")
    return "连接检查：" + SERVICE_TEXT.get(state, "已完成，结果见这一行") + "（本机观察）"


def check_tone(result):
    state = (result or {}).get("state") or ((result or {}).get("service") or {}).get("state")
    return "ok" if state == "open" else "warn"


def empty_text(column, flt, query, has_peers, can_operate):
    """列表为空时说明原因与下一步，而不是只写“没有内容”。"""
    if query:
        return "没有符合“%s”的条目。清空查找框可看到全部。" % query
    if flt == "pending":
        return "没有等待处理的申请。" if column == "inbound" else "没有等待对方处理的申请。"
    if flt == "allowed":
        return "此刻没有已允许的访问。"
    if flt == "ended":
        return "没有已结束的记录。"
    if column == "inbound":
        return "还没有人申请访问本机。有人申请时，这里和托盘图标会提示你；你同意之前本机不放行。"
    if not has_peers:
        return "中央策略里还没有与本机相关的规则，所以没有可申请的设备。规则由管理员在后台网站提出、签署后生效。"
    if not can_operate:
        return "还没有出站申请。当前账户只能查看；发出申请需属于 qiao-operator 组。"
    return "还没有出站申请。点右上角“申请访问…”（Ctrl+N）选择设备与端口。"


def alerts(status):
    """本机的异常与处置，每条一行，显示在“设备”页本机一栏：没有数据路径、网段冲突、存储故障、审计队列。都正常时为空。"""
    status = status or {}
    out = []
    if status.get("no_data_path"):
        out.append(NO_DATA_PATH + "。" + NO_DATA_PATH_FIX)
    if status.get("conflict"):
        out.append("组网网段冲突：" + status["conflict"] + "。" + CONFLICT_TEXT + "。" + CONFLICT_FIX)
    if status.get("storage") in STORAGE_TEXT:
        out.append("。".join(STORAGE_TEXT[status["storage"]]))
    text, fix, _ = audit_text(status)
    if text:
        out.append(text + "。" + fix)
    return "\n".join(out)


def devices(status, now=None):
    """“设备”页：本机身份，以及本机看得到的每台设备的路径与在线状态，各带来源（UX-01、UX-04）。"""
    now = time.time() if now is None else now
    me = (status or {}).get("self", {})
    mine = {"name": name_of(me.get("name"), me.get("ip"), me.get("device_id")), "ip": me.get("ip", ""), "device_id": me.get("device_id", ""),
            "fingerprint": me.get("fingerprint", ""), "cert_fingerprint": me.get("cert_fingerprint", ""),
            "alert": alerts(status)}
    peers = []
    for p in (status or {}).get("peers") or []:
        related = bool(p.get("related"))
        reason = ""
        if related:
            path = PATH_TEXT.get(p.get("path"), "路径未知")
            tone = {"direct": "ok", "relay": "ok", "none": "bad"}.get(p.get("path"), "off")
            if p.get("since") and p.get("path") != "idle":
                path += " · 自 " + clock(p["since"], now)
            if p.get("path") == "none" and p.get("reason"):
                # 最近的失败原因与重试状态（规格 L328、故障表第 3 行）
                reason = p["reason"] + (" · 每 %d 秒自动重试" % p["retry"] if p.get("retry") else "")
        else:
            path, tone = "仅在成员目录里：没有规则，不能申请，也没有数据路径", "off"
        online = ONLINE_TEXT.get(p.get("online"), "状态未知")
        if p.get("online_at"):
            online += " · " + clock(p["online_at"], now)
        grants = {"out": [], "in": []}
        for key, col in (("out", "outbound"), ("in", "inbound")):
            for r in (status or {}).get(col) or []:
                if r.get("peer") != p.get("device_id") or r.get("stage") == "ended":
                    continue
                v = row_view(r, now)
                text = v["stage"]
                if r.get("stage") in ALLOWED and r.get("not_before"):
                    text = span(r, now)
                grants[key].append({"scope": scope_text(r.get("proto"), r.get("port")), "text": text, "tone": v["tone"],
                                    "allowed": r.get("stage") == "allowed", "id": r.get("request_id", "")})
        peers.append({"out": grants["out"], "in": grants["in"],
                      "name": name_of(p.get("name"), p.get("ip"), p.get("device_id")), "ip": p.get("ip", ""), "device_id": p.get("device_id", ""),
                      "fingerprint": p.get("fingerprint") or "（没有这台设备的已验签身份）", "related": related,
                      "path": path, "path_tone": tone, "path_source": "本机观察", "reason": reason,
                      "online": online, "online_tone": {"online": "ok", "stale": "warn"}.get(p.get("online"), "off"), "online_source": "网关上报"})
    peers.sort(key=lambda x: (not x["related"], x["name"]))
    return {"self": mine, "peers": peers}


def search_devices(peers, text):
    q = text.strip().lower()
    if not q:
        return list(peers)
    return [p for p in peers if q in " ".join([p["name"], p["ip"], p["device_id"], p["fingerprint"]]).lower()]


def merge_events(known, new):
    """把新取到的事件并进已有列表：同一事件（同 id）只留最新的一份，按最近更新排在前。"""
    by = {}
    for e in list(known) + list(new):
        key = e.get("id") or ("seq", e.get("seq"))
        if key not in by or e.get("seq", 0) >= by[key].get("seq", 0):
            by[key] = e
    return sorted(by.values(), key=lambda e: (e.get("updated") or e.get("created") or 0, e.get("seq", 0)), reverse=True)[:200]


def inbox(events, status=None, now=None):
    """事件收件箱（OPS-04）：新的申请、规则未生效、证明异常、同步失败、持续断线、越权尝试、身份不符等。

    每条给出：时间、标题、说明、是否已恢复、可打开的申请编号。来源都是本机服务的记录。
    """
    now = time.time() if now is None else now
    names = {}
    for p in (status or {}).get("peers") or []:
        names[p.get("device_id")] = name_of(p.get("name"), p.get("ip"), p.get("device_id"))
    rows = {r.get("request_id"): r for r in (status or {}).get("inbound") or []}
    out = []
    for e in events:
        kind = e.get("kind", "")
        resolved = bool(e.get("resolved"))
        tone = "off" if resolved else {"request_new": "warn", "apply_failed": "bad", "proof": "bad", "ipc_denied": "bad", "halt": "bad",
                                       "storage": "bad", "conflict": "bad", "identity_mismatch": "bad", "otp_approved": "off"}.get(kind, "warn")
        detail = e.get("detail", "")
        subject = e.get("subject", "")
        open_id = ""
        if kind == "request_new":
            r = rows.get(subject)
            if r is not None:
                detail = "%s 申请访问本机的 %s" % (name_of(r.get("peer_name"), r.get("peer_ip"), r.get("peer")), scope_text(r.get("proto"), r.get("port")))
                if r.get("stage") == "wait_me":
                    open_id = subject
                else:
                    resolved, tone = True, "off"
        elif subject in names and names[subject] not in detail:
            detail = (names[subject] + "：" + detail) if detail else names[subject]
        state = "已恢复" if e.get("resolved") else ("已处理" if resolved else "未处理" if kind == "request_new" else "仍在发生" if kind in ONGOING else "已记录")
        if e.get("count", 1) > 1:
            detail += "（共 %d 次）" % e["count"]
        out.append({"id": e.get("id", 0), "kind": kind, "title": EVENT_TEXT.get(kind, kind), "detail": detail, "tone": tone, "state": state,
                    "time": clock(e.get("updated") or e.get("created") or 0, now), "resolved": resolved, "open": open_id, "source": "本机记录"})
    return out


def open_count(events, status=None):
    """收件箱里还没恢复、没处理的条数，显示在页签上。"""
    return sum(1 for x in inbox(events, status) if not x["resolved"] and x["kind"] not in RECORDS)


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
            if p.get("path") == "none" and p.get("reason"):
                path += "：" + p["reason"]
    return {
        "title": "访问申请" if inbound and row.get("stage") == "wait_me" else "访问详情",
        "id": row.get("request_id", ""),
        "revision": row.get("revision", 0),
        "digest": row.get("digest", ""),
        "headline": ("%s 想访问本机的" if inbound else "本机想访问 %s 的") % peer["name"],
        # 常见端口写出服务名（“SSH · tcp/22”），与 qiaoctl 的卡片一致；全部端口另有警示，不加括注。
        "scope": scope_text(row.get("proto"), row.get("port")) if row.get("proto") == PROTO_ANY else target(row.get("proto"), int(row.get("port", 0))),
        "direction": "入站（对方访问本机）" if inbound else "出站（本机访问对方）",
        "source": peer if inbound else mine,
        "destination": mine if inbound else peer,
        "hint": "名称可以改。请按指纹确认对方是你认识的那台设备。",
        "note": row.get("note", ""),
        "note_source": "对方写的说明（只供参考，核对以名称、地址与指纹为准）" if inbound else "本机写的说明",
        "warning": ALL_PORTS_WARNING if inbound and row.get("proto") == PROTO_ANY and row.get("stage") == "wait_me" else "",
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


def until_text(key, now=None, row=None):
    """选中某个时长后，卡片上显示的“到何时为止”。"""
    now = time.time() if now is None else now
    for k, sec, _ in (duration_options(row) if row is not None else DURATIONS):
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
    seconds = dict((k, s) for k, s, _ in duration_options(row))[key]
    return {"kind": "approve", "id": row["request_id"], "seconds": seconds,
            "expect_revision": row["revision"], "expect_digest": row["digest"]}


def shorten_view(row, now=None):
    """缩短窗要显示的内容。"""
    now = time.time() if now is None else now
    who = name_of(row.get("peer_name"), row.get("peer_ip"), row.get("peer"))
    end = row.get("not_after", 0)
    cur = "永久（直到撤回）" if end == 0 else "到%s为止（剩 %s）" % (clock(end, now), left(end - now))
    keys = shorten_options(row, now)
    return {
        "headline": "%s 访问本机 %s" % (who, scope_text(row.get("proto"), row.get("port"))),
        "current": "现在：" + cur,
        "note": "从现在起再放行多久。到点新旧连接一起停止，对方随后收到更新的回执；要延长须由对方重新申请。",
        "keys": keys,
        "default": keys[-1] if keys else None,
    }


def shorten_until(key, now=None):
    """缩短窗里选中某个时长后的新截止。"""
    now = time.time() if now is None else now
    sec = dict((k, s) for k, s, _ in DURATIONS).get(key)
    return "缩短后：到%s为止" % clock(now + sec, now) if sec else ""


def shorten_op(row, key, now=None):
    """构造缩短操作。收紧类操作，不带修订与摘要。"""
    if key not in shorten_options(row, now):
        raise ValueError("只能缩短：这个时长不比现在的截止更早")
    return {"kind": "shorten", "id": row["request_id"], "seconds": dict((k, s) for k, s, _ in DURATIONS)[key]}


def simple_op(kind, row):
    """拒绝、撤回、取消、发出草稿、删除。收紧类操作不带修订与摘要：不该被“申请已变化”拦住。"""
    op = {"kind": kind, "id": row["request_id"], "seconds": 0}
    if kind == "delete":
        op["direction"] = row.get("direction", "")
    return op


OTP_DIGITS = 6


def request_op(peer, proto, port, key, draft=False, all_ports=False, note="", otp=""):
    if all_ports:
        proto, port = PROTO_ANY, 0
    else:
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
    op = {"kind": "draft" if draft else "request", "peer": str(peer).strip(), "proto": proto, "port": port, "seconds": seconds}
    note = (note or "").strip()
    if len(note) > NOTE_MAX:
        raise ValueError("说明最多 %d 个字" % NOTE_MAX)
    if note:
        op["note"] = note
    # 目的设备的动态码（勘误 D4）：只随发出的申请送一次；全部端口须由对方的人查看后批准（ADR 0016）。
    otp = (otp or "").strip()
    if otp:
        if draft:
            raise ValueError("草稿不发出，不能带动态码；发出时再填")
        if all_ports:
            raise ValueError("全部端口不能凭动态码批准，须由对方查看后批准；请去掉动态码或填具体端口")
        if len(otp) != OTP_DIGITS or not (otp.isascii() and otp.isdigit()):
            raise ValueError("动态码须为 %d 位数字" % OTP_DIGITS)
        op["otp"] = otp
    return op


ANY_DEVICE = "*"


def _rule_rank(rule, src, dst, proto, port):
    """一条中央规则对一次申请的匹配优先级；不匹配为 -1。与 qiaod 的判定相同（core.Rule.rank）：
    端口相同优先于“该协议任意端口”，后者优先于 any/0；指名设备的优先于“任意设备”。"""
    rs, rd, rp, rport = rule.get("src"), rule.get("dst"), rule.get("proto"), int(rule.get("port") or 0)
    if src == dst or rp not in ("tcp", "udp", PROTO_ANY) or (rp == PROTO_ANY and rport != 0):
        return -1
    if rs not in (src, ANY_DEVICE) or rd not in (dst, ANY_DEVICE):
        return -1
    n = 0
    if rp == PROTO_ANY:
        pass
    elif proto == PROTO_ANY or rp != proto:
        return -1
    elif rport == 0:
        n = 4
    elif rport == port:
        n = 8
    else:
        return -1
    return n + (2 if rs == src else 0) + (1 if rd == dst else 0)


def match_rule(rules, src, dst, proto, port):
    """适用于这次申请的中央规则（优先级最高的一条；同级取靠前的）；没有则 None。"""
    best, rank = None, -1
    for r in rules or []:
        n = _rule_rank(r, src, dst, proto, port)
        if n > rank:
            best, rank = r, n
    return best


def limit_text(max_seconds):
    return "单次至多 " + for_text(max_seconds) if max_seconds else "可永久"


def requestable(status, peer):
    """本机可以向 peer 申请什么（ADR 0015 修订：申请窗的端口可点选）。依据是本机策略视图里的中央规则
    （status 的 central_rules）；它只决定可以申请什么，放行仍要对方同意，最终判定在 qiaod。

    返回 None：状态里没有 central_rules（旧版 qiaod），界面照旧让人手填。否则返回：
      ports  中央规则点名的端口，每项 {proto, port, text, limit, state}；state 是这个端口现有出站记录的阶段文字，没有为空
      free   {"tcp": 上限文字或 None, "udp": …}：该协议可以手填任意单个端口时给出上限文字
      all    可以申请“全部端口”时给出上限文字，否则 None
    """
    rules = (status or {}).get("central_rules")
    if rules is None:
        return None
    me = (status.get("self") or {}).get("device_id", "")
    # 适用于“本机 → peer”的规则：范围写法合规，来源是本机或任意设备，目的是 peer 或任意设备。
    mine = [r for r in rules if _rule_rank(r, me, peer, PROTO_ANY if r.get("proto") == PROTO_ANY else r.get("proto"), int(r.get("port") or 0) or 1) >= 0]
    state = {}
    for r in status.get("outbound") or []:
        if r.get("peer") == peer and r.get("stage") != "ended":
            state.setdefault((r.get("proto"), int(r.get("port") or 0)), r.get("stage_text", ""))
    ports, seen = [], set()
    for r in mine:
        proto, port = r.get("proto"), int(r.get("port") or 0)
        if proto == PROTO_ANY or port == 0 or (proto, port) in seen:
            continue
        seen.add((proto, port))
        best = match_rule(rules, me, peer, proto, port)
        ports.append({"proto": proto, "port": port, "text": target(proto, port), "limit": limit_text(best.get("max_seconds", 0)),
                      "state": state.get((proto, port), "")})
    ports.sort(key=lambda x: (x["proto"], x["port"]))
    free = {}
    for proto in ("tcp", "udp"):
        # 手填任意端口：要有“该协议任意端口”或 any/0 的规则。上限取不点名端口时适用的那条。
        wild = [r for r in mine if (r.get("proto") == proto and int(r.get("port") or 0) == 0) or r.get("proto") == PROTO_ANY]
        best = match_rule(wild, me, peer, proto, 1) if wild else None
        free[proto] = limit_text(best.get("max_seconds", 0)) if best else None
    best = match_rule(rules, me, peer, PROTO_ANY, 0)
    return {"ports": ports, "free": free, "all": limit_text(best.get("max_seconds", 0)) if best else None}


def request_allowed(choices, proto, port, all_ports=False):
    """按 requestable 的结果预先核对一次申请；返回不能申请的原因，能申请为空串。choices 为 None 时不核对。"""
    if choices is None:
        return ""
    if all_ports:
        return "" if choices["all"] else "中央策略没有允许向这台设备申请全部端口。"
    try:
        port = int(port)
    except (TypeError, ValueError):
        return ""  # 交给 request_op 报端口不合法
    if choices["free"].get(proto) or any((c["proto"], c["port"]) == (proto, port) for c in choices["ports"]):
        return ""
    if choices["ports"]:
        return "中央策略没有允许向这台设备申请 %s/%s：可申请的端口见上面的按钮。" % (proto, port)
    return "中央策略没有允许向这台设备申请 %s/%s。" % (proto, port)


DUP_TEXT = "这台设备的这个端口已有有效授权，不另行申请：已定位到原来那条。"


def duplicate_of(status, op):
    """新建申请之前：同一对端、协议与端口已有“已允许”的出口记录时，返回那条的编号（UX-03“直接定位原行”）。

    与 qiaod 的判定相同（grants.Book.CheckNotAllowed）：只看已允许的，申请中的重复不拦。
    """
    if not op or op.get("kind") not in ("request", "draft"):
        return None
    for r in (status or {}).get("outbound") or []:
        if r.get("state") == "allowed" and (r.get("peer"), r.get("proto"), r.get("port")) == (op.get("peer"), op.get("proto"), op.get("port")):
            return r.get("request_id")
    return None


def duplicate_id(message):
    """本机状态还没刷新时由 qiaod 拒绝（409）：消息末尾是原来那条的编号。"""
    if "已有有效授权" not in (message or ""):
        return None
    return message.rsplit("：", 1)[-1].strip() or None


def tray_state(status, error=None, now=None):
    """托盘图标的状态与悬停文字。status 为 None 表示连不上 qiaod。"""
    if status is None:
        return TRAY_DOWN, "qiao · 未连接：" + (error or "本机服务没有运行，本机不放行任何访问")
    me = status.get("self", {})
    head = "qiao · %s · 策略 v%s" % (name_of(me.get("name"), me.get("ip"), me.get("device_id")), status.get("policy_version", 0))
    if status.get("halt"):
        return TRAY_LIMITED, head + " · 业务访问全部暂停：" + status["halt"]
    if not status.get("proof_valid_until") or status.get("proof_problem"):
        return TRAY_LIMITED, head + " · 中央状态证明不可用，业务访问全部暂停"
    if status.get("unfinished"):
        return TRAY_LIMITED, head + " · 有规则未能生效，相关范围保持阻断"
    if status.get("conflict"):
        return TRAY_LIMITED, head + " · 组网网段冲突：" + status["conflict"]
    if status.get("no_data_path"):
        # 只通 HTTPS：不说“已连接”（NET-01“不宣称仅凭 HTTPS 登录成功即可组网”）。
        return TRAY_LIMITED, head + " · 没有可用数据路径（控制通路正常；首版不能只靠 HTTPS 组网）"
    if status.get("control") == "offline":
        deadline = safe_deadline(status, now)
        return TRAY_LIMITED, head + " · 控制面离线" + ("；" + deadline if deadline else "")
    if status.get("storage") == "gateway":
        deadline = safe_deadline(status, now)
        return TRAY_LIMITED, head + " · " + STORAGE_TEXT["gateway"][0] + ("；" + deadline if deadline else "")
    if status.get("storage") == "local":
        return TRAY_LIMITED, head + " · " + STORAGE_TEXT["local"][0]
    if status.get("gateway") != "connected":
        return TRAY_LIMITED, head + " · 到网关的隧道不通（本机观察）"
    if status.get("signer") == "late":
        return TRAY_LIMITED, head + " · " + signer_late(status, now)
    if (status.get("audit") or {}).get("full"):
        return TRAY_LIMITED, head + " · 本地已无法记账，新的申请与批准暂停"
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
    items.append(("events", "事件", status is not None))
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
    now = time.time() if now is None else now
    up = status.get("gateway") == "connected"
    gw, tone = ("已连接", "ok") if up else ("不通", "bad")
    relay, relay_tone = RELAY_TEXT.get(status.get("relay"), ("", ""))
    if relay:
        gw += " · " + relay
        tone = "warn" if up and relay_tone else tone
    control = {"online": ("在线", "ok"), "offline": ("离线", "bad")}.get(status.get("control"), ("尚未同步", ""))
    end = status.get("proof_valid_until") or 0
    if status.get("control") == "offline" and safe_deadline(status, now):
        control = ("离线 · 安全截止 " + time.strftime("%H:%M:%S", time.localtime(end)), "bad")
    elif status.get("control") == "online" and status.get("storage") == "gateway":
        control = ("在线 · 网关存储故障", "bad")
    out = [("网关隧道", gw, tone, "本机观察"), ("控制面", control[0], control[1], "本机观察"),
           ("策略", "v%s" % status.get("policy_version", 0), "", "签名器签署")]
    if status.get("proof_valid_until") and not status.get("proof_problem"):
        until = time.strftime("%H:%M:%S", time.localtime(status["proof_valid_until"]))
        if status.get("signer") == "late":
            out.append(("状态证明有效至", until + " · 签名器可能停机", "warn", "签名器签署"))
        else:
            out.append(("状态证明有效至", until, "ok", "签名器签署"))
    else:
        out.append(("状态证明", "不可用：" + (status.get("proof_problem") or "尚未取得"), "bad", "本机观察"))
    if status.get("no_data_path"):
        out.append(("数据路径", "没有：只通 HTTPS，首版不能只靠 HTTPS 组网", "bad", "本机观察"))
    if status.get("storage") == "local":
        out.append(("本机库", "写不进：新的申请与批准暂停", "bad", "本机观察"))
    a = status.get("audit") or {}
    if a.get("full"):
        out.append(("审计日志", "本地已无法记账：新的申请与批准暂停", "bad", "本机观察"))
    elif a.get("rejected"):
        out.append(("审计日志", "网关拒收，留在本机重试", "warn", "本机观察"))
    elif a.get("backlog"):
        out.append(("审计日志", "中央积压 %d 批，没有传到网关" % a.get("unsent", 0), "warn", "本机观察"))
    elif a.get("warn") and a.get("max_bytes"):
        out.append(("审计日志", "队列即将满 · 已用 %d%%" % (a.get("bytes", 0) * 100 // a["max_bytes"]), "warn", "本机观察"))
    if status.get("halt"):
        out.append(("业务访问", "全部暂停：" + status["halt"], "bad", "本机观察"))
    if status.get("conflict"):
        out.append(("组网网段", "冲突：冲突范围内的对端暂停组网通信", "bad", "本机观察"))
    if status.get("unfinished"):
        out.append(("规则下发", "未完成，相关范围保持阻断", "bad", "本机观察"))
    me = status.get("self", {})
    if me.get("cert_warn") and me.get("cert_not_after"):
        # 证书快到期：续证在签发端做，本机领到后自动换上（T19）。
        out.append(("隧道证书", "%s 到期，请联系管理员续证" % time.strftime("%m-%d %H:%M", time.localtime(me["cert_not_after"])), "warn", "本机观察"))
    return out


def notification(event, status, locked):
    """把一条事件变成气泡。返回 None 表示不弹；否则 {title, body, action, urgent}。

    屏幕锁定时（或判断不了是否锁定时）只说“有待处理的组网事件”，不带对方、端口，也不带操作（OPS-04、T21）。
    """
    kind = event.get("kind")
    if kind not in ("request_new",) + ONGOING + OTP_NOTIFY or event.get("resolved"):
        return None
    if locked:
        # 动态码的几种只是记录，没有要处理的事：锁屏时同样不带内容，只是不说“待处理”。
        title = "有新的组网事件" if kind in OTP_NOTIFY else "有待处理的组网事件"
        return {"title": title, "body": "解锁后在 qiao 里查看。", "action": None, "urgent": False}
    if kind == "request_new":
        row = None
        for r in (status or {}).get("inbound") or []:
            if r.get("request_id") == event.get("subject"):
                row = r
        if row is None or row.get("stage") != "wait_me":
            return None
        return {"title": "%s 申请访问 %s" % (name_of(row.get("peer_name"), row.get("peer_ip"), row.get("peer")), scope_text(row.get("proto"), row.get("port"))),
                "body": "申请 %s。点击查看完整指纹后再决定。" % for_text(row.get("seconds", 0)),
                "action": ("review", event.get("subject")), "urgent": False}
    return {"title": EVENT_TEXT[kind], "body": event.get("detail", ""), "action": ("open", ""),
            "urgent": kind in ("apply_failed", "proof", "halt", "storage", "conflict", "identity_mismatch")}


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
                                                           " / ".join(t for k, t in v["actions"] if k != "detail")))
    for name, value, _, src in footer(status):
        lines.append("%s：%s〔%s〕" % (name, value, src))
    for e in events:
        n = notification(e, status, locked)
        if n:
            lines.append("气泡（%s）：%s｜%s" % ("锁屏" if locked else "已解锁", n["title"], n["body"]))
    return "\n".join(lines)

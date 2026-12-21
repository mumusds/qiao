import unittest

from qiao_tray import model
from qiao_tray.tests import fixture

NOW = 1_800_000_000


class ModelTest(unittest.TestCase):
    def test_left(self):
        self.assertEqual(model.left(7 * 86400), "7 天 0 小时")
        self.assertEqual(model.left(86400 + 3 * 3600 + 59), "1 天 3 小时")
        self.assertEqual(model.left(2 * 3600 + 5 * 60), "2 小时 5 分")
        self.assertEqual(model.left(90), "1 分钟")
        self.assertEqual(model.left(-5), "0 秒")

    def setUp(self):
        self.st = fixture.status(NOW)
        self.pending = self.st["inbound"][0]

    def test_tray_state(self):
        self.assertEqual(model.tray_state(None)[0], model.TRAY_DOWN)
        self.assertEqual(model.tray_state(self.st)[0], model.TRAY_ATTENTION)
        self.st["pending_in"] = 0
        self.assertEqual(model.tray_state(self.st)[0], model.TRAY_OK)
        self.st["gateway"] = "unreachable"
        self.assertEqual(model.tray_state(self.st)[0], model.TRAY_LIMITED)
        # 没有状态证明比“有待处理”更要紧：业务全部暂停。
        st = fixture.status(NOW)
        st["proof_valid_until"] = 0
        state, tip = model.tray_state(st)
        self.assertEqual(state, model.TRAY_LIMITED)
        self.assertIn("暂停", tip)

    def test_health(self):
        """健康项（NET-01，故障表 L385～391）：中继健康与路径分开；控制面离线写安全截止；签名器停机写剩余；
        只通 HTTPS 时不说“已连接”；不可达的对端给出原因与重试间隔。"""
        st = fixture.status(NOW)
        st["pending_in"] = 0
        self.assertEqual(model.tray_state(st, now=NOW)[0], model.TRAY_OK)
        # 网关没有开启中继：网关隧道一项变黄，不影响图标
        st["relay"] = "off"
        self.assertEqual(model.footer(st, NOW)[0][1:3], ("已连接 · 网关没有开启中继", "warn"))
        # 控制面离线：图标受限，悬停与底栏写明安全截止
        st = fixture.status(NOW)
        st["pending_in"], st["control"], st["signer"] = 0, "offline", "unknown"
        state, tip = model.tray_state(st, now=NOW)
        self.assertEqual(state, model.TRAY_LIMITED)
        self.assertIn("控制面离线；已建连接可用到安全截止", tip)
        self.assertIn("剩余 4 分钟", tip)
        self.assertTrue(model.footer(st, NOW)[1][1].startswith("离线 · 安全截止 "))
        # 签名器错过续签
        st = fixture.status(NOW)
        st["pending_in"], st["signer"], st["proof_issued_at"] = 0, "late", NOW - 600
        state, tip = model.tray_state(st, now=NOW)
        self.assertEqual(state, model.TRAY_LIMITED)
        self.assertIn("签名器可能停机：证明已 10 分钟没有续签，4 分钟后业务访问全部暂停", tip)
        self.assertEqual(model.footer(st, NOW)[3][2], "warn")
        # 只通 HTTPS
        st = fixture.status(NOW)
        st.update(pending_in=0, gateway="unreachable", relay="unreachable", no_data_path=True)
        state, tip = model.tray_state(st, now=NOW)
        self.assertEqual(state, model.TRAY_LIMITED)
        self.assertIn("没有可用数据路径", tip)
        self.assertNotIn("已连接", tip + str(model.footer(st, NOW)))
        self.assertIn("首版不能只靠 HTTPS 组网", model.devices(st, NOW)["self"]["alert"])
        # 不可达的对端：原因与重试
        st["peers"][0].update(path="none", reason="直连没有建立；到网关隧道不通，无法中继", retry=8)
        a = model.devices(st, NOW)["peers"][0]
        self.assertEqual((a["path_tone"], a["reason"]), ("bad", "直连没有建立；到网关隧道不通，无法中继 · 每 8 秒自动重试"))
        self.assertIn("到网关隧道不通", model.card(st, st["outbound"][0], NOW)["path"])

    def test_storage_and_audit(self):
        """存储故障与审计队列（T12；AUD-04、规格 L322）：句子与 internal/ipc/health.go 相同，各配处置；
        审计只在已满时让图标受限，积压与将满只进底栏和本机一栏。"""
        st = fixture.status(NOW)
        st.update(pending_in=0, storage="gateway", signer="unknown")
        state, tip = model.tray_state(st, now=NOW)
        self.assertEqual(state, model.TRAY_LIMITED)
        self.assertIn("网关存储故障：网关的库写不进，取不到新的状态证明；已建连接可用到安全截止", tip)
        self.assertEqual(model.footer(st, NOW)[1][1:3], ("在线 · 网关存储故障", "bad"))
        self.assertIn("恢复后自动补取", model.devices(st, NOW)["self"]["alert"])
        st = fixture.status(NOW)
        st.update(pending_in=0, storage="local")
        self.assertIn("本机库写不进", model.tray_state(st, now=NOW)[1])
        self.assertIn(("本机库", "写不进：新的申请与批准暂停", "bad", "本机观察"), model.footer(st, NOW))
        self.assertIn("本机的拒绝与阻断照常生效", model.devices(st, NOW)["self"]["alert"])
        # 审计四种情况，按“已满 > 网关拒收 > 中央积压 > 即将满”只显示最要紧的一种
        st = fixture.status(NOW)
        st["pending_in"] = 0
        st["audit"] = {"bytes": 900, "max_bytes": 1000, "unsent": 4, "oldest": 0, "warn": True, "full": False}
        self.assertEqual(model.tray_state(st, now=NOW)[0], model.TRAY_OK)
        self.assertIn(("审计日志", "队列即将满 · 已用 90%", "warn", "本机观察"), model.footer(st, NOW))
        st["audit"]["backlog"] = True
        self.assertIn(("审计日志", "中央积压 4 批，没有传到网关", "warn", "本机观察"), model.footer(st, NOW))
        self.assertIn("请网关管理员检查网关存储", model.devices(st, NOW)["self"]["alert"])
        st["audit"]["rejected"] = "第 3 批：签发时间在将来（请检查设备时钟）"
        self.assertIn(("审计日志", "网关拒收，留在本机重试", "warn", "本机观察"), model.footer(st, NOW))
        alert = model.devices(st, NOW)["self"]["alert"]
        self.assertIn("第 3 批：签发时间在将来", alert)
        self.assertIn("先校准本机时钟", alert)
        st["audit"]["full"] = True
        state, tip = model.tray_state(st, now=NOW)
        self.assertEqual(state, model.TRAY_LIMITED)
        self.assertIn("本地已无法记账", tip)
        self.assertEqual(model.devices(st, NOW)["self"]["alert"].count("\n"), 0)
        # 正常时不多出行
        st = fixture.status(NOW)
        self.assertFalse([r for r in model.footer(st, NOW) if r[0] in ("本机库", "审计日志")])
        self.assertEqual(model.devices(st, NOW)["self"]["alert"], "")
        # 事件：存储故障弹气泡并标为要紧，审计不标
        n = model.notification({"kind": "storage", "detail": "x"}, st, locked=False)
        self.assertEqual((n["title"], n["urgent"]), ("存储故障", True))
        self.assertFalse(model.notification({"kind": "audit", "detail": "x"}, st, locked=False)["urgent"])
        row = model.inbox([{"id": 1, "kind": "storage", "detail": "x", "created": NOW}], st, NOW)[0]
        self.assertEqual((row["tone"], row["state"]), ("bad", "仍在发生"))

    def test_conflict(self):
        """运行中的组网网段冲突（规格 L220）：图标受限，悬停、底栏、本机一栏写明冲突与处置，事件弹要紧的气泡。"""
        st = fixture.status(NOW)
        st.update(pending_in=0, conflict="组网网段 10.77.0.0/24 与接口 qc0 上的接口地址 10.77.0.128/25 重叠")
        state, tip = model.tray_state(st, now=NOW)
        self.assertEqual(state, model.TRAY_LIMITED)
        self.assertIn("组网网段冲突：组网网段 10.77.0.0/24 与接口 qc0", tip)
        self.assertIn(("组网网段", "冲突：冲突范围内的对端暂停组网通信", "bad", "本机观察"), model.footer(st, NOW))
        alert = model.devices(st, NOW)["self"]["alert"]
        self.assertIn("10.77.0.128/25", alert)
        self.assertIn(model.CONFLICT_FIX, alert)
        n = model.notification({"kind": "conflict", "detail": "x"}, st, locked=False)
        self.assertEqual((n["title"], n["urgent"]), ("网段冲突", True))
        row = model.inbox([{"id": 1, "kind": "conflict", "detail": "x", "created": NOW}], st, NOW)[0]
        self.assertEqual((row["tone"], row["state"]), ("bad", "仍在发生"))
        st = fixture.status(NOW)
        self.assertFalse([r for r in model.footer(st, NOW) if r[0] == "组网网段"])

    def test_halt(self):
        """时钟失信或本机库写不进：业务全部暂停，托盘、底栏、事件、通知都说出原因（POL-05、规格 L279）。"""
        st = fixture.status(NOW)
        st["halt"] = "本机库写不进（database or disk is full），无法确认此前的拒绝与撤回都已落盘"
        state, tip = model.tray_state(st)
        self.assertEqual(state, model.TRAY_LIMITED)
        self.assertIn("业务访问全部暂停：本机库写不进", tip)
        self.assertIn(("业务访问", "全部暂停：" + st["halt"], "bad", "本机观察"), model.footer(st, NOW))
        ev = {"id": 9, "kind": "halt", "detail": st["halt"], "at": NOW}
        row = model.inbox([ev], st, NOW)[0]
        self.assertEqual((row["title"], row["tone"], row["state"]), ("全部暂停", "bad", "仍在发生"))
        n = model.notification(ev, st, locked=False)
        self.assertEqual((n["title"], n["urgent"]), ("全部暂停", True))
        self.assertEqual(model.notification(ev, st, locked=True)["title"], "有待处理的组网事件")
        self.assertIsNone(model.notification(dict(ev, resolved=True), st, locked=False))
        del st["halt"]
        self.assertNotIn("业务访问", [f[0] for f in model.footer(st, NOW)])

    def test_no_offline_wording(self):
        """没有证据不说“离线”（UX-04）。"""
        text = model.dump(self.st, locked=False) + "".join(model.ONLINE_TEXT.values()) + "".join(model.PATH_TEXT.values())
        self.assertNotIn("离线", text)

    def test_filters_and_search(self):
        c = model.counts(self.st["inbound"])
        self.assertEqual((c["all"], c["pending"], c["allowed"], c["ended"]), (3, 2, 1, 0))
        self.assertEqual(len(model.search(self.st["inbound"], "udp/5353")), 1)
        self.assertEqual(len(model.search(self.st["inbound"], "10.77.0.6")), 2)
        self.assertEqual(len(model.search(self.st["inbound"], "构建机")), 2)
        self.assertEqual(len(model.search(self.st["inbound"], "9da5-fcd2")), 1)
        self.assertEqual(len(model.search(self.st["inbound"], "没有这台")), 0)

    def test_card_shows_full_fingerprints(self):
        c = model.card(self.st, self.pending, NOW)
        self.assertEqual(c["source"]["fingerprint"], fixture.FP_A)
        self.assertEqual(c["destination"]["fingerprint"], fixture.FP_B)
        self.assertEqual(c["scope"], "udp/5353")
        self.assertEqual(model.card(self.st, dict(self.pending, proto="tcp", port=22), NOW)["scope"], "SSH · tcp/22")
        self.assertTrue(c["can_decide"])
        self.assertEqual(c["default"], "8h")
        self.assertIn("入站", c["direction"])

    def test_durations_respect_cap_and_request(self):
        self.assertEqual(model.allowed_durations(self.pending)[0], ["1h", "8h"])
        self.pending["cap_seconds"] = 3600
        keys, note = model.allowed_durations(self.pending)
        self.assertEqual(keys, ["1h"])
        self.assertIn("中央策略上限", note)
        self.pending.update(seconds=0, cap_seconds=0)
        self.assertEqual(model.allowed_durations(self.pending)[0], ["1h", "8h", "24h", "permanent"])
        self.pending["has_rule"] = False
        self.assertIn("不会放行", model.card(self.st, self.pending)["cap"])

    def test_cap_shorter_than_an_hour_can_still_be_decided(self):
        # 中央上限 30 分钟：四档都超了，另给一档“按上限”，卡片仍可批准或拒绝。
        self.pending.update(cap_seconds=1800, has_rule=True)
        keys, note = model.allowed_durations(self.pending)
        self.assertEqual(keys, [model.LIMIT_KEY])
        self.assertIn("中央策略上限 30 分钟", note)
        c = model.card(self.st, self.pending)
        self.assertTrue(c["can_decide"])
        self.assertEqual(c["default"], model.LIMIT_KEY)
        self.assertEqual(model.approve_op(self.pending, model.LIMIT_KEY)["seconds"], 1800)
        self.assertIn("为止", model.until_text(model.LIMIT_KEY, NOW, self.pending))

    def test_for_text_matches_duration_text(self):
        self.assertEqual(model.for_text(5400), "1 小时 30 分钟")
        self.assertEqual(model.for_text(90), "1 分钟 30 秒")
        self.assertEqual(model.for_text(30), "30 秒")
        self.assertEqual(model.for_text(7200), "2 小时")
        self.assertEqual(model.for_text(3600), "1 小时")
        self.assertEqual(model.for_text(0), "永久")

    def test_approve_carries_revision_and_digest(self):
        op = model.approve_op(self.pending, "1h")
        self.assertEqual(op, {"kind": "approve", "id": "req-5a1f", "seconds": 3600, "expect_revision": 2, "expect_digest": fixture.DIGEST})
        with self.assertRaises(ValueError):
            model.approve_op(self.pending, "permanent")  # 超出对方申请的 8 小时
        self.pending["digest"] = ""
        with self.assertRaises(ValueError):
            model.approve_op(self.pending, "1h")
        self.assertFalse(model.card(self.st, self.pending)["can_decide"])

    def test_tightening_ops_carry_no_expectation(self):
        op = model.simple_op("withdraw", self.st["inbound"][1])
        self.assertNotIn("expect_digest", op)
        self.assertEqual(model.simple_op("delete", self.st["outbound"][2])["direction"], "out")

    def test_row_actions(self):
        acts = lambda r: [k for k, _ in model.row_actions(r)]
        self.assertEqual(acts(self.pending), ["review"])
        self.assertEqual(acts(self.st["inbound"][1]), ["shorten", "withdraw"])   # 永久：可缩短
        self.assertEqual(acts(self.st["inbound"][2]), ["withdraw"])              # 未生效：只能阻断
        self.assertEqual(acts(self.st["outbound"][0]), ["check", "cancel"])
        self.assertEqual(acts(self.st["outbound"][1]), ["cancel"])
        self.assertEqual(acts(self.st["outbound"][2]), ["delete"])
        # 界面上没有“批准”直达按钮：批准只能从卡片里做。
        for r in self.st["inbound"] + self.st["outbound"]:
            self.assertNotIn("approve", acts(r))

    def test_row_view_keeps_states_apart(self):
        v = model.row_view(self.st["inbound"][2], NOW)
        self.assertEqual(v["tone"], "bad")
        self.assertIn("规则未能下发", v["detail"])
        v = model.row_view(self.st["outbound"][0], NOW)
        self.assertEqual(v["source"], "对端签名")
        self.assertIn("剩 6 小时 12 分", v["detail"])
        self.assertEqual(model.row_view(self.st["inbound"][1], NOW)["source"], "本机已生效")

    def test_notification_redacted_when_locked(self):
        ev = {"kind": "request_new", "subject": "req-5a1f", "detail": "开发笔记本 udp/5353", "seq": 8}
        n = model.notification(ev, self.st, locked=True)
        self.assertEqual(n["title"], "有待处理的组网事件")
        self.assertIsNone(n["action"])
        for secret in ("开发笔记本", "5353", "10.77", "req-5a1f", "udp"):
            self.assertNotIn(secret, n["title"] + n["body"])
        n = model.notification(ev, self.st, locked=False)
        self.assertIn("开发笔记本", n["title"])
        self.assertEqual(n["action"], ("review", "req-5a1f"))
        # 气泡里没有“允许”：只能进详情。
        self.assertNotIn("允许", n["title"] + n["body"])

    def test_notification_skips_stale_and_noise(self):
        self.assertIsNone(model.notification({"kind": "request_new", "subject": "req-41c0"}, self.st, False))  # 已处理过
        self.assertIsNone(model.notification({"kind": "ipc_denied", "detail": "x"}, self.st, False))
        self.assertIsNone(model.notification({"kind": "path_down", "detail": "x", "resolved": 5}, self.st, False))
        self.assertTrue(model.notification({"kind": "apply_failed", "detail": "x"}, self.st, False)["urgent"])

    def test_duplicate_locates_original(self):
        op = model.request_op("dev-a", "tcp", "8080", "8h")
        self.assertEqual(model.duplicate_of(self.st, op), "req-71aa")
        self.assertEqual(model.duplicate_of(self.st, dict(op, kind="draft")), "req-71aa")
        self.assertIsNone(model.duplicate_of(self.st, model.request_op("dev-a", "udp", "8080", "8h")))
        self.assertIsNone(model.duplicate_of(self.st, model.request_op("dev-a", "tcp", "22", "8h")))  # 申请中的那条不拦
        self.assertIsNone(model.duplicate_of(self.st, {"kind": "withdraw", "id": "req-71aa"}))
        self.assertEqual(model.duplicate_id("grants: 对这台设备的这个端口已有有效授权，不另行申请：req-9f00"), "req-9f00")
        self.assertIsNone(model.duplicate_id("申请已经变化"))

    def test_identity_mismatch(self):
        ev = {"kind": "identity_mismatch", "subject": "dev-b", "detail": "10.77.0.3 出示的隧道证书不是登记的那张（可能已被替换或撤销），会话已拆除，不放行"}
        n = model.notification(ev, self.st, False)
        self.assertEqual((n["title"], n["urgent"]), ("身份不符", True))
        self.assertIn("不是登记的那张", n["body"])
        locked = model.notification(ev, self.st, True)
        self.assertEqual(locked["title"], "有待处理的组网事件")
        self.assertNotIn("10.77", locked["title"] + locked["body"])
        self.assertIsNone(model.notification(dict(ev, resolved=NOW), self.st, False))
        row = model.inbox([dict(ev, id=1, seq=1, created=NOW - 60, updated=NOW - 60, count=2)], self.st, NOW)[0]
        self.assertEqual((row["title"], row["state"], row["tone"]), ("身份不符", "仍在发生", "bad"))
        self.assertTrue(row["detail"].endswith("（共 2 次）"))

    def test_menu(self):
        items = dict((k, (t, e)) for k, t, e in model.menu(self.st))
        self.assertEqual(items["pending"], ("待我处理　1", True))
        self.assertTrue(items["request"][1])
        self.assertFalse(dict((k, e) for k, _t, e in model.menu(fixture.status(NOW, "read")))["request"])
        self.assertFalse(dict((k, e) for k, _t, e in model.menu(None))["request"])

    def test_request_op_validation(self):
        self.assertEqual(model.request_op("dev-a", "tcp", "22", "8h"), {"kind": "request", "peer": "dev-a", "proto": "tcp", "port": 22, "seconds": 28800})
        self.assertEqual(model.request_op("dev-a", "udp", 53, "permanent", draft=True)["kind"], "draft")
        for bad in (("dev-a", "tcp", "0", "8h"), ("dev-a", "tcp", "70000", "8h"), ("dev-a", "icmp", "1", "8h"), ("", "tcp", "22", "8h"), ("dev-a", "tcp", "x", "8h"), ("dev-a", "tcp", "22", "2h")):
            with self.assertRaises(ValueError):
                model.request_op(*bad)

    def test_request_note(self):
        # 申请说明（UX-02）：可选，去首尾空白，至多 200 字；只出现在卡片上，并写明是谁写的。
        self.assertNotIn("note", model.request_op("dev-a", "tcp", "22", "8h", note="   "))
        # 对方的动态码（勘误 D4）：六位数字，只随发出的具体端口申请。
        self.assertEqual(model.request_op("dev-a", "tcp", "22", "8h", otp=" 012345 ")["otp"], "012345")
        self.assertNotIn("otp", model.request_op("dev-a", "tcp", "22", "8h", otp=""))
        for kw in ({"otp": "12345"}, {"otp": "1234567"}, {"otp": "12a456"}, {"otp": "１２３４５６"},
                   {"otp": "123456", "draft": True}, {"otp": "123456", "all_ports": True}):
            with self.assertRaises(ValueError):
                model.request_op("dev-a", "tcp", "22", "8h", **kw)
        self.assertEqual(model.request_op("dev-a", "tcp", "22", "8h", note=" 部署新版本 ")["note"], "部署新版本")
        with self.assertRaises(ValueError):
            model.request_op("dev-a", "tcp", "22", "8h", note="字" * 201)
        row = dict(self.st["inbound"][0], note="部署新版本，用一小时")
        c = model.card(self.st, row, NOW)
        self.assertEqual(c["note"], "部署新版本，用一小时")
        self.assertIn("只供参考", c["note_source"])
        self.assertEqual(model.card(self.st, self.st["inbound"][0], NOW)["note"], "")
        self.assertNotIn("部署", str(model.row_view(row, NOW)))          # 列表不显示说明

    def test_all_ports(self):
        # 全部端口（ADR 0016）：不带端口号；显示成文字，不出现 any/0。
        self.assertEqual(model.request_op("dev-a", "tcp", "", "permanent", all_ports=True),
                         {"kind": "request", "peer": "dev-a", "proto": "any", "port": 0, "seconds": 0})
        self.assertEqual(model.scope_text("any", 0), "全部端口")
        self.assertEqual(model.scope_text("tcp", 22), "tcp/22")
        self.assertIn("TCP 与 UDP", model.target("any", 0))
        row = dict(self.st["inbound"][0], proto="any", port=0, stage="wait_me")
        c = model.card(self.st, row, NOW)
        self.assertEqual(c["scope"], "全部端口")
        self.assertIn("全部 TCP 与 UDP 端口", c["warning"])
        self.assertEqual(model.card(self.st, self.st["inbound"][0], NOW)["warning"], "")
        self.assertEqual(model.card(self.st, dict(row, direction="out"), NOW)["warning"], "")

    def test_idle_path(self):
        st = dict(self.st, peers=[dict(self.st["peers"][0], path="idle", since=0)])
        d = model.devices(st, NOW)["peers"][0]
        self.assertIn("尚未连接", d["path"])
        self.assertEqual(d["path_tone"], "off")

    def test_footer_sources(self):
        f = model.footer(self.st, NOW)
        self.assertEqual([x[0] for x in f], ["网关隧道", "控制面", "策略", "状态证明有效至"])
        self.assertEqual([x[3] for x in f], ["本机观察", "本机观察", "签名器签署", "签名器签署"])
        self.assertEqual(f[0][1], "已连接 · 可经网关中继")
        self.st["proof_problem"] = "已过期"
        self.assertEqual(model.footer(self.st)[3][2], "bad")
        self.assertEqual(model.footer(None)[0][1], "未运行")
        # 证书快到期时多一项提醒，标明来源
        self.st["self"]["cert_warn"], self.st["self"]["cert_not_after"] = True, NOW + 3600
        last = model.footer(self.st)[-1]
        self.assertEqual((last[0], last[2], last[3]), ("隧道证书", "warn", "本机观察"))

    def test_every_row_opens_detail(self):
        for r in self.st["outbound"] + self.st["inbound"]:
            keys = [k for k, _ in model.row_buttons(r)]
            self.assertTrue("detail" in keys or "review" in keys, r["request_id"])
            self.assertFalse("detail" in keys and "review" in keys)
        # 详情是只读的：非待处理的行打开卡片也不能决定
        self.assertFalse(model.card(self.st, self.st["inbound"][1], NOW)["can_decide"])
        self.assertEqual(model.card(self.st, self.st["inbound"][1], NOW)["title"], "访问详情")
        self.assertEqual(model.card(self.st, self.st["inbound"][0], NOW)["title"], "访问申请")

    def test_confirm_only_when_giving_something_up(self):
        out = self.st["outbound"]
        self.assertEqual(model.confirm_text("cancel", out[0])[2], "不再需要")   # 已允许
        self.assertIsNone(model.confirm_text("cancel", out[1]))                 # 还在等对方：撤回不问
        self.assertEqual(model.confirm_text("delete", out[2])[2], "删除")
        # 收紧类操作不加确认：阻断要快
        self.assertIsNone(model.confirm_text("withdraw", self.st["inbound"][1]))
        self.assertIsNone(model.confirm_text("deny", self.st["inbound"][0]))

    def test_shorten(self):
        now = 1_800_000_000
        row = dict(self.st["inbound"][1], not_after=0)
        self.assertEqual(model.shorten_options(row, now), ["1h", "8h", "24h"])
        row["not_after"] = now + 5 * 3600
        self.assertEqual(model.shorten_options(row, now), ["1h"])                # 只列更早的
        self.assertEqual([k for k, _ in model.row_actions(row, now)], ["shorten", "withdraw"])
        row["not_after"] = now + 1800
        self.assertEqual(model.shorten_options(row, now), [])
        self.assertEqual([k for k, _ in model.row_actions(row, now)], ["withdraw"])  # 剩不到 1 小时：没有缩短
        row["not_after"] = now + 5 * 3600
        op = model.shorten_op(row, "1h", now)
        self.assertEqual(op, {"kind": "shorten", "id": row["request_id"], "seconds": 3600})   # 收紧：不带修订与摘要
        with self.assertRaises(ValueError):
            model.shorten_op(row, "8h", now)
        with self.assertRaises(ValueError):
            model.shorten_op(row, "permanent", now)
        v = model.shorten_view(row, now)
        self.assertEqual((v["keys"], v["default"]), (["1h"], "1h"))
        self.assertIn("剩 5 小时 0 分", v["current"])
        self.assertIn("缩短后：到", model.shorten_until("1h", now))
        self.assertIsNone(model.confirm_text("shorten", row))                    # 收紧：不另加确认
        self.assertIn("已缩短", model.done_text({"kind": "shorten"}))

    def test_done_and_empty_text(self):
        self.assertIn("等对方", model.done_text({"kind": "request"}))
        self.assertIn("已阻断", model.done_text({"kind": "withdraw"}))
        self.assertEqual(model.done_text({"kind": "?"}), "已完成。")
        self.assertIn("Ctrl+N", model.empty_text("outbound", "all", "", True, True))
        self.assertIn("qiao-operator", model.empty_text("outbound", "all", "", True, False))
        self.assertIn("没有可申请的设备", model.empty_text("outbound", "all", "", False, True))
        self.assertIn("同意之前本机不放行", model.empty_text("inbound", "all", "", True, True))
        self.assertIn("“ssh”", model.empty_text("inbound", "all", "ssh", True, True))
        self.assertIn("有服务应答", model.check_text({"state": "open"}))
        self.assertEqual(model.check_tone({"state": "timeout"}), "warn")

    def test_devices_view_sources(self):
        v = model.devices(self.st, NOW)
        self.assertEqual(v["self"]["fingerprint"], fixture.FP_B)
        self.assertEqual([p["name"] for p in v["peers"]], ["开发笔记本", "构建机 02", "财务终端"])  # 有规则的在前
        a, c, dd = v["peers"]
        self.assertTrue(a["path"].startswith("直连") and a["path_source"] == "本机观察")
        self.assertTrue(a["online"].startswith("近期在线") and a["online_source"] == "网关上报")
        self.assertTrue(c["path"].startswith("经自有网关中继"))
        self.assertEqual(c["online"], "状态未知")       # 没有证据不写“离线”
        self.assertIn("不能申请", dd["path"])
        self.assertNotIn("离线", str(v))
        self.assertEqual(a["fingerprint"], fixture.FP_A)  # 指纹不截断
        self.assertEqual([p["name"] for p in model.search_devices(v["peers"], "10.77.0.6")], ["构建机 02"])

    def test_inbox(self):
        ev = [{"id": 1, "seq": 3, "kind": "request_new", "subject": "req-5a1f", "created": NOW - 60, "updated": NOW - 60, "count": 1},
              {"id": 2, "seq": 4, "kind": "request_new", "subject": "req-41c0", "created": NOW - 9000, "updated": NOW - 9000, "count": 1},
              {"id": 3, "seq": 5, "kind": "path_down", "subject": "dev-c", "detail": "到对端的数据路径持续不通", "created": NOW - 500, "updated": NOW - 400, "count": 3, "resolved": NOW - 100},
              {"id": 4, "seq": 6, "kind": "apply_failed", "subject": "req-9d02", "detail": "规则未能下发", "created": NOW - 30, "updated": NOW - 30, "count": 1},
              {"id": 5, "seq": 7, "kind": "ipc_denied", "detail": "uid 1001 尝试 approve", "created": NOW - 20, "updated": NOW - 20, "count": 2}]
        rows = model.inbox(model.merge_events([], ev), self.st, NOW)
        self.assertEqual([x["id"] for x in rows], [5, 4, 1, 3, 2])  # 最近的在前
        by = {x["id"]: x for x in rows}
        self.assertEqual(by[1]["open"], "req-5a1f")
        self.assertIn("开发笔记本 申请访问本机的 udp/5353", by[1]["detail"])
        self.assertEqual((by[2]["open"], by[2]["state"]), ("", "已处理"))   # 已经批准过的申请不再能从这里打开
        self.assertEqual(by[3]["state"], "已恢复")
        self.assertIn("构建机 02", by[3]["detail"])
        self.assertIn("共 3 次", by[3]["detail"])
        self.assertEqual((by[4]["state"], by[4]["tone"]), ("仍在发生", "bad"))
        self.assertEqual(by[5]["title"], "越权尝试")
        self.assertEqual(model.open_count(ev, self.st), 2)  # 待处理的申请、未生效的规则
        # 同一事件更新后只留最新的一份
        newer = dict(ev[3], seq=9, resolved=NOW, updated=NOW)
        merged = model.merge_events(ev, [newer])
        self.assertEqual(len(merged), 5)
        self.assertEqual(model.inbox(merged, self.st, NOW)[0]["state"], "已恢复")

    def test_fp_wrap_keeps_every_character(self):
        w = model.fp_wrap(fixture.FP_A)
        self.assertEqual(w.count("\n"), 1)
        self.assertEqual(w.replace("\n", ""), fixture.FP_A)
        self.assertEqual(len(w.split("\n")[1].split("-")), 8)
        self.assertEqual(model.fp_wrap("SHA256:dddd"), "SHA256:dddd")   # 不是标准长度的原样显示
        self.assertEqual(model.fp_wrap(""), "")

    def test_devices_list_granted_ports(self):
        a, c, d = model.devices(self.st, NOW)["peers"]
        self.assertEqual([(g["scope"], g["allowed"]) for g in a["out"]], [("tcp/8080", True), ("tcp/22", False)])
        self.assertTrue(a["out"][0]["text"].startswith("剩 "))
        self.assertEqual([g["scope"] for g in a["in"]], ["udp/5353"])
        self.assertEqual(c["out"], [])                       # 已结束的不算已获得
        self.assertEqual([g["scope"] for g in c["in"]], ["tcp/443", "tcp/445"])
        self.assertEqual(c["in"][0]["text"], "永久，可随时撤回")
        self.assertEqual((d["out"], d["in"]), ([], []))

    def test_default_is_permanent_within_limits(self):
        self.assertEqual(model.DEFAULT_REQUEST, "permanent")
        r = fixture.row("in", "x", "wait_me", "待本机处理", seconds=0)
        self.assertEqual(model.default_duration(r), "permanent")          # 对方申请永久、没有上限
        r["cap_seconds"] = 8 * 3600
        self.assertEqual(model.default_duration(r), "8h")                 # 有中央上限：取上限内最长
        self.assertNotIn("permanent", model.allowed_durations(r)[0])
        r = fixture.row("in", "y", "wait_me", "待本机处理", seconds=3600)
        self.assertEqual(model.default_duration(r), "1h")                 # 对方只要 1 小时：不多给

    def test_otp_events(self):
        # 凭动态码批准相关的事件（勘误 D4）是一次性记录：不计入页签的未处理条数；
        # “凭动态码允许”“动态码已锁定”各弹一次气泡让本机的人知道，锁屏时不带内容；“未通过”是自己刚操作的，不弹。
        evs = [{"id": i + 1, "kind": k, "subject": "req-1", "detail": "开发笔记本 凭动态码获准访问 tcp/22"}
               for i, k in enumerate(("otp_approved", "otp_locked", "otp_refused"))]
        self.assertEqual(model.open_count(evs, self.st), 0)
        box = {x["kind"]: x for x in model.inbox(evs, self.st)}
        self.assertEqual((box["otp_approved"]["title"], box["otp_approved"]["tone"], box["otp_approved"]["state"]), ("凭动态码允许", "off", "已记录"))
        self.assertEqual(box["otp_locked"]["tone"], "warn")
        n = model.notification(evs[0], self.st, False)
        self.assertEqual((n["title"], n["action"], n["urgent"]), ("凭动态码允许", ("open", ""), False))
        self.assertIn("tcp/22", n["body"])
        self.assertEqual(model.notification(evs[1], self.st, False)["title"], "动态码已锁定")
        self.assertEqual(model.notification(evs[0], self.st, True), {"title": "有待处理的组网事件", "body": "解锁后在 qiao 里查看。", "action": None, "urgent": False})
        self.assertIsNone(model.notification(evs[2], self.st, False))
        # 带码发出的申请：提示条不说“等对方同意”。
        self.assertIn("已附动态码", model.done_text({"kind": "request", "otp": "123456"}))
        self.assertEqual(model.done_text({"kind": "request"}), model.DONE_TEXT["request"])
        self.assertEqual(model.done_text({"kind": "draft", "otp": "123456"}), model.DONE_TEXT["draft"])

    def test_menu_has_events(self):
        self.assertEqual([k for k, _t, _e in model.menu(self.st)][:4], ["pending", "open", "events", "request"])
        self.assertFalse(dict((k, e) for k, _t, e in model.menu(None))["events"])

    def test_requestable(self):
        """申请窗的可点选端口（ADR 0015 修订）：来自本机策略视图里的中央规则，判定与 qiaod 相同。"""
        st = fixture.status(NOW)
        self.assertIsNone(model.requestable(st, "dev-a"))  # 旧版 qiaod 没有 central_rules：照旧手填
        self.assertEqual(model.request_allowed(None, "tcp", "22"), "")

        def rule(rid, src, dst, proto, port, mx=0):
            return {"rule_id": rid, "grant_generation": 1, "src": src, "dst": dst, "proto": proto, "port": port, "max_seconds": mx}

        st["central_rules"] = [
            rule("r1", "dev-b", "dev-a", "tcp", 22, 8 * 3600),
            rule("r2", "*", "dev-a", "tcp", 8080),
            rule("r3", "dev-b", "*", "udp", 53),
            rule("r4", "dev-a", "dev-b", "tcp", 443),      # 反方向：不是本机能申请的
            rule("r5", "dev-b", "dev-c", "tcp", 0, 3600),  # 对 dev-c：tcp 任意单个端口
            rule("r6", "dev-c", "dev-a", "tcp", 9000),     # 与本机无关
            rule("r7", "dev-b", "dev-a", "bogus", 1),      # 写法不合规：不算
        ]
        c = model.requestable(st, "dev-a")
        self.assertEqual([(x["proto"], x["port"], x["limit"]) for x in c["ports"]],
                         [("tcp", 22, "单次至多 8 小时"), ("tcp", 8080, "可永久"), ("udp", 53, "可永久")])
        self.assertEqual(c["free"], {"tcp": None, "udp": None})
        self.assertIsNone(c["all"])
        # 已有出站记录的端口带上阶段文字（fixture：tcp/8080 已允许、tcp/22 待对端批准）
        self.assertEqual({(x["proto"], x["port"]): x["state"] for x in c["ports"]},
                         {("tcp", 22): "已送达 · 待对端批准", ("tcp", 8080): "✓ 已允许", ("udp", 53): ""})
        self.assertEqual(c["ports"][0]["text"], "SSH · tcp/22")
        self.assertEqual(model.request_allowed(c, "tcp", "22"), "")
        self.assertIn("没有允许", model.request_allowed(c, "tcp", "23"))
        self.assertIn("没有允许", model.request_allowed(c, "udp", "22"))
        self.assertIn("全部端口", model.request_allowed(c, "tcp", "22", all_ports=True))
        self.assertEqual(model.request_allowed(c, "tcp", "abc"), "")  # 端口不合法由 request_op 报
        # dev-c：tcp 可手填任意端口（上限 1 小时），udp/53 来自“任意目的”的规则；不能申请全部端口
        c = model.requestable(st, "dev-c")
        self.assertEqual([(x["proto"], x["port"]) for x in c["ports"]], [("udp", 53)])
        self.assertEqual(c["free"], {"tcp": "单次至多 1 小时", "udp": None})
        self.assertEqual(model.request_allowed(c, "tcp", "12345"), "")
        self.assertIn("没有允许", model.request_allowed(c, "udp", "54"))
        # “任意目的”的规则对每台设备都算
        self.assertEqual([(x["proto"], x["port"]) for x in model.requestable(st, "dev-d")["ports"]], [("udp", 53)])
        # 没有任何规则
        c = model.requestable(dict(st, central_rules=[]), "dev-d")
        self.assertEqual((c["ports"], c["free"], c["all"]), ([], {"tcp": None, "udp": None}, None))
        self.assertEqual(model.request_allowed(c, "tcp", "22"), "中央策略没有允许向这台设备申请 tcp/22。")
        # 默认的通配规则（ADR 0016）：任意端口与全部端口都可申请；点名的端口用更具体的那条的上限
        st["central_rules"] = [rule("w", "*", "*", "any", 0), rule("r1", "dev-b", "dev-a", "tcp", 22, 3600)]
        c = model.requestable(st, "dev-a")
        self.assertEqual([(x["port"], x["limit"]) for x in c["ports"]], [(22, "单次至多 1 小时")])
        self.assertEqual((c["free"], c["all"]), ({"tcp": "可永久", "udp": "可永久"}, "可永久"))
        self.assertEqual(model.request_allowed(c, "udp", "9"), "")
        self.assertEqual(model.request_allowed(c, "tcp", "1", all_ports=True), "")
        self.assertIsNone(model.requestable(st, "dev-b")["all"])  # 本机对本机：什么都不能申请

    def test_match_rule_same_as_qiaod(self):
        """匹配优先级与 internal/core 的 Rule.rank 相同：端口相同 > 该协议任意端口 > any/0；指名设备 > 任意设备。"""
        def rule(rid, src, dst, proto, port):
            return {"rule_id": rid, "src": src, "dst": dst, "proto": proto, "port": port}
        rules = [rule("any", "*", "*", "any", 0), rule("tcp0", "*", "*", "tcp", 0), rule("p", "*", "*", "tcp", 22),
                 rule("ps", "a", "*", "tcp", 22), rule("pd", "*", "b", "tcp", 22), rule("psd", "a", "b", "tcp", 22)]
        pick = lambda rs, *q: (model.match_rule(rs, *q) or {}).get("rule_id")  # noqa: E731
        self.assertEqual(pick(rules, "a", "b", "tcp", 22), "psd")
        self.assertEqual(pick(rules[:5], "a", "b", "tcp", 22), "ps")
        self.assertEqual(pick(rules[:3] + rules[4:5], "a", "b", "tcp", 22), "pd")
        self.assertEqual(pick(rules, "x", "y", "tcp", 22), "p")
        self.assertEqual(pick(rules, "a", "b", "tcp", 23), "tcp0")
        self.assertEqual(pick(rules, "a", "b", "udp", 23), "any")
        self.assertEqual(pick(rules, "a", "b", "any", 0), "any")
        self.assertIsNone(pick(rules[1:], "a", "b", "any", 0))  # “全部端口”只有 any/0 的规则能覆盖
        self.assertIsNone(pick(rules, "a", "a", "tcp", 22))
        self.assertIsNone(pick([rule("bad", "*", "*", "any", 5)], "a", "b", "tcp", 5))


if __name__ == "__main__":
    unittest.main()

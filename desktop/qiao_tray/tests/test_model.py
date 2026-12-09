import unittest

from qiao_tray import model
from qiao_tray.tests import fixture

NOW = 1_800_000_000


class ModelTest(unittest.TestCase):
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
        self.assertEqual(acts(self.st["inbound"][1]), ["withdraw"])
        self.assertEqual(acts(self.st["inbound"][2]), ["withdraw"])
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

    def test_footer_sources(self):
        f = model.footer(self.st, NOW)
        self.assertEqual([x[3] for x in f], ["本机观察", "签名器签署", "签名器签署"])
        self.st["proof_problem"] = "已过期"
        self.assertEqual(model.footer(self.st)[2][2], "bad")
        self.assertEqual(model.footer(None)[0][1], "未运行")


if __name__ == "__main__":
    unittest.main()

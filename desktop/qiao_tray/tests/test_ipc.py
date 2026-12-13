import http.server
import json
import os
import socketserver
import tempfile
import threading
import unittest

from qiao_tray import ipc
from qiao_tray.tests import fixture


class _Handler(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *_):
        pass

    def address_string(self):
        return "unix"

    def _send(self, code, doc):
        data = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/v1/status":
            self._send(200, fixture.status())
        elif self.path.startswith("/v1/events"):
            _Handler.seen.append(self.path)
            after = int(self.path.split("after=")[1].split("&")[0])
            self._send(200, {"events": [{"seq": 8, "kind": "request_new", "subject": "req-5a1f"}] if after < 8 else []})
        else:
            self._send(404, {"code": "not_found", "message": "没有这个接口"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Handler.seen.append(body)
        if body.get("kind") == "approve" and body.get("expect_revision") != 2:
            self._send(409, {"code": "conflict", "message": "申请已变化"})
        elif body.get("kind") == "withdraw":
            self._send(403, {"code": "forbidden", "message": "当前账户无权操作"})
        elif self.path == "/v1/check":
            self._send(200, {"state": "open", "at": 1})
        else:
            self._send(200, {"request_id": body.get("id", "req-new")})


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class IPCTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "qiaod.sock")
        self.srv = _Server(self.path, _Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.c = ipc.Client(self.path)
        _Handler.seen.clear()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.dir.cleanup()

    def test_status_and_events(self):
        self.assertEqual(self.c.status()["self"]["name"], "推理服务器")
        self.assertEqual(self.c.events(7, 0)[0]["subject"], "req-5a1f")
        self.assertEqual(_Handler.seen, ["/v1/events?after=7&wait=0"])

    def test_ops_and_error_codes(self):
        self.assertEqual(self.c.do({"kind": "approve", "id": "req-5a1f", "seconds": 3600, "expect_revision": 2, "expect_digest": "d"})["request_id"], "req-5a1f")
        with self.assertRaises(ipc.IPCError) as e:
            self.c.do({"kind": "approve", "id": "req-5a1f", "seconds": 3600, "expect_revision": 1, "expect_digest": "d"})
        self.assertEqual(e.exception.code, ipc.CONFLICT)
        with self.assertRaises(ipc.IPCError) as e:
            self.c.do({"kind": "withdraw", "id": "req-41c0", "seconds": 0})
        self.assertEqual(e.exception.code, ipc.FORBIDDEN)
        self.assertEqual(self.c.check("req-71aa")["state"], "open")

    def test_poller(self):
        """托盘与管理窗共用的轮询：先给已有事件（只进收件箱），再给启动之后的新事件与随后重取的状态。"""
        statuses, history, fresh = [], [], []
        done = threading.Event()

        def on_events(events, status):
            fresh.append((events, status))
            done.set()

        p = ipc.Poller(self.c, lambda s, e: statuses.append((s, e)), on_events, history.append)
        p.start()
        self.assertTrue(done.wait(5))
        p.stop()
        self.assertEqual(statuses[0][1], None)
        self.assertEqual(statuses[0][0]["event_seq"], 7)
        self.assertEqual([e["seq"] for e in history[0]], [8])
        self.assertEqual([e["seq"] for e in fresh[0][0]], [8])
        self.assertEqual(fresh[0][1]["self"]["name"], "推理服务器")
        self.assertIn("/v1/events?after=0&wait=0", _Handler.seen)
        self.assertIn("/v1/events?after=7&wait=10", _Handler.seen)

    def test_poller_service_down(self):
        got = threading.Event()
        seen = []

        def on_status(status, error):
            seen.append((status, error))
            got.set()

        p = ipc.Poller(ipc.Client(os.path.join(self.dir.name, "none.sock")), on_status, lambda *a: None)
        p.start()
        self.assertTrue(got.wait(5))
        p.stop()
        self.assertIsNone(seen[0][0])
        self.assertIn("不放行", seen[0][1])

    def test_service_down_is_unavailable(self):
        with self.assertRaises(ipc.IPCError) as e:
            ipc.Client(os.path.join(self.dir.name, "none.sock")).status()
        self.assertEqual(e.exception.code, ipc.UNAVAILABLE)
        self.assertIn("不放行", e.exception.message)

    def test_wrong_shape_is_failed(self):
        # 应答是合法 JSON 但形状不对（版本不一致）：按失败处理，不让调用方拿去当字典用
        class Odd(_Handler):
            def do_GET(self):
                self._send(200, ["不是对象"] if self.path == "/v1/status" else {"events": ["不是对象"]})

        self.srv.RequestHandlerClass = Odd
        for call in (self.c.status, self.c.events):
            with self.assertRaises(ipc.IPCError) as e:
                call()
            self.assertEqual(e.exception.code, ipc.FAILED)

    def test_poller_survives_callback_error(self):
        # 回调里出了意外的错：轮询线程不退出，按连不上报告后重试
        seen, got = [], threading.Event()

        def on_status(status, error):
            seen.append((status, error))
            if len(seen) == 1:
                raise RuntimeError("坏了")
            got.set()

        p = ipc.Poller(self.c, on_status, lambda *a: None)
        p.start()
        self.assertTrue(got.wait(5))
        p.stop()
        self.assertIsNone(seen[1][0])
        self.assertIn("坏了", seen[1][1])


if __name__ == "__main__":
    unittest.main()

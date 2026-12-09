"""qiaod 本机受限接口的客户端（CL-03）：Unix 域套接字上的 HTTP/JSON。

与 internal/ipc 的 Go 客户端是同一协议、同一份字段（api/openapi/local-v1.yaml）。
能做什么由 qiaod 按内核记录的调用者账户决定；这里不做也不能绕过任何权限判断。
只用标准库，不依赖图形库。
"""

import http.client
import json
import socket

DEFAULT_SOCKET = "/run/qiao/qiaod.sock"
MAX_BODY = 8 << 20

# 错误码，与 internal/ipc/types.go 一致。
FORBIDDEN = "forbidden"
CONFLICT = "conflict"
UNAVAILABLE = "unavailable"
FAILED = "failed"


class IPCError(Exception):
    """接口返回的错误。code 是稳定的错误码，message 可以直接给人看。"""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("qiaod", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


class Client:
    """每次调用新建一条连接：服务端在连接建立时取调用者凭据。"""

    def __init__(self, path=DEFAULT_SOCKET):
        self.path = path

    def _call(self, method, url, body=None, timeout=5.0):
        conn = _UnixConnection(self.path, timeout)
        try:
            headers = {}
            data = None
            if body is not None:
                data = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
            try:
                conn.request(method, url, body=data, headers=headers)
                resp = conn.getresponse()
                raw = resp.read(MAX_BODY + 1)
            except (OSError, http.client.HTTPException):
                raise IPCError(UNAVAILABLE, "连不上本机服务 qiaod：服务没有运行时，本机不放行任何访问") from None
            if len(raw) > MAX_BODY:
                raise IPCError(FAILED, "本机服务的应答过大")
            try:
                doc = json.loads(raw.decode("utf-8"))
            except ValueError:
                raise IPCError(FAILED, "本机服务的应答无法解析") from None
            if resp.status != 200:
                if isinstance(doc, dict) and doc.get("code"):
                    raise IPCError(str(doc["code"]), str(doc.get("message", "")))
                raise IPCError(FAILED, "本机服务返回 %d" % resp.status)
            return doc
        finally:
            conn.close()

    def status(self):
        """运行状态与两栏。"""
        return self._call("GET", "/v1/status")

    def events(self, after=0, wait=0):
        """序号大于 after 的事件；没有时最多等 wait 秒。"""
        doc = self._call("GET", "/v1/events?after=%d&wait=%d" % (int(after), int(wait)), timeout=wait + 5.0)
        return doc.get("events") or []

    def do(self, op):
        """执行一次操作。批准必须带 expect_revision 与 expect_digest（见 model.approve_op）。"""
        return self._call("POST", "/v1/ops", body=op, timeout=20.0)

    def check(self, request_id):
        """对一条已允许的出口做连接检查。"""
        return self._call("POST", "/v1/check", body={"id": request_id}, timeout=10.0)

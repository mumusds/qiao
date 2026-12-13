"""qiaod 本机受限接口的客户端（CL-03）：Unix 域套接字上的 HTTP/JSON。

与 internal/ipc 的 Go 客户端是同一协议、同一份字段（api/openapi/local-v1.yaml）。
能做什么由 qiaod 按内核记录的调用者账户决定；这里不做也不能绕过任何权限判断。
只用标准库，不依赖图形库。
"""

import http.client
import json
import socket
import threading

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
        try:
            s.connect(self._path)
        except OSError:
            s.close()
            raise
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
            if not isinstance(doc, dict):
                raise IPCError(FAILED, "本机服务的应答格式不对：托盘与 qiaod 的版本可能不一致")
            return doc
        finally:
            conn.close()

    def status(self):
        """运行状态与两栏。"""
        return self._call("GET", "/v1/status")

    def events(self, after=0, wait=0):
        """序号大于 after 的事件；没有时最多等 wait 秒。"""
        doc = self._call("GET", "/v1/events?after=%d&wait=%d" % (int(after), int(wait)), timeout=wait + 5.0)
        events = doc.get("events") or []
        if not isinstance(events, list) or not all(isinstance(e, dict) for e in events):
            raise IPCError(FAILED, "本机服务的应答格式不对：托盘与 qiaod 的版本可能不一致")
        return events

    def do(self, op):
        """执行一次操作。批准必须带 expect_revision 与 expect_digest（见 model.approve_op）。"""
        return self._call("POST", "/v1/ops", body=op, timeout=20.0)

    def check(self, request_id):
        """对一条已允许的出口做连接检查。"""
        return self._call("POST", "/v1/check", body={"id": request_id}, timeout=10.0)


class Poller:
    """在工作线程里跟着 qiaod：取状态，再用服务端的长轮询等新事件。托盘进程与管理窗进程各用一个。

    回调都在工作线程里调用，由调用方转到主循环：
      on_status(status, error)：每取一次状态（或取不到）都调用；
      on_events(events, status)：有新事件时调用，status 是随后重新取的状态；
      on_history(events)：第一次连上时已有的事件，只进收件箱，不弹气泡。不给就不取。
    连不上时每 3 秒重试，qiaod 重启后自动接上。
    """

    def __init__(self, client, on_status, on_events, on_history=None):
        self._client = client
        self._on_status, self._on_events, self._on_history = on_status, on_events, on_history
        self._after = None  # 只为启动之后的新事件调用 on_events
        self._stop = threading.Event()

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self._stop.set()

    def refresh(self):
        """另取一次状态（操作之后、F5），不打断长轮询。"""

        def work():
            try:
                status, error = self._client.status(), None
            except IPCError as e:
                status, error = None, e.message
            self._on_status(status, error)

        threading.Thread(target=work, daemon=True).start()

    def _run(self):
        while not self._stop.is_set():
            try:
                self._step()
            except Exception as e:  # noqa: BLE001 线程不能无声退出：界面会停在最后一次状态上
                self._on_status(None, "托盘内部出错，正在重试：%s" % e)
                self._stop.wait(3)

    def _step(self):
        try:
            status, error = self._client.status(), None
        except IPCError as e:
            status, error = None, e.message
        self._on_status(status, error)
        if status is None:
            self._stop.wait(3)
            return
        if self._after is None:
            self._after = status.get("event_seq", 0)
            if self._on_history is not None:
                try:
                    self._on_history(self._client.events(0, 0))
                except IPCError:
                    pass
        try:
            events = self._client.events(self._after, 10)
        except IPCError:
            self._stop.wait(3)
            return
        # 服务端的长轮询在没有事件时会等待；这里再留一个下限，应答异常地快时也不空转。
        self._stop.wait(0.2)
        if events:
            self._after = max([self._after] + [e.get("seq", 0) for e in events])
            try:
                status = self._client.status()
            except IPCError:
                return
            self._on_status(status, None)
            self._on_events(events, status)

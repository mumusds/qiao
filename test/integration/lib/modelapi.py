#!/usr/bin/env python3
"""实验网 C 上的假“模型 API”与假管理页。只用标准库，仅供 test/integration 使用。

  modelapi.py api  <地址> <端口> <证书目录> <令牌文件> <访问记录>   HTTPS；须带 Authorization: Bearer <令牌>
  modelapi.py page <地址> <端口>                                     HTTP；一个固定页面，代表“C 的管理页”
  POST /v1/upload 读完整个正文（至多 64 MiB），回 {"bytes": 字节数, "sha256": 摘要}：实验网用它核对大请求经隧道完整送达。
  modelapi.py client <地址> <端口> <CA 证书> <令牌文件> <间隔秒> <记录文件>
      持续调用 POST /v1/completions（单次超时 1 秒），每次追加一行“毫秒 结果码”（连不上记 0）。令牌只从文件读。

api 首次运行时在证书目录生成自签证书（openssl）。访问记录每行一条：时间、对端地址、路径、结果码；
不记令牌、不记请求正文。
"""
import hashlib
import http.server
import json
import os
import ssl
import subprocess
import sys
import time


def serve_api(addr, port, certdir, token_file, log_path):
    os.makedirs(certdir, exist_ok=True)
    crt, key = os.path.join(certdir, "api.crt"), os.path.join(certdir, "api.key")
    if not os.path.exists(crt):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=model-api",
                        "-addext", "subjectAltName=IP:" + addr], check=True, capture_output=True)
    token = open(token_file).read().strip()

    class H(http.server.BaseHTTPRequestHandler):
        def _reply(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            with open(log_path, "a") as f:
                f.write("%d %s %s %d\n" % (time.time(), self.client_address[0], self.path, code))

        def do_GET(self):
            if self.headers.get("Authorization", "") != "Bearer " + token:
                return self._reply(401, {"error": "unauthorized"})
            if self.path == "/v1/models":
                return self._reply(200, {"data": [{"id": "lab-model"}]})
            return self._reply(404, {"error": "not found"})

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0") or 0)
            if self.path == "/v1/upload" and self.headers.get("Authorization", "") == "Bearer " + token and n <= 64 << 20:
                h, left = hashlib.sha256(), n
                while left > 0:
                    b = self.rfile.read(min(left, 1 << 20))
                    if not b:
                        break
                    h.update(b)
                    left -= len(b)
                return self._reply(200, {"bytes": n - left, "sha256": h.hexdigest()})
            self.rfile.read(min(n, 65536))
            if self.headers.get("Authorization", "") != "Bearer " + token:
                return self._reply(401, {"error": "unauthorized"})
            if self.path == "/v1/completions":
                return self._reply(200, {"choices": [{"text": "ok"}]})
            return self._reply(404, {"error": "not found"})

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer((addr, port), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(crt, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


def serve_page(addr, port):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            data = b"<html><body>C admin</body></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    http.server.ThreadingHTTPServer((addr, port), H).serve_forever()


def client(addr, port, cafile, token_file, interval, log_path):
    import http.client

    token = open(token_file).read().strip()
    ctx = ssl.create_default_context(cafile=cafile)
    body = json.dumps({"prompt": "ping", "max_tokens": 1})
    with open(log_path, "a", buffering=1) as f:
        while True:
            code = 0
            try:
                c = http.client.HTTPSConnection(addr, port, timeout=1, context=ctx)
                c.request("POST", "/v1/completions", body, {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
                r = c.getresponse()
                r.read()
                code = r.status
                c.close()
            except (OSError, http.client.HTTPException):
                pass
            f.write("%d %d\n" % (time.time() * 1000, code))
            time.sleep(interval)


if __name__ == "__main__":
    if sys.argv[1] == "client":
        client(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], float(sys.argv[6]), sys.argv[7])
    elif sys.argv[1] == "api":
        serve_api(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6])
    else:
        serve_page(sys.argv[2], int(sys.argv[3]))

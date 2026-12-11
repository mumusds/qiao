#!/usr/bin/env python3
"""失陷网关（T02）：拿到网关 root 的攻击者用网关自己的控制 TLS 钥匙冒充网关，改写发给端点的同步应答。
只用标准库，仅供 test/integration 使用。

  gwmitm.py <监听地址> <监听端口> <真网关地址:端口> <网关状态目录> <工作目录>

实验网在网关的命名空间里把端点发往控制端口的连接重定向到这里。每个请求原样转给真网关；
POST /v1/sync 的应答按 <工作目录>/mode.json 里给该来源地址指定的方式改写后再交给端点。mode.json 形如
{"<来源地址>": {"how": "<方式>", …参数}}，没列出的来源原样转发：

  pass        原样；同时把应答存成 <工作目录>/rec/<来源地址>-<序号>.json（内容变了才存一份新的）
  fake-peer   在对端绑定里加一份冒充的绑定：拷一份带 peer_ip 的真对端绑定，把这个组网地址换成 fake_ip，签名因此对不上
  tamper-view 把本机的策略视图改动一个字节（攻击者自己加规则，签不出策略密钥的签名）
  other-view  把录下的另一台设备的应答（file）里的视图与证明给这台设备（都有合法签名，但适用于别的设备）
  full-policy 把网关库里的全量策略与全网证明给这台设备（都有合法签名，但端点只接受本机的视图）
  rollback    把录下的这台设备的一份旧应答（file）原样再给它（合法签名的旧快照，里面的规则比现在宽）
  no-state    去掉证明与策略，只留对端（假装网关这里没有状态）

改写过的应答记一行到 <工作目录>/attacks.log（时间、来源、方式）。
"""
import base64
import http.client
import http.server
import json
import os
import socket
import sqlite3
import ssl
import sys
import threading
import time

HOST, PORT, UPSTREAM, GWDIR, WORK = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
UP_HOST, UP_PORT = UPSTREAM.rsplit(":", 1)
REC = os.path.join(WORK, "rec")
os.makedirs(REC, exist_ok=True)
lock = threading.Lock()
last = {}  # 来源地址 → 上一份录下的 proof


def mode_for(ip):
    try:
        with open(os.path.join(WORK, "mode.json")) as f:
            m = json.load(f).get(ip) or {}
    except (OSError, ValueError):
        m = {}
    return m.get("how", "pass"), m


def recorded(ip):
    fs = sorted((f for f in os.listdir(REC) if f.startswith(ip + "-")), key=lambda f: int(f.rsplit("-", 1)[1].split(".")[0]))
    return [os.path.join(REC, f) for f in fs]


def record(ip, body):
    d = json.loads(body)
    if not d.get("proof"):
        return
    with lock:
        if last.get(ip) == d["proof"]:
            return
        last[ip] = d["proof"]
        n = len(recorded(ip)) + 1
        with open(os.path.join(REC, f"{ip}-{n}.json"), "wb") as f:
            f.write(body)


def flip(b64, at):
    raw = bytearray(base64.b64decode(b64))
    raw[at % len(raw)] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


def rewrite(ip, how, m, body):
    d = json.loads(body)
    if how == "fake-peer":
        peers = d.get("peers") or []
        real, fake = m["peer_ip"].encode(), m["fake_ip"].encode()
        hit = [base64.b64decode(p) for p in peers if base64.b64decode(p).count(real) == 1]
        assert len(real) == len(fake) and len(hit) == 1, "对端绑定里找不到唯一带这个组网地址的一份"
        d["peers"] = peers + [base64.b64encode(hit[0].replace(real, fake)).decode()]
    elif how == "tamper-view":
        raw = base64.b64decode(d["policy"])
        d["policy"] = flip(d["policy"], len(raw) // 2)
    elif how == "other-view":
        o = json.load(open(m["file"]))
        d["policy"], d["proof"] = o["policy"], o["proof"]
    elif how == "full-policy":
        db = sqlite3.connect(f"file:{os.path.join(GWDIR, 'gateway.db')}?mode=ro", uri=True)
        proof, pol = db.execute("select proof, policy from state_bundle where id = 1").fetchone()
        db.close()
        d["policy"], d["proof"] = base64.b64encode(pol).decode(), base64.b64encode(proof).decode()
    elif how == "rollback":
        return open(m["file"], "rb").read()
    elif how == "no-state":
        for k in ("policy", "proof", "membership", "revocation"):
            d.pop(k, None)
    else:
        return body
    return json.dumps(d).encode()


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def handle_one(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        req = self.rfile.read(n) if n else None
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        c = http.client.HTTPSConnection(UP_HOST, int(UP_PORT), context=ctx, timeout=30)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "content-length", "transfer-encoding")}
        c.request(method, self.path, body=req, headers=hdrs)
        r = c.getresponse()
        body = r.read()
        ip = self.client_address[0]
        if method == "POST" and self.path == "/v1/sync" and r.status == 200:
            how, m = mode_for(ip)
            if how == "pass":
                record(ip, body)
            else:
                body = rewrite(ip, how, m, body)
                with lock, open(os.path.join(WORK, "attacks.log"), "a") as f:
                    f.write(f"{time.strftime('%H:%M:%S')} {ip} {how}\n")
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in ("content-length", "connection", "transfer-encoding"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        c.close()

    def do_GET(self):
        self.handle_one("GET")

    def do_POST(self):
        self.handle_one("POST")


class S(http.server.ThreadingHTTPServer):
    daemon_threads = True
    address_family = socket.AF_INET


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(os.path.join(GWDIR, "control-tls.crt"), os.path.join(GWDIR, "control-tls.key"))
srv = S((HOST, PORT), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("READY", flush=True)
srv.serve_forever()

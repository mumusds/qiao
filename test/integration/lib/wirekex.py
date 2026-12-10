#!/usr/bin/env python3
"""从线路上读出实际协商的密钥交换（TLS 与 SSH）。只用标准库，仅供 test/integration 使用。

  wirekex.py <接口> <TCP 端口> <输出 JSON>

在当前网络命名空间里用 AF_PACKET 抓这个接口上进出该端口的 TCP 包，按序号拼回两个方向的字节流，收到 SIGTERM 时
把每条连接的结果写成 JSON 后退出：
  TLS：ClientHello 提供的组（supported_groups）与密钥份额的组（key_share）、ServerHello 选定的组、版本与套件；
       有 HelloRetryRequest 时也记下。流的开头可以有明文前缀（SMTP 的 STARTTLS）。
  SSH：双方的版本行；双方 KEXINIT 的算法列表，并按 RFC 4253 7.1 节算出选定的密钥交换、主机密钥与加密算法
       （取客户端列表里第一个服务端也支持的）。
不解密、不记录任何载荷：只有握手里本来就是明文的算法标识。隧道接口上抓的是隧道解开之后的包，所以看到的是应用层的协商。
"""
import json
import os
import signal
import socket
import struct
import sys

GROUPS = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "X25519", 0x001E: "X448",
          0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
          0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x11EB: "SecP256r1MLKEM768",
          0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x6399: "X25519Kyber768Draft00"}
SUITES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256"}
VERSIONS = {0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
LIMIT = 256 << 10  # 每个方向只拼前 256 KiB：握手都在开头


def gname(g):
    return GROUPS.get(g, "0x%04x" % g)


def u16(b, i):
    return struct.unpack_from("!H", b, i)[0]


def exts(b, i, end):
    out = {}
    while i + 4 <= end:
        t, n = struct.unpack_from("!HH", b, i)
        out[t] = b[i + 4:i + 4 + n]
        i += 4 + n
    return out


def tls_messages(stream):
    """从字节流里找第一条 TLS 握手记录，接着取出其后各条握手记录里的握手消息（类型，正文）。"""
    i = 0
    while i + 6 <= len(stream):
        if stream[i] == 0x16 and stream[i + 1] == 0x03 and stream[i + 2] in (1, 3) and stream[i + 5] in (1, 2):
            break
        i += 1
    else:
        return []
    hs = b""
    while i + 5 <= len(stream):
        ctype, n = stream[i], u16(stream, i + 3)
        if ctype == 0x16:
            hs += stream[i + 5:i + 5 + n]
        elif ctype != 0x14:  # 兼容用的 ChangeCipherSpec 跳过；遇到加密记录就停
            break
        i += 5 + n
    msgs, j = [], 0
    while j + 4 <= len(hs):
        t, n = hs[j], int.from_bytes(hs[j + 1:j + 4], "big")
        if j + 4 + n > len(hs):
            break
        msgs.append((t, hs[j + 4:j + 4 + n]))
        j += 4 + n
    return msgs


def client_hello(b):
    i = 2 + 32
    i += 1 + b[i]
    i += 2 + u16(b, i)
    i += 1 + b[i]
    e = exts(b, i + 2, i + 2 + u16(b, i))
    r = {}
    if 10 in e:
        g = e[10]
        r["offered_groups"] = [gname(u16(g, k)) for k in range(2, 2 + u16(g, 0), 2)]
    if 51 in e:
        ks, k, shares = e[51], 2, []
        while k + 4 <= len(ks):
            grp, n = struct.unpack_from("!HH", ks, k)
            shares.append(gname(grp))
            k += 4 + n
        r["key_shares"] = shares
    if 43 in e:
        v = e[43]
        r["offered_versions"] = [VERSIONS.get(u16(v, k), "0x%04x" % u16(v, k)) for k in range(1, 1 + v[0], 2)]
    return r


def server_hello(b):
    hrr = b[2:34] == HRR
    i = 2 + 32
    i += 1 + b[i]
    suite = u16(b, i)
    i += 3
    e = exts(b, i + 2, i + 2 + u16(b, i))
    r = {"hello_retry_request": hrr, "suite": SUITES.get(suite, "0x%04x" % suite)}
    if 43 in e:
        r["version"] = VERSIONS.get(u16(e[43], 0), "0x%04x" % u16(e[43], 0))
    else:
        r["version"] = VERSIONS.get(u16(b, 0), "0x%04x" % u16(b, 0))
    if 51 in e:
        r["selected_group"] = gname(u16(e[51], 0))
    return r


def ssh_side(stream):
    nl = stream.find(b"\n")
    if not stream.startswith(b"SSH-") or nl < 0:
        return None
    r = {"banner": stream[:nl].rstrip(b"\r").decode("ascii", "replace")}
    p = stream[nl + 1:]
    if len(p) < 6 or p[5] != 20:  # SSH_MSG_KEXINIT
        return r
    n = struct.unpack_from("!I", p, 0)[0]
    pl = p[5:4 + n]
    i, lists = 1 + 16, []
    for _ in range(10):
        k = struct.unpack_from("!I", pl, i)[0]
        lists.append(pl[i + 4:i + 4 + k].decode("ascii", "replace").split(","))
        i += 4 + k
    r.update(kex=lists[0], host_key=lists[1], enc_c2s=lists[2], enc_s2c=lists[3])
    return r


def first_common(c, s):
    return next((a for a in c if a in s), None)


def analyse(cs, sc):
    if cs.startswith(b"SSH-") or sc.startswith(b"SSH-"):
        c, s = ssh_side(cs) or {}, ssh_side(sc) or {}
        r = {"proto": "ssh", "client_banner": c.get("banner"), "server_banner": s.get("banner")}
        if "kex" in c and "kex" in s:
            r.update(client_kex=c["kex"], server_kex=s["kex"], kex=first_common(c["kex"], s["kex"]),
                     host_key=first_common(c["host_key"], s["host_key"]), cipher_c2s=first_common(c["enc_c2s"], s["enc_c2s"]))
        return r
    r = {"proto": "tls", "hellos": []}
    for side, msgs in (("client", tls_messages(cs)), ("server", tls_messages(sc))):
        for t, body in msgs:
            try:
                if side == "client" and t == 1:
                    r["hellos"].append(dict(client_hello(body), side="client"))
                elif side == "server" and t == 2:
                    r["hellos"].append(dict(server_hello(body), side="server"))
            except (IndexError, struct.error):
                r.setdefault("errors", []).append("%s 的握手消息解析失败" % side)
    srv = [h for h in r["hellos"] if h["side"] == "server" and not h["hello_retry_request"]]
    cli = [h for h in r["hellos"] if h["side"] == "client"]
    if srv:
        r.update(version=srv[-1].get("version"), suite=srv[-1].get("suite"), group=srv[-1].get("selected_group"))
    if cli:
        r["offered_groups"] = cli[0].get("offered_groups")
        r["key_shares"] = cli[0].get("key_shares")
    if not srv and not cli:
        return None
    return r


def main():
    iface, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3))  # ETH_P_ALL；SOCK_DGRAM 去掉链路层头
    s.bind((iface, 0))
    flows = {}  # (源, 源端口, 目的, 目的端口) → {"isn": 序号或 None, "seg": {序号: 载荷}, "syn": 是否是发起方}
    order = []

    def finish(*_):
        res = []
        for key in order:
            src, sp, dst, dp = key
            if dp != port:
                continue
            rev = (dst, dp, src, sp)
            r = analyse(assemble(flows.get(key)), assemble(flows.get(rev)))
            if r:
                r.update(client="%s:%d" % (src, sp), server="%s:%d" % (dst, dp))
                res.append(r)
        with open(out + ".tmp", "w") as f:
            json.dump(res, f, ensure_ascii=False, indent=1)
        os.replace(out + ".tmp", out)
        sys.exit(0)

    def assemble(fl):
        if not fl or not fl["seg"]:
            return b""
        seq = fl["isn"] if fl["isn"] is not None else min(fl["seg"])
        data = b""
        while seq in fl["seg"] and len(data) < LIMIT:
            p = fl["seg"][seq]
            data += p
            seq = (seq + len(p)) & 0xFFFFFFFF
        return data

    signal.signal(signal.SIGTERM, finish)
    signal.signal(signal.SIGINT, finish)
    print("READY", flush=True)
    while True:
        pkt = s.recv(65535)
        if len(pkt) < 20 or pkt[0] >> 4 != 4 or pkt[9] != 6:
            continue
        ihl = (pkt[0] & 15) * 4
        tot = u16(pkt, 2)
        t = pkt[ihl:tot]
        if len(t) < 20:
            continue
        sp, dp, seq = struct.unpack_from("!HHI", t, 0)
        if port not in (sp, dp):
            continue
        off, flags = (t[12] >> 4) * 4, t[13]
        key = (socket.inet_ntoa(pkt[12:16]), sp, socket.inet_ntoa(pkt[16:20]), dp)
        fl = flows.get(key)
        if fl is None:
            fl = flows[key] = {"isn": None, "seg": {}}
            order.append(key)
        if flags & 0x02:  # SYN：后面的数据从 序号+1 开始
            fl["isn"] = (seq + 1) & 0xFFFFFFFF
        payload = t[off:]
        if payload and seq not in fl["seg"] and sum(len(v) for v in fl["seg"].values()) < LIMIT:
            fl["seg"][seq] = payload


if __name__ == "__main__":
    main()

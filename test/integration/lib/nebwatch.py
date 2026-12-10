#!/usr/bin/env python3
"""记下一个接口上隧道 UDP 包里旁观者看得到的字段（T03）。只用标准库，仅供 test/integration 使用。

  nebwatch.py <接口> <UDP 端口> <输出 JSON> [名称=文字 | 名称=ip:点分地址 …]

在当前网络命名空间里用 AF_PACKET 抓进出该端口的 UDP 包，收到 SIGTERM 时写出汇总后退出：
  - 外层：源与目的地址端口、包长、时刻；隧道头的版本、类型、子类型、对端索引、计数器（头 16 字节本来就是明文）；
  - 经中继的包（message/relay）：中继只做认证、不加密，里面那个端到端的包原样可见，同样记它的头；
  - 握手包（外层或中继里层）：按给出的名称逐个查载荷里有没有这段文字或这个地址的 4 个字节（证书是否明文可见）；
  - 全部载荷里有没有给出的标记文字（明文业务是否泄露）。
不保存载荷本身。
"""
import collections
import json
import os
import signal
import socket
import struct
import sys
import time

TYPES = {0: "handshake", 1: "message", 2: "recvError", 3: "lightHouse", 4: "test", 5: "closeTunnel", 6: "control"}
SUB = {(0, 0): "ix_psk0", (1, 0): "none", (1, 1): "relay", (4, 0): "request", (4, 1): "reply"}


def hdr(b):
    if len(b) < 16:
        return None
    t, st = b[0] & 15, b[1]
    ri, c = struct.unpack_from("!IQ", b, 4)
    return {"version": b[0] >> 4, "type": TYPES.get(t, str(t)), "subtype": SUB.get((t, st), str(st)), "remote_index": ri, "counter": c}


def main():
    iface, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    needles = {}
    for a in sys.argv[4:]:
        k, v = a.split("=", 1)
        needles[k] = socket.inet_aton(v[3:]) if v.startswith("ip:") else v.encode()
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3))
    s.bind((iface, 0))
    kinds = collections.Counter()
    sizes = collections.defaultdict(list)
    flows = collections.Counter()
    samples = collections.defaultdict(list)
    found = collections.defaultdict(lambda: collections.Counter())
    t0 = time.time()

    def finish(*_):
        res = {"seconds": round(time.time() - t0, 1), "packets": sum(kinds.values()),
               "kinds": [{"kind": k, "packets": n, "min_len": min(sizes[k]), "max_len": max(sizes[k])} for k, n in kinds.most_common()],
               "flows": [{"flow": f, "packets": n} for f, n in flows.most_common()],
               "samples": samples,
               "found": {k: dict(v) for k, v in found.items()},
               "not_found": [k for k in needles if k not in found]}
        with open(out + ".tmp", "w") as f:
            json.dump(res, f, ensure_ascii=False, indent=1)
        os.replace(out + ".tmp", out)
        sys.exit(0)

    signal.signal(signal.SIGTERM, finish)
    signal.signal(signal.SIGINT, finish)
    print("READY", flush=True)
    while True:
        pkt = s.recv(65535)
        if len(pkt) < 28 or pkt[0] >> 4 != 4 or pkt[9] != 17:
            continue
        ihl = (pkt[0] & 15) * 4
        sp, dp = struct.unpack_from("!HH", pkt, ihl)
        if port not in (sp, dp):
            continue
        u = pkt[ihl + 8:struct.unpack_from("!H", pkt, 2)[0]]
        h = hdr(u)
        if h is None:
            continue
        kind = h["type"] + "/" + h["subtype"]
        inner = None
        if kind == "message/relay":
            inner = hdr(u[16:])
            if inner:
                kind += " → " + inner["type"] + "/" + inner["subtype"]
        kinds[kind] += 1
        sizes[kind].append(len(u))
        flows["%s:%d → %s:%d" % (socket.inet_ntoa(pkt[12:16]), sp, socket.inet_ntoa(pkt[16:20]), dp)] += 1
        if len(samples[kind]) < 3:
            samples[kind].append({"t": round(time.time() - t0, 3), "src": "%s:%d" % (socket.inet_ntoa(pkt[12:16]), sp),
                                  "dst": "%s:%d" % (socket.inet_ntoa(pkt[16:20]), dp), "len": len(u), "header": h, "inner_header": inner})
        where = kind if (h["type"] == "handshake" or (inner and inner["type"] == "handshake")) else "其他包"
        stage = (inner or h)["counter"]
        for k, v in needles.items():
            if v in u:
                found[k]["%s（计数器 %d）" % (where, stage) if where != "其他包" else where] += 1


if __name__ == "__main__":
    main()

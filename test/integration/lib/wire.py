#!/usr/bin/env python3
"""隧道外层报文的抓取与重新注入（X01：重放、乱序、计数器边界、篡改）。只用标准库，仅供 test/integration 使用。

  wire.py capture <接口> <源地址> <目的地址> <UDP 端口> <输出文件>
      在当前命名空间用 AF_PACKET 抓该接口上收到的 源地址:端口 → 目的地址:端口 的 UDP 包（抓在本机防火墙之前），
      每个包的整份 IP 报文写一行十六进制，收到 SIGTERM 退出。
  wire.py inject <文件> <方式> [行号…]
      在当前命名空间用原始套接字把文件里的报文发出（源地址照抄）。抓到的 UDP 校验和是发送方交给网卡卸载的部分和
      （veth 不补全），原样发出会被接收方内核当作坏包丢掉，到不了隧道；所以发出前一律按 RFC 768 重算校验和，
      其余字节按方式处理。方式：
        asis     不改
        flip     把密文最后一个字节改一位（认证标签对不上）
        counter  把隧道头里的消息计数器改成 2^64-1（计数器是认证数据的一部分）
      不给行号时发全部。每发一个打印 "counter=<原计数器> type=<类型> len=<长度>"。
  wire.py counters <文件>
      打印每个报文的隧道头：类型、子类型与消息计数器。
  wire.py sink <地址> <端口> <记录文件>
      收组网里的 UDP 业务包，每个包的内容写一行。
  wire.py send <地址> <端口> <标记> [个数]
      发 个数（默认 1）个内容为 "<标记>-<序号>" 的 UDP 包；每 200 个歇 20 毫秒，免得发送端自己丢包。

隧道头（上游 header 包）：第 0 字节高 4 位版本、低 4 位类型，第 1 字节子类型，第 4～7 字节对端索引，第 8～15 字节计数器（大端）。
类型 1 是业务消息。只看头部的明文字段，不解密。
"""
import signal
import socket
import struct
import sys
import time

ETH_P_IP = 0x0800


def ihl(pkt):
    return (pkt[0] & 0x0F) * 4


def capture(iface, src, dst, port, out):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP))
    s.bind((iface, 0))
    s.settimeout(0.2)
    want = (socket.inet_aton(src), socket.inet_aton(dst))
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    with open(out, "w") as f:
        print("READY", flush=True)
        while not stop:
            try:
                pkt, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            if addr[2] != socket.PACKET_HOST or len(pkt) < 20 or pkt[9] != 17 or (pkt[12:16], pkt[16:20]) != want:
                continue
            h = ihl(pkt)
            sport, dport = struct.unpack(">HH", pkt[h:h + 4])
            if sport != port or dport != port:
                continue
            f.write(pkt.hex() + "\n")
            f.flush()


def tunnel_header(pkt):
    u = pkt[ihl(pkt) + 8:]
    return u[0] & 0x0F, u[1], struct.unpack(">Q", u[8:16])[0]


def udp_checksum(b, h):
    """按 RFC 768 就地重算 IPv4 报文 b（IP 头长 h）里的 UDP 校验和。"""
    ulen = struct.unpack(">H", b[h + 4:h + 6])[0]
    b[h + 6:h + 8] = b"\x00\x00"
    data = bytes(b[12:20]) + b"\x00\x11" + struct.pack(">H", ulen) + bytes(b[h:h + ulen])
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(">%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    b[h + 6:h + 8] = struct.pack(">H", (~s & 0xFFFF) or 0xFFFF)


def inject(path, how, lines):
    pkts = [bytes.fromhex(l.strip()) for l in open(path) if l.strip()]
    if lines:
        pkts = [pkts[int(i) - 1] for i in lines]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    for p in pkts:
        t, _, ctr = tunnel_header(p)
        b = bytearray(p)
        h = ihl(b)
        if how == "flip":
            b[-1] ^= 0x01
        elif how == "counter":
            b[h + 8 + 8:h + 8 + 16] = b"\xff" * 8
        udp_checksum(b, h)  # 改过的报文也重算：让它过了接收方内核的检查、交到隧道，由隧道自己的认证拒绝
        dst = socket.inet_ntoa(bytes(b[16:20]))
        s.sendto(bytes(b), (dst, 0))
        print(f"counter={ctr} type={t} len={len(b)}")


def counters(path):
    for i, l in enumerate(open(path), 1):
        if l.strip():
            t, st, ctr = tunnel_header(bytes.fromhex(l.strip()))
            print(f"{i} type={t} subtype={st} counter={ctr}")


def sink(host, port, out):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, port))
    with open(out, "a") as f:
        while True:
            data, _ = s.recvfrom(2048)
            f.write(data.decode(errors="replace") + "\n")
            f.flush()


def send(host, port, label, n):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(1, n + 1):
        s.sendto(f"{label}-{i}".encode(), (host, port))
        if i % 200 == 0:
            time.sleep(0.02)


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "capture":
        capture(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6])
    elif cmd == "inject":
        inject(sys.argv[2], sys.argv[3], sys.argv[4:])
    elif cmd == "counters":
        counters(sys.argv[2])
    elif cmd == "sink":
        sink(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    elif cmd == "send":
        send(sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5]) if len(sys.argv) > 5 else 1)
    else:
        sys.exit("用法见文件开头")

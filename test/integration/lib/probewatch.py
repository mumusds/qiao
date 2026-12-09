#!/usr/bin/env python3
"""在以太网接口上记下本机发往某个底层地址与 UDP 端口的每个包，按隧道消息种类分开。只用标准库，需 root。

  probewatch.py <接口> <源地址> <目的地址> <目的端口> <记录文件>
      每个包追加一行：“<毫秒，墙上时钟> <种类> <UDP 载荷字节数>”，直到被杀掉。
      种类取隧道头第一个字节的低 4 位：handshake、message、recv_error、lighthouse、test、close、control；
      只有 1 个字节的是打洞包 punch。

实验网用它统计“向候选地址发出的探测”：回切冷却期内与之后的退避期内各发了多少个测试包与握手包（NET-01、PRIV-01）。
在发出一侧抓，所以要把阻断放在对端的入口，本机发出的包才看得见。
"""
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
KINDS = {0: "handshake", 1: "message", 2: "recv_error", 3: "lighthouse", 4: "test", 5: "close", 6: "control"}


def main() -> int:
    iface, src, dst, port, out = sys.argv[1], socket.inet_aton(sys.argv[2]), socket.inet_aton(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    with open(out, "a", buffering=1) as f:
        while True:
            data = sock.recv(65535)
            if len(data) < 42 or data[12:14] != b"\x08\x00":
                continue
            ip = data[14:]
            if ip[9] != 17 or ip[12:16] != src or ip[16:20] != dst:
                continue
            udp = ip[(ip[0] & 0x0F) * 4:]
            if struct.unpack("!H", udp[2:4])[0] != port:
                continue
            payload = udp[8:struct.unpack("!H", udp[4:6])[0]]
            kind = "punch" if len(payload) == 1 else KINDS.get(payload[0] & 0x0F, "other") if payload else "other"
            f.write("%d %s %d\n" % (time.time() * 1000, kind, len(payload)))


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    sys.exit(main())

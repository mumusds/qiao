#!/usr/bin/env python3
"""在接口上记下每个发往某 TCP 端口的 SYN（新建连接）的时刻。只用标准库，需 root。

  synwatch.py <接口> <目的端口> <记录文件>
      每个 SYN 追加一行：“<毫秒，墙上时钟> <源地址> <目的地址>”。直到被杀掉。

实验网用它取“通知首次发出”的时刻：B 向 A 的控制端口建连接即是发出通知（TUN 接口上没有以太网头）。
"""
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003


def main() -> int:
    iface, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    with open(out, "a", buffering=1) as f:
        while True:
            data = sock.recv(65535)
            if len(data) < 40 or data[0] >> 4 != 4 or data[9] != 6:
                continue
            ihl = (data[0] & 0x0F) * 4
            tcp = data[ihl:]
            if len(tcp) < 14:
                continue
            dport = struct.unpack("!H", tcp[2:4])[0]
            if dport == port and tcp[13] & 0x12 == 0x02:
                f.write("%d %s %s\n" % (time.time() * 1000, socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20])))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    sys.exit(main())

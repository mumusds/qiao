#!/usr/bin/env python3
"""UDP 探测：用户态 RTT、乱序与大包。只用标准库，仅供 test/integration 使用。

  udpprobe.py echo <地址> <端口>
      原样回送收到的每个包，直到被杀掉。
  udpprobe.py rtt <地址> <端口> <次数>
      每 0.1 秒发一个 64 字节的包并等回送（超时 2 秒算丢），打印 "min avg p95 max 丢包数"（毫秒）。
      在用户态量：ping 用网卡收包时打的时间戳，看不到收包一侧 PREROUTING 里的推迟（test/tools/delayq）。
  udpprobe.py sink <地址> <端口> <空闲秒>
      收包直到空闲这么久，打印 "收到数 乱序数 用时秒 最大包长"。乱序 = 序号小于此前见过的最大序号。
  udpprobe.py blast <地址> <端口> <个数> <包长>
      尽快发这么多个带序号的包，打印 "发出数 用时秒"。
"""
import socket
import struct
import sys
import time


def main() -> int:
    cmd, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if cmd == "echo":
        s.bind((host, port))
        while True:
            d, a = s.recvfrom(65535)
            s.sendto(d, a)
    if cmd == "rtt":
        s.settimeout(2)
        r, lost = [], 0
        for _ in range(int(sys.argv[4])):
            t = time.perf_counter()
            s.sendto(b"x" * 64, (host, port))
            try:
                s.recv(2048)
                r.append((time.perf_counter() - t) * 1000)
            except socket.timeout:
                lost += 1
            time.sleep(0.1)
        if not r:
            print("0 0 0 0", lost)
            return 1
        r.sort()
        print("%.2f %.2f %.2f %.2f %d" % (r[0], sum(r) / len(r), r[max(0, int(round(0.95 * (len(r) - 1))))], r[-1], lost))
        return 0
    if cmd == "sink":
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        s.bind((host, port))
        s.settimeout(float(sys.argv[4]))
        got = ooo = biggest = 0
        hi, t0, t1 = -1, None, None
        try:
            while True:
                d = s.recv(65535)
                n = struct.unpack("!I", d[:4])[0] if len(d) >= 4 else 0
                t1 = time.time()
                t0 = t0 or t1
                got += 1
                ooo += n < hi
                hi, biggest = max(hi, n), max(biggest, len(d))
        except socket.timeout:
            pass
        print(got, ooo, "%.3f" % ((t1 - t0) if t0 else 0), biggest)
        return 0
    if cmd == "blast":
        n, size = int(sys.argv[4]), int(sys.argv[5])
        pad = b"\0" * (size - 4)
        t0 = time.time()
        for i in range(n):
            s.sendto(struct.pack("!I", i) + pad, (host, port))
        print(n, "%.3f" % (time.time() - t0))
        return 0
    print("用法见文件头", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

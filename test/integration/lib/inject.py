#!/usr/bin/env python3
"""向对端控制端口送一帧任意内容，打印应答状态。用来验证重放与冒名的对象不被采用。只用标准库。

  inject.py <本机组网地址> <对端组网地址> <端口> <种类 1|2|3> <十六进制内容文件>
  输出："status=<0 接受|1 稍后|2 拒绝> reply=<应答字节数>"；连不上时输出 "unreachable" 并返回 1。
"""
import socket
import struct
import sys

src, dst, port, kind, path = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
raw = bytes.fromhex(open(path).read().strip())
try:
    c = socket.create_connection((dst, port), timeout=3, source_address=(src, 0))
    c.settimeout(5)
    c.sendall(bytes([kind]) + struct.pack(">I", len(raw)) + raw)
    hdr = b""
    while len(hdr) < 6:
        chunk = c.recv(6 - len(hdr))
        if not chunk:
            raise OSError("closed")
        hdr += chunk
except OSError:
    print("unreachable")
    sys.exit(1)
print(f"status={hdr[0]} reply={struct.unpack('>I', hdr[2:])[0]}")

#!/usr/bin/env python3
"""测试用的极简 TCP 服务与客户端。只用标准库。

  tcp.py serve <绑定地址> <端口>          每个连接读一行，回 "ok:" + 该行
  tcp.py send  <地址> <端口> <内容> [超时秒]  成功打印应答并返回 0；否则返回 1
"""
import socket
import sys


def serve(host: str, port: int) -> None:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(3)
            line = c.makefile("rb").readline()
            c.sendall(b"ok:" + line)
        except OSError:
            pass
        finally:
            c.close()


def send(host: str, port: int, msg: str, timeout: float) -> int:
    try:
        with socket.create_connection((host, port), timeout=timeout) as c:
            c.settimeout(timeout)
            c.sendall(msg.encode() + b"\n")
            reply = c.makefile("rb").readline().decode().strip()
    except OSError:
        return 1
    print(reply)
    return 0 if reply == "ok:" + msg else 1


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(sys.argv[2], int(sys.argv[3]))
    else:
        sys.exit(send(sys.argv[2], int(sys.argv[3]), sys.argv[4], float(sys.argv[5]) if len(sys.argv) > 5 else 2.0))

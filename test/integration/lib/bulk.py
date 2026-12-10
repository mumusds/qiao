#!/usr/bin/env python3
"""吞吐工具：测经隧道的 TCP 吞吐。只用标准库。

  bulk.py serve <绑定地址> <端口>
      接受连接，读到对方关闭写方向为止，回一行 "<字节数> <秒>"（从收到第一个字节算到最后一个字节）。
  bulk.py send <地址> <端口> <秒>
      连上后尽快写这么久，关闭写方向，等对方回的那行，打印 "<Mbit/s> <字节数> <秒>"。连不上或等不到回话时退出码 1。
"""
import socket
import sys
import threading
import time

CHUNK = b"\0" * 65536


def serve(host: str, port: int) -> None:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(16)

    def one(c: socket.socket) -> None:
        n, t0, t1 = 0, 0.0, 0.0
        try:
            while True:
                b = c.recv(1 << 20)
                if not b:
                    break
                now = time.monotonic()
                if n == 0:
                    t0 = now
                n += len(b)
                t1 = now
            c.sendall(b"%d %.3f\n" % (n, t1 - t0))
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = s.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def send(host: str, port: int, seconds: float) -> int:
    try:
        c = socket.create_connection((host, port), timeout=5)
        c.settimeout(10)
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            c.sendall(CHUNK)
        c.shutdown(socket.SHUT_WR)
        c.settimeout(60)
        line = c.makefile().readline().split()
        n, sec = int(line[0]), float(line[1])
    except (OSError, ValueError, IndexError) as e:
        print("error", e)
        return 1
    print("%.2f %d %.3f" % (n * 8 / sec / 1e6 if sec > 0 else 0, n, sec))
    return 0


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(sys.argv[2], int(sys.argv[3]))
    else:
        sys.exit(send(sys.argv[2], int(sys.argv[3]), float(sys.argv[4])))

#!/usr/bin/env python3
"""长连接流量工具：用来测“阻断后最后一个包何时被交付”。只用标准库。

  flow.py serve <绑定地址> <端口> <记录文件>
      接受连接，每收到一行就回显，并把“最近一次收到数据的时刻（纳秒，墙上时钟）与累计行数”写进记录文件。
  flow.py pump <地址> <端口> <间隔秒> <状态文件>
      保持一条长连接，每隔一个间隔发一行并等回显；连接失效后不断重连。
      状态文件里写 "<连接序号> <该连接已确认的行数>"：同一连接序号上行数增长，说明已建立的流仍在交付。
"""
import os
import socket
import sys
import time


def write(path: str, text: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def serve(host: str, port: int, log: str) -> None:
    import threading

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(16)
    lock = threading.Lock()
    total = [0]

    def handle(c: socket.socket) -> None:
        try:
            f = c.makefile("rb")
            while True:
                line = f.readline()
                if not line:
                    return
                now = time.time_ns()
                with lock:
                    total[0] += 1
                    write(log, f"{now} {total[0]}\n")
                c.sendall(line)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def pump(host: str, port: int, interval: float, state: str) -> None:
    conn = 0
    while True:
        conn += 1
        acked = 0
        try:
            with socket.create_connection((host, port), timeout=0.5) as c:
                c.settimeout(0.5)
                f = c.makefile("rb")
                while True:
                    c.sendall(b"x\n")
                    if not f.readline():
                        break
                    acked += 1
                    write(state, f"{conn} {acked}\n")
                    time.sleep(interval)
        except OSError:
            pass
        write(state, f"{conn} {acked} dead\n")
        time.sleep(0.05)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "serve":
        serve(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    elif len(sys.argv) == 6 and sys.argv[1] == "pump":
        pump(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), sys.argv[5])
    else:
        print(__doc__, file=sys.stderr)
        sys.exit(2)

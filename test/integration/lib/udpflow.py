#!/usr/bin/env python3
"""UDP 序号流：用来测“阻断后 UDP 业务是否还有交付”。只用标准库。

  udpflow.py recv <绑定地址> <端口> <记录文件>
      收到一个包就原样回送，并把“最近一次收到的时刻（纳秒，墙上时钟）与累计包数”写进记录文件。
  udpflow.py send <地址> <端口> <间隔秒> <标记> <状态文件>
      每隔一个间隔发一个带序号与标记的包，并收回送；状态文件写“<已发> <已收回送> <最近收回送的时刻纳秒>”。

标记用来在物理口上搜明文：组网保护的业务在物理口上只能以密文出现。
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


def recv(host: str, port: int, log: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    n = 0
    while True:
        data, peer = s.recvfrom(2048)
        n += 1
        write(log, f"{time.time_ns()} {n}\n")
        try:
            s.sendto(data, peer)
        except OSError:
            pass


def send(host: str, port: int, interval: float, marker: str, state: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(interval)
    sent = got = 0
    last = 0
    while True:
        sent += 1
        try:
            s.sendto(f"{sent} {marker}".encode(), (host, port))
        except OSError:
            pass
        deadline = time.monotonic() + interval
        while time.monotonic() < deadline:
            try:
                s.settimeout(max(0.001, deadline - time.monotonic()))
                s.recvfrom(2048)
                got += 1
                last = time.time_ns()
            except (socket.timeout, OSError):
                break
        write(state, f"{sent} {got} {last}\n")
        rest = deadline - time.monotonic()
        if rest > 0:
            time.sleep(rest)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "recv":
        recv(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    elif len(sys.argv) == 7 and sys.argv[1] == "send":
        send(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), sys.argv[5], sys.argv[6])
    else:
        sys.exit(__doc__)

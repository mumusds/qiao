#!/usr/bin/env python3
"""连通性时间线：测“某个动作前后业务中断了多久”（renew_lab.sh 第 6a 步用）。只用标准库。
对端用 flow.py serve（逐行回显）。

  connwatch.py new <地址> <端口> <间隔秒> <超时秒> <记录文件>
      每隔一个间隔新建一条 TCP 连接，发一行、等回显、关闭。每次在记录文件里追加一行“<毫秒时刻> ok|fail”，
      时刻取这次尝试结束的时候。
  connwatch.py stream <地址> <端口> <间隔秒> <超时秒> <记录文件>
      保持一条长连接，每隔一个间隔发一行并等回显：回显到了记“<毫秒时刻> ok”；超时或出错记 fail，关掉重连，
      重新连上时记“<毫秒时刻> reconnect”。超时给得长（如 60 秒）时，短于它的中断表现为同一条连接上的一次停顿。
  connwatch.py gap <记录文件> <起（毫秒）> <止（毫秒）>
      打印“<最长中断毫秒> <fail 行数> <reconnect 行数>”：最长中断是该时段内相邻两次 ok 之间（含时段两端）最长的间隔。
"""
import socket
import sys
import time


def now_ms() -> int:
    return int(time.time() * 1000)


def log(f, word: str) -> None:
    f.write(f"{now_ms()} {word}\n")
    f.flush()


def new(host: str, port: int, every: float, timeout: float, path: str) -> None:
    with open(path, "a") as f:
        while True:
            try:
                with socket.create_connection((host, port), timeout=timeout) as s:
                    s.settimeout(timeout)
                    s.sendall(b"p\n")
                    log(f, "ok" if s.recv(16) else "fail")
            except OSError:
                log(f, "fail")
            time.sleep(every)


def stream(host: str, port: int, every: float, timeout: float, path: str) -> None:
    with open(path, "a") as f:
        first = True
        while True:
            try:
                with socket.create_connection((host, port), timeout=min(timeout, 2)) as s:
                    s.settimeout(timeout)
                    if not first:
                        log(f, "reconnect")
                    first = False
                    while True:
                        s.sendall(b"p\n")
                        if not s.recv(16):
                            raise OSError("closed")
                        log(f, "ok")
                        time.sleep(every)
            except OSError:
                log(f, "fail")
                time.sleep(0.2)


def gap(path: str, t0: int, t1: int) -> None:
    oks, fails, recon = [], 0, 0
    last_before = None
    for line in open(path):
        p = line.split()
        if len(p) != 2:
            continue
        t = int(p[0])
        if p[1] == "ok":
            if t < t0:
                last_before = t
            elif t <= t1:
                oks.append(t)
        elif t0 <= t <= t1:
            fails += p[1] == "fail"
            recon += p[1] == "reconnect"
    pts = [t0 if last_before is None else max(last_before, t0)] + oks + [t1]
    print(max(b - a for a, b in zip(pts, pts[1:])), fails, recon)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "gap":
        gap(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    else:
        {"new": new, "stream": stream}[mode](sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]), sys.argv[6])

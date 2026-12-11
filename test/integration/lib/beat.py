#!/usr/bin/env python3
"""撤销传播实验的心跳流（M3-A，NFR-03“持续流和新连接”）。只用标准库。

  beat.py serve <本机地址> <端口> <输出文件>
      逐连接逐行收。每个来源地址记最后一次收到数据的时刻（Unix 毫秒），每 0.1 秒把 {来源: 时刻} 写进输出文件（JSON，整体替换）。
  beat.py send <本机地址> <端口> <间隔毫秒> <输出文件> <目的地址>...
      向每个目的保持一条 TCP 连接，每隔一段时间发一行。连接断开或连不上时每 0.5 秒重连一次，每次重连都是新连接。
      每 0.1 秒把每个目的的 {last_connect: 最近一次连上的时刻, last_send: 最近一次写成功的时刻, connects: 次数} 写进输出文件。
收到 SIGTERM 时写最后一次后退出。
"""
import asyncio
import json
import os
import signal
import sys
import time


def now_ms() -> int:
    return int(time.time() * 1000)


def dump(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


async def writer(path: str, data: dict, stop: asyncio.Event) -> None:
    while not stop.is_set():
        dump(path, data)
        try:
            await asyncio.wait_for(stop.wait(), 0.1)
        except asyncio.TimeoutError:
            pass
    dump(path, data)


async def serve(host: str, port: int, out: str) -> None:
    last: dict = {}
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)

    async def conn(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        src = w.get_extra_info("peername")[0]
        try:
            while await r.readline():
                last[src] = now_ms()
        except OSError:
            pass
        finally:
            w.close()

    srv = await asyncio.start_server(conn, host, port, reuse_address=True)
    async with srv:
        await writer(out, last, stop)


async def send(host: str, port: int, every: float, out: str, dsts: list) -> None:
    st = {d: {"last_connect": 0, "last_send": 0, "connects": 0} for d in dsts}
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)

    async def one(dst: str) -> None:
        while not stop.is_set():
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(dst, port, local_addr=(host, 0)), 2)
            except (OSError, asyncio.TimeoutError):
                await asyncio.sleep(0.5)
                continue
            st[dst]["last_connect"] = now_ms()
            st[dst]["connects"] += 1
            try:
                seq = 0
                while not stop.is_set():
                    w.write(f"{host} {seq}\n".encode())
                    await asyncio.wait_for(w.drain(), 2)
                    st[dst]["last_send"] = now_ms()
                    seq += 1
                    await asyncio.sleep(every)
            except (OSError, asyncio.TimeoutError):
                pass
            finally:
                w.close()
            await asyncio.sleep(0.5)

    tasks = [asyncio.create_task(one(d)) for d in dsts]
    await writer(out, st, stop)
    for t in tasks:
        t.cancel()


if __name__ == "__main__":
    a = sys.argv[1:]
    if a and a[0] == "serve" and len(a) == 4:
        asyncio.run(serve(a[1], int(a[2]), a[3]))
    elif a and a[0] == "send" and len(a) >= 6:
        asyncio.run(send(a[1], int(a[2]), int(a[3]) / 1000, a[4], a[5:]))
    else:
        sys.exit(__doc__)

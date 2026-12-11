#!/usr/bin/env python3
"""规模实验的业务流（M3-A 第九批，NFR-05）。只用标准库。

  mesh.py run <本机组网地址> <对端组网地址> <TCP 端口> <UDP 端口> <TCP 流数> <UDP 流数> <每流每秒条数> <突发条数> <统计文件>

在本机地址上收：TCP 每条连接逐行核对“来源 流号 序号”，序号须从 0 起逐一递增；UDP 逐包核对，记重复与乱序。
同时向对端开 TCP、UDP 流，按固定速率发带序号的消息（每条约 200 字节）。
收到 SIGUSR1 时每条流立即多发“突发条数”条，标为突发；固定速率的标为常态。两类分开计数，丢失也分开算。
收到 SIGTERM 时停止发送，再收 5 秒，写最后一次统计后退出。每 5 秒把累计计数写进统计文件（JSON）。

统计里：
  tx / rx       发出 / 收到的条数，按协议与类别（s 常态，b 突发）分；rx 再按来源地址分
  tcp_connects  成功建立的连接次数（每条流第一次也算）；tcp_disconnects 已建立后断开的次数；tcp_connect_fail 连接失败次数
  tcp_seq_err   TCP 连接内序号不连续的次数（正常应为 0）
  udp_dup、udp_reorder  UDP 重复、乱序（序号小于已见最大序号）的包数
  max_lag_ms    发送比计划落后的最大毫秒数：路径卡住时发送会被拖住
"""
import asyncio
import json
import os
import signal
import socket
import sys
import time

PAD = 200


def line(src: str, flow: int, seq: int, kind: str) -> bytes:
    head = f"{src} {flow} {seq} {kind} "
    return (head + "x" * max(0, PAD - len(head) - 1) + "\n").encode()


class Stats:
    def __init__(self) -> None:
        self.tx = {"tcp": {"s": 0, "b": 0}, "udp": {"s": 0, "b": 0}}
        self.rx = {}  # 来源 → 协议 → 类别 → 条数
        self.tcp_connects = 0
        self.tcp_disconnects = 0
        self.tcp_connect_fail = 0
        self.tcp_seq_err = 0
        self.udp_dup = 0
        self.udp_reorder = 0
        self.max_lag_ms = 0.0
        self.udp_seen = {}  # (来源, 流) → 已见最大序号

    def got(self, src: str, proto: str, kind: str) -> None:
        r = self.rx.setdefault(src, {"tcp": {"s": 0, "b": 0}, "udp": {"s": 0, "b": 0}})
        r[proto][kind] += 1

    def dump(self, path: str, done: bool) -> None:
        d = {
            "t": time.time(), "done": done, "tx": self.tx, "rx": self.rx,
            "tcp_connects": self.tcp_connects, "tcp_disconnects": self.tcp_disconnects,
            "tcp_connect_fail": self.tcp_connect_fail, "tcp_seq_err": self.tcp_seq_err,
            "udp_dup": self.udp_dup, "udp_reorder": self.udp_reorder, "max_lag_ms": round(self.max_lag_ms, 1),
        }
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(d, f)
        os.replace(tmp, path)


def parse(b: bytes):
    p = b.split(b" ", 4)
    return p[0].decode(), int(p[1]), int(p[2]), p[3].decode()


async def main(me, peer, tport, uport, ntcp, nudp, rate, burst, out) -> None:
    st = Stats()
    stop = asyncio.Event()
    bursts = []  # 每条流一个事件：收到 SIGUSR1 时置位
    loop = asyncio.get_running_loop()

    async def serve_tcp(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        nxt = {}
        try:
            while True:
                b = await r.readline()
                if not b:
                    break
                src, flow, seq, kind = parse(b)
                if seq != nxt.get(flow, 0):
                    st.tcp_seq_err += 1
                nxt[flow] = seq + 1
                st.got(src, "tcp", kind)
        except (ConnectionError, ValueError, IndexError):
            pass
        finally:
            w.close()

    srv = await asyncio.start_server(serve_tcp, me, tport, reuse_address=True)

    class UDPRecv(asyncio.DatagramProtocol):
        def datagram_received(self, b, addr) -> None:
            try:
                src, flow, seq, kind = parse(b)
            except (ValueError, IndexError):
                return
            k = (src, flow)
            hi = st.udp_seen.get(k, -1)
            if seq == hi:
                st.udp_dup += 1
                return
            if seq < hi:
                st.udp_reorder += 1
            else:
                st.udp_seen[k] = seq
            st.got(src, "udp", kind)

    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        us.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)  # SO_RCVBUFFORCE（root）：突发时不在收方套接字上丢
    except OSError:
        us.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    us.bind((me, uport))
    await loop.create_datagram_endpoint(UDPRecv, sock=us)

    def lag(t_plan: float) -> None:
        d = (time.monotonic() - t_plan) * 1000
        if d > st.max_lag_ms:
            st.max_lag_ms = d

    async def tcp_flow(i: int, ev: asyncio.Event) -> None:
        seq = 0
        period = 1.0 / rate
        while not stop.is_set():
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(peer, tport, local_addr=(me, 0)), 5)
            except (OSError, asyncio.TimeoutError):
                st.tcp_connect_fail += 1
                await asyncio.sleep(1)
                continue
            st.tcp_connects += 1
            seq = 0  # 新连接从 0 起
            t_plan = time.monotonic()
            try:
                while not stop.is_set():
                    if ev.is_set():
                        ev.clear()
                        for _ in range(burst):
                            w.write(line(me, i, seq, "b")); seq += 1; st.tx["tcp"]["b"] += 1
                        await w.drain()
                    w.write(line(me, i, seq, "s")); seq += 1; st.tx["tcp"]["s"] += 1
                    await w.drain()
                    lag(t_plan)
                    t_plan += period
                    d = t_plan - time.monotonic()
                    if d > 0:
                        try:
                            await asyncio.wait_for(stop.wait(), d)
                        except asyncio.TimeoutError:
                            pass
                if stop.is_set():
                    w.close()
                    return
            except (ConnectionError, OSError):
                if not stop.is_set():
                    st.tcp_disconnects += 1
                await asyncio.sleep(1)

    async def udp_flow(i: int, ev: asyncio.Event) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((me, 0))
        s.setblocking(False)
        seq = 0
        period = 1.0 / rate
        t_plan = time.monotonic()

        def send(kind: str) -> None:
            nonlocal seq
            try:
                s.sendto(line(me, i, seq, kind), (peer, uport))
                st.tx["udp"][kind] += 1
            except OSError:
                pass  # 发不出去的不计入已发
            seq += 1

        while not stop.is_set():
            if ev.is_set():
                ev.clear()
                for _ in range(burst):
                    send("b")
                    if _ % 50 == 49:
                        await asyncio.sleep(0)
            send("s")
            lag(t_plan)
            t_plan += period
            d = t_plan - time.monotonic()
            if d > 0:
                try:
                    await asyncio.wait_for(stop.wait(), d)
                except asyncio.TimeoutError:
                    pass
        s.close()

    async def dumper() -> None:
        while not stop.is_set():
            st.dump(out, False)
            try:
                await asyncio.wait_for(stop.wait(), 5)
            except asyncio.TimeoutError:
                pass

    def on_burst() -> None:
        for ev in bursts:
            ev.set()

    loop.add_signal_handler(signal.SIGUSR1, on_burst)
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    await asyncio.sleep(3)  # 让环上各台的收方先起来
    tasks = [asyncio.create_task(dumper())]
    for i in range(ntcp):
        ev = asyncio.Event(); bursts.append(ev)
        tasks.append(asyncio.create_task(tcp_flow(i, ev)))
    for i in range(nudp):
        ev = asyncio.Event(); bursts.append(ev)
        tasks.append(asyncio.create_task(udp_flow(ntcp + i, ev)))
    await stop.wait()
    await asyncio.gather(*tasks, return_exceptions=True)
    await asyncio.sleep(5)  # 收完在途的
    srv.close()
    st.dump(out, True)


if __name__ == "__main__":
    if len(sys.argv) != 11 or sys.argv[1] != "run":
        sys.exit(__doc__)
    a = sys.argv[2:]
    asyncio.run(main(a[0], a[1], int(a[2]), int(a[3]), int(a[4]), int(a[5]), float(a[6]), int(a[7]), a[8]))

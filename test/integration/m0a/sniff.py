#!/usr/bin/env python3
"""在指定接口上抓取一段时间的原始帧，统计 UDP 包数并检查是否出现明文标记。

用法：sniff.py <接口> <秒数> <标记> <输出文件>
输出一行 JSON：frames、udp_frames、marker_hits。只用标准库，需 root。收到 SIGTERM 时提前结束并照常输出。
"""
import json
import signal
import socket
import sys
import time

ETH_P_ALL = 0x0003


def main() -> int:
    iface, seconds, marker, out_path = sys.argv[1], float(sys.argv[2]), sys.argv[3].encode(), sys.argv[4]
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    sock.settimeout(0.2)
    frames = udp_frames = marker_hits = 0
    deadline = [time.monotonic() + seconds]
    signal.signal(signal.SIGTERM, lambda *_: deadline.__setitem__(0, 0))
    while time.monotonic() < deadline[0]:
        try:
            data = sock.recv(65535)
        except socket.timeout:
            continue
        frames += 1
        # 以太网帧：EtherType 0x0800 且 IP 协议号 17 为 UDP；TUN 接口无以太网头，直接搜索标记即可
        if len(data) > 23 and data[12:14] == b"\x08\x00" and data[23] == 17:
            udp_frames += 1
        if marker in data:
            marker_hits += 1
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"iface": iface, "frames": frames, "udp_frames": udp_frames, "marker_hits": marker_hits}, f)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

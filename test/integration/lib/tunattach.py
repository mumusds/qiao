#!/usr/bin/env python3
"""试着附着到一个已存在的 TUN 接口并读包（install_lab.sh 第 5a 步用，上游差距 G9）。

用法：tunattach.py 接口名 秒数 [设备节点]
以当前账户对 /dev/net/tun（或给出的同设备号节点）做 TUNSETIFF（IFF_TUN | IFF_NO_PI，不带 IFF_TUN_EXCL，与 internal/hostnet 的 OpenTUN 相同）。
成功时在给定秒数内读包，打印“attached 包数”；被内核拒绝时打印“refused 错误名”。退出码总是 0，结论看输出。
不打印包的内容。脚本从标准输入喂给解释器即可（降权后的账户未必读得到仓库目录）。
"""
import errno
import fcntl
import os
import select
import struct
import sys
import time

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


def main():
    name, secs = sys.argv[1], float(sys.argv[2])
    try:
        fd = os.open(sys.argv[3] if len(sys.argv) > 3 else "/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TUN | IFF_NO_PI))
    except OSError as e:
        print("refused", errno.errorcode.get(e.errno, str(e.errno)))
        return
    n, end = 0, time.time() + secs
    while True:
        left = end - time.time()
        if left <= 0:
            break
        if select.select([fd], [], [], left)[0]:
            os.read(fd, 65535)
            n += 1
    print("attached", n)


if __name__ == "__main__":
    main()

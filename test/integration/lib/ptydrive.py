#!/usr/bin/env python3
"""用伪终端驱动交互程序：按脚本等提示、发回答（安装向导的实验网测试用，只用标准库）。

用法：ptydrive.py 脚本 记录文件 -- 命令 [参数…]

脚本每行“提示里的一段文字<TAB>回答”，按顺序等到这段文字出现再发回答（自动加回车）；
文字为空时不等，直接回答。空行与 # 开头的行跳过。特殊回答：
  <KILL>     向程序发 SIGKILL 并结束（模拟安装中途被杀）
  <WAIT n>   停 n 秒，不发送（供并发测试在程序停在提示上时做别的事）
记录文件是终端上看到的全部内容；隐藏输入（关了回显）的回答不会出现在里面。
退出码：程序的退出码；被信号终止时 128+信号；等不到提示 124；程序在提示出现前退出 125。
"""
import os
import pty
import re
import select
import signal
import sys
import time

TIMEOUT = 30


def main():
    if len(sys.argv) < 5 or sys.argv[3] != "--":
        sys.exit(__doc__)
    script, log, cmd = sys.argv[1], sys.argv[2], sys.argv[4:]
    steps = []
    for n, line in enumerate(open(script, encoding="utf-8"), 1):
        line = line.rstrip("\n")
        if line == "" or line.startswith("#"):
            continue
        if "\t" not in line:
            sys.exit(f"{script} 第 {n} 行没有制表符")
        steps.append(line.split("\t", 1))
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    out = open(log, "wb")
    buf, pos = b"", 0

    def read(timeout):
        nonlocal buf
        r, _, _ = select.select([fd], [], [], max(timeout, 0))
        if not r:
            return
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b""
        if not data:
            raise EOFError
        buf += data
        out.write(data)
        out.flush()

    def finish(code, why=""):
        if why:
            out.write(f"\n[ptydrive] {why}\n".encode())
            print(f"ptydrive：{why}", file=sys.stderr)
        out.close()
        sys.exit(code)

    for text, answer in steps:
        want = text.encode()
        deadline = time.time() + TIMEOUT
        while True:
            i = buf.find(want, pos)
            if i >= 0:
                pos = i + len(want)
                break
            if time.time() > deadline:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                finish(124, f"等不到提示“{text}”")
            try:
                read(deadline - time.time())
            except EOFError:
                _, st = os.waitpid(pid, 0)
                finish(125, f"程序在提示“{text}”出现前退出（{os.waitstatus_to_exitcode(st)}）")
        if answer == "<KILL>":
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            finish(128 + signal.SIGKILL)
        m = re.fullmatch(r"<WAIT (\d+)>", answer)
        if m:
            time.sleep(int(m.group(1)))
            continue
        time.sleep(0.05)  # 等程序进入读取（隐藏输入要先关掉回显）
        os.write(fd, answer.encode() + b"\r")
    deadline = time.time() + 120
    while True:
        if time.time() > deadline:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            finish(124, "答完以后程序没有结束")
        try:
            read(deadline - time.time())
        except EOFError:
            break
    _, st = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(st)
    finish(code if code >= 0 else 128 - code)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""核对连接日志里“直连 → 中继 → 直连”三条记录按时间接得上（links_lab.sh 第 6 步用）。

用法：linkchain.py connections.json 对端设备编号
读 qiaoctl connections --json 的输出，取该对端最新的三条：应依次是 direct（仍连着）、relay（已结束）、direct（已结束）。
已结束的两条都有结束时间，结束方式是 change（路径切换：与下一条的开始时刻相同，同一事务写下）或
down（断开：路径检查有一轮两条路径都没有；下一条的开始不早于它的结束）；不能是 unknown。
打印一行摘要；不符时退出码 1。
"""
import json
import sys

NAME = {"direct": "直连", "relay": "中继", "change": "路径切换", "down": "断开"}


def joined(a, b):
    """a 结束、b 接上：change 时刻相同；down 时 b 不早于 a 的结束。"""
    if not a.get("down"):
        return False
    if a["ended"] == "change":
        return a["down"] == b["up"]
    return a["ended"] == "down" and b["up"] >= a["down"]


def main():
    rows = [l for l in json.load(open(sys.argv[1])) if l["peer"] == sys.argv[2]][:3]
    if len(rows) < 3:
        print(f"只有 {len(rows)} 条")
        return 1
    new, mid, old = rows
    paths = [r["path"] for r in (old, mid, new)]
    if paths != ["direct", "relay", "direct"] or new["ended"] or new.get("down") or not joined(old, mid) or not joined(mid, new):
        print("；".join(f"{r['path']} {r['ended'] or 'open'} {r['up']}～{r.get('down', 0)}" for r in (old, mid, new)))
        return 1
    part = lambda r, nxt: f"{NAME[r['path']]}（{NAME[r['ended']]}，持续 {r['down'] - r['up']} 秒，到下一条相隔 {nxt['up'] - r['down']} 秒）"
    print(f"{part(old, mid)}→ {part(mid, new)}→ 直连（仍连着）")
    return 0


if __name__ == "__main__":
    sys.exit(main())

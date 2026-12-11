#!/usr/bin/env python3
"""进程资源采样（M3-A 第九批，NFR-02、NFR-05）。只用标准库。

  procstat.py sample <进程表文件> <间隔秒> <输出 CSV>
      每个间隔读一次进程表文件（每行“名称 进程号”，实验脚本在进程重启时改写它），
      对每个进程连同全部子孙进程合计常驻内存与 CPU 时间，追加一行到 CSV：
        墙上时刻秒, 名称, 进程号, 常驻内存 KiB, 累计 CPU 时钟滴答, 线程数, 进程数
      进程不在了的跳过。直到被结束。
  procstat.py report <CSV> <起点秒> <终点秒> [名称前缀=上限MiB/上限CPU% …]
      取时间窗内的样本，按名称算：常驻内存的最大、平均，CPU 占单核的平均百分比（相邻样本的差），
      前三分之一与后三分之一的平均常驻内存及其差、按最小二乘算出的走势（MiB/小时）。
      名称按前缀归类（如 qiaod-e01 归入 qiaod），给出每类的最大值；给了上限的类逐项判定。
"""
import csv
import os
import sys
import time

TICK = os.sysconf("SC_CLK_TCK")
PAGE_KIB = os.sysconf("SC_PAGE_SIZE") // 1024


def children() -> dict:
    kids = {}
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            with open(f"/proc/{p}/stat") as f:
                s = f.read()
        except OSError:
            continue
        ppid = int(s[s.rindex(")") + 2:].split()[1])
        kids.setdefault(ppid, []).append(int(p))
    return kids


def one(pid: int):
    try:
        with open(f"/proc/{pid}/stat") as f:
            s = f.read()
        rest = s[s.rindex(")") + 2:].split()
        ticks = int(rest[11]) + int(rest[12])  # utime + stime
        threads = int(rest[17])
        with open(f"/proc/{pid}/statm") as f:
            rss = int(f.read().split()[1]) * PAGE_KIB
        return rss, ticks, threads
    except (OSError, ValueError, IndexError):
        return None


def tree(pid: int, kids: dict):
    out, todo = [], [pid]
    while todo:
        p = todo.pop()
        out.append(p)
        todo.extend(kids.get(p, []))
    return out


def sample(table: str, every: float, path: str) -> None:
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["t", "name", "pid", "rss_kib", "ticks", "threads", "procs"])
        while True:
            t = time.time()
            kids = children()
            try:
                rows = [l.split() for l in open(table) if l.strip()]
            except OSError:
                rows = []
            for name, pid in rows:
                pid = int(pid)
                if one(pid) is None:
                    continue
                rss = ticks = thr = n = 0
                for p in tree(pid, kids):
                    v = one(p)
                    if v:
                        rss += v[0]; ticks += v[1]; thr += v[2]; n += 1
                w.writerow([f"{t:.1f}", name, pid, rss, ticks, thr, n])
            f.flush()
            time.sleep(max(0.0, every - (time.time() - t)))


def slope(xs, ys) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx, my = sum(xs) / n, sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs)
    return 0.0 if den == 0 else sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den


def report(path: str, t0: float, t1: float, limits) -> int:
    by = {}
    for r in csv.DictReader(open(path)):
        t = float(r["t"])
        if t0 <= t <= t1:
            by.setdefault(r["name"], []).append((t, int(r["pid"]), int(r["rss_kib"]), int(r["ticks"])))
    res = {}
    for name, rows in sorted(by.items()):
        rows.sort()
        rss = [x[2] / 1024 for x in rows]
        cpu = []
        for a, b in zip(rows, rows[1:]):
            if a[1] == b[1] and b[0] > a[0]:
                cpu.append((b[3] - a[3]) / TICK / (b[0] - a[0]) * 100)
        k = max(1, len(rows) // 3)
        first, last = sum(rss[:k]) / k, sum(rss[-k:]) / k
        hours = [(x[0] - rows[0][0]) / 3600 for x in rows]
        res[name] = {
            "n": len(rows), "rss_max": max(rss), "rss_avg": sum(rss) / len(rss),
            "cpu_avg": sum(cpu) / len(cpu) if cpu else 0.0, "cpu_max": max(cpu) if cpu else 0.0,
            "first": first, "last": last, "slope": slope(hours, rss),
            "restarts": len({x[1] for x in rows}) - 1,
        }
    print(f"时间窗 {t1 - t0:.0f} 秒；单位：常驻内存 MiB，CPU 为占单核的百分比（相邻样本之差）")
    print("名称\t样本\t内存最大\t内存平均\tCPU平均\tCPU最大\t前1/3平均\t后1/3平均\t差\t走势MiB/h")
    for name, v in res.items():
        print(f"{name}\t{v['n']}\t{v['rss_max']:.1f}\t{v['rss_avg']:.1f}\t{v['cpu_avg']:.2f}\t{v['cpu_max']:.2f}\t"
              f"{v['first']:.1f}\t{v['last']:.1f}\t{v['last'] - v['first']:+.1f}\t{v['slope']:+.2f}"
              + (f"\t（进程换过 {v['restarts']} 次）" if v["restarts"] else ""))
    bad = 0
    groups = {}
    for name, v in res.items():
        groups.setdefault(name.split("-")[0], []).append((name, v))
    print("按类：")
    for g, items in sorted(groups.items()):
        rmax = max(items, key=lambda x: x[1]["rss_max"])
        cmax = max(items, key=lambda x: x[1]["cpu_avg"])
        gmax = max(items, key=lambda x: x[1]["last"] - x[1]["first"])
        print(f"  {g}（{len(items)} 个）：内存最大 {rmax[1]['rss_max']:.1f}（{rmax[0]}），"
              f"CPU 平均最高 {cmax[1]['cpu_avg']:.2f}%（{cmax[0]}），"
              f"后1/3 比前1/3 最多 {gmax[1]['last'] - gmax[1]['first']:+.1f} MiB（{gmax[0]}）")
        for lim in limits:
            pre, val = lim.split("=")
            if pre != g:
                continue
            mib, pct = (float(x) for x in val.split("/"))
            okm = rmax[1]["rss_max"] <= mib
            okc = cmax[1]["cpu_avg"] <= pct
            print(f"    {'通过' if okm else '未通过'}  内存最大 {rmax[1]['rss_max']:.1f} MiB，上限 {mib:g} MiB")
            if pct < 100:
                print(f"    {'通过' if okc else '未通过'}  CPU 平均 {cmax[1]['cpu_avg']:.2f}%，上限 {pct:g}%")
            bad += (not okm) + (pct < 100 and not okc)
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "sample":
        sample(sys.argv[2], float(sys.argv[3]), sys.argv[4])
    elif len(sys.argv) >= 5 and sys.argv[1] == "report":
        sys.exit(report(sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), sys.argv[5:]))
    else:
        sys.exit(__doc__)

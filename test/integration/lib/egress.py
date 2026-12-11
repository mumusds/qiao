"""把 lib/egress.sh 记下的各阶段外连对照已说明的用途（SC-04、PRIV-01）。

用法：python3 -I egress.py 记录目录 规则文件

记录目录：egress_mark 写出的 0、1、2… 子目录，各有 name（阶段名）、<主机>.json（该主机的 t4、u4、e4、o4 集合）
与 x.json（外网桩收到的包）。规则文件（JSON）：
  names   地址 → 显示名
  hosts   主机 → 显示名
  addrs   主机 → 底层地址（判断 ICMP 差错的去向是否与本机有已说明的往来，两个方向都算）
  allow   [{host, proto, addr, port, why}]：已说明的外连及用途（proto 为 tcp、udp，或其他协议名，此时没有 port）
  overlay 组网段；underlay 实验网底层网段
  control 不参与判定的阶段名（对照：故意制造的公网与 DNS 访问，用来证明记录有效）

每个阶段列出每台主机的外连与用途，外网桩收到的包，最后是汇总。以下任一项即判“未说明”，退出码 1：
组网段的包从 eth0 发出（明文泄漏）；目的不在底层网段（公网）；外网桩收到了包；DNS；规则里没有的目的。
ICMP 差错（e4，连接跟踪记为 related）是内核对来包的应答，不是本机发起的连接：发往与本机有已说明往来的地址
（本机连它，或它连本机）时注明原因，否则同样判“未说明”。
"""

import ipaddress
import json
import os
import sys


def pkey(port):
    """排序用：端口按数值，ICMP 差错的“类型 代码”与没有端口的排在后面。"""
    return (0, port, "") if isinstance(port, int) else (1, 0, str(port or ""))


def elems(path, name):
    with open(path) as f:
        data = json.load(f)
    for o in data["nftables"]:
        s = o.get("set")
        if s and s.get("name") == name:
            for e in s.get("elem", []):
                if isinstance(e, dict) and "elem" in e:
                    e = e["elem"]["val"]
                yield tuple(e["concat"])


def main():
    root, rules_path = sys.argv[1], sys.argv[2]
    with open(rules_path) as f:
        rules = json.load(f)
    names = rules["names"]
    overlay = ipaddress.ip_network(rules["overlay"])
    underlay = ipaddress.ip_network(rules["underlay"])
    control = set(rules.get("control", []))
    allow = {(r["host"], r["proto"], r["addr"], r.get("port")): r["why"] for r in rules["allow"]}
    host_of = {a: h for h, a in rules["addrs"].items()}
    peers = {(r["host"], r["addr"]) for r in rules["allow"]}
    peers |= {(host_of[r["addr"]], rules["addrs"][r["host"]]) for r in rules["allow"] if r["addr"] in host_of}

    def label(addr):
        return f"{names[addr]}（{addr}）" if addr in names else addr

    def fmt(addr, proto, port):
        if proto == "icmp-err":
            return f"{label(addr)} icmp 差错"
        return f"{label(addr)} {proto}" + (f"/{port}" if port is not None else "")

    def judge(host, proto, addr, port):
        ip = ipaddress.ip_address(addr)
        if ip in overlay:
            return None, "明文泄漏：组网段的包从物理接口发出"
        if ip not in underlay or addr == rules["stub"]:
            return None, "未说明：公网或外网桩"
        if proto == "icmp-err":
            if (host, addr) in peers:
                return f"内核差错应答（{port}）：对方发来的包在本机没有进程接收（如进程被杀或重启期间），不是本机发起的连接", None
            return None, "未说明：差错应答发往没有已说明往来的地址"
        if port == 53:
            return None, "未说明：DNS（本实验没有配置内部 DNS）"
        why = allow.get((host, proto, addr, port))
        if why is None:
            return None, "未说明"
        return why, None

    phases = sorted((d for d in os.listdir(root) if d.isdigit()), key=int)
    bad = 0
    summary = {}  # (host, proto, addr, port) → (why, [阶段])
    for d in phases:
        pdir = os.path.join(root, d)
        with open(os.path.join(pdir, "name")) as f:
            pname = f.read().strip()
        print(f"== {pname}" + ("（对照，不参与判定）" if pname in control else ""))
        any_out = False
        for host in rules["hosts"]:
            path = os.path.join(pdir, f"{host}.json")
            if not os.path.exists(path):
                continue
            rows = []
            for set_name, proto in (("t4", "tcp"), ("u4", "udp")):
                for addr, port in elems(path, set_name):
                    rows.append((proto, addr, int(port)))
            for addr, typ, code in elems(path, "e4"):
                rows.append(("icmp-err", addr, f"{typ} {code}"))
            for addr, proto in elems(path, "o4"):
                rows.append((str(proto), addr, None))
            for proto, addr, port in sorted(rows, key=lambda r: (r[1], r[0], pkey(r[2]))):
                any_out = True
                dst = fmt(addr, proto, port)
                if pname in control:
                    print(f"  {rules['hosts'][host]} → {dst}")
                    continue
                why, err = judge(host, proto, addr, port)
                if err:
                    bad += 1
                    print(f"  {rules['hosts'][host]} → {dst}  ✗ {err}")
                else:
                    print(f"  {rules['hosts'][host]} → {dst}  {why}")
                    key = (host, proto, addr, port)
                    summary.setdefault(key, (why, []))[1].append(pname)
        if not any_out:
            print("  （各主机都没有外连）")
        stub = [f"{s} → {t} {p}/{port}" for s, t, p, port in elems(os.path.join(pdir, "x.json"), "tu")]
        stub += [f"{s} → {t} {p}" for s, t, p in elems(os.path.join(pdir, "x.json"), "ot")]
        if stub:
            if pname not in control:
                bad += len(stub)
            print("  外网桩收到：" + "；".join(sorted(stub)) + ("" if pname in control else "  ✗ 未说明"))
        else:
            print("  外网桩：没有收到包")
    print()
    print("== 汇总（对照阶段除外）")
    for (host, proto, addr, port), (why, ps) in sorted(summary.items(), key=lambda kv: (kv[0][0], kv[0][2], kv[0][1], pkey(kv[0][3]))):
        dst = fmt(addr, proto, port)
        print(f"  {rules['hosts'][host]} → {dst}  {why}；出现在：{'、'.join(ps)}")
    print()
    if bad:
        print(f"结论：{bad} 处外连没有对应已说明的功能")
        return 1
    print("结论：每一处外连都对应已说明的功能；外网桩没有收到任何包")
    return 0


if __name__ == "__main__":
    sys.exit(main())

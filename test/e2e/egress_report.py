"""把 test/e2e/egress.sh 记下的各阶段出站对照允许清单（SC-04、PRIV-01；docs/dev/16 第 1.3 节）。

用法：python3 -I egress_report.py <egress 目录> <允许清单>

egress 目录：egress.sh mark 写出的 0、1、2… 子目录，各有 name（阶段名）与 table.json（nft -j 的输出）。
允许清单（JSON，见 egress-allow.example.json）：
  overlay  组网网段（CIDR）。目的在组网段的包从物理接口发出，即判明文泄漏
  names    地址 → 显示名（可选）
  allow    [{proto, addr, port, why}]：已说明的出站。addr 可以是地址或网段；port 省略或为 null 表示任意端口；
           proto 为 tcp、udp，或其他协议名（此时没有端口）
  control  不参与判定的阶段名（可选），如故意制造的外连对照
以下任一项判“未说明”，退出码 1：目的在组网段；清单里没有的目的（DNS 也一样，须在清单里写明）；
ICMP 差错发往清单里没有的地址。
"""

import ipaddress
import json
import os
import sys

SETS = (("t4", "tcp"), ("u4", "udp"), ("t6", "tcp"), ("u6", "udp"))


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
    overlay = ipaddress.ip_network(rules["overlay"])
    names = rules.get("names", {})
    control = set(rules.get("control", []))
    allow = []
    for r in rules["allow"]:
        allow.append((r["proto"], ipaddress.ip_network(r["addr"], strict=False), r.get("port"), r["why"]))

    def label(addr):
        return f"{names[addr]}（{addr}）" if addr in names else addr

    def lookup(proto, addr, port):
        ip = ipaddress.ip_address(addr)
        for p, net, pt, why in allow:
            if p == proto and ip in net and (pt is None or pt == port):
                return why
        return None

    def known(addr):
        ip = ipaddress.ip_address(addr)
        return any(ip in net for _, net, _, _ in allow)

    def judge(proto, addr, port):
        ip = ipaddress.ip_address(addr)
        if ip.version == overlay.version and ip in overlay:
            return None, "明文泄漏：组网段的包从物理接口发出"
        if proto == "icmp-err":
            if known(addr):
                return f"内核差错应答（{port}），不算本机外连（dev/15）", None
            return None, "未说明：差错应答发往清单里没有的地址"
        why = lookup(proto, addr, port)
        if why is None:
            return None, "未说明" + ("：DNS" if port == 53 else "")
        return why, None

    phases = sorted((d for d in os.listdir(root) if d.isdigit()), key=int)
    if not phases:
        print("没有阶段记录：先用 egress.sh mark 存下至少一个阶段")
        return 1
    bad = 0
    summary = {}
    for d in phases:
        pdir = os.path.join(root, d)
        with open(os.path.join(pdir, "name")) as f:
            pname = f.read().strip()
        at = ""
        if os.path.exists(os.path.join(pdir, "at")):
            with open(os.path.join(pdir, "at")) as f:
                at = f.read().strip()
        print(f"== {d} {pname}（截至 {at}）" + ("（对照，不参与判定）" if pname in control else ""))
        path = os.path.join(pdir, "table.json")
        rows = []
        for set_name, proto in SETS:
            for addr, port in elems(path, set_name):
                rows.append((proto, addr, int(port)))
        for set_name in ("e4", "e6"):
            for addr, typ, code in elems(path, set_name):
                rows.append(("icmp-err", addr, f"{typ} {code}"))
        for set_name in ("o4", "o6"):
            for addr, proto in elems(path, set_name):
                rows.append((str(proto), addr, None))
        if not rows:
            print("  （没有出站）")
        for proto, addr, port in sorted(rows, key=lambda r: (r[1], r[0], str(r[2]))):
            dst = f"{label(addr)} " + ("icmp 差错" if proto == "icmp-err" else proto + (f"/{port}" if port is not None else ""))
            if pname in control:
                print(f"  → {dst}")
                continue
            why, err = judge(proto, addr, port)
            if err:
                bad += 1
                print(f"  → {dst}  ✗ {err}")
            else:
                print(f"  → {dst}  {why}")
                summary.setdefault((proto, addr, str(port)), (dst, why, []))[2].append(pname)
    print()
    print("== 汇总（对照阶段除外）")
    for _, (dst, why, ps) in sorted(summary.items()):
        print(f"  → {dst}  {why}；出现在：{'、'.join(ps)}")
    print()
    if bad:
        print(f"结论：{bad} 处出站没有对应已说明的用途")
        return 1
    print("结论：每一处出站都对应已说明的用途")
    return 0


if __name__ == "__main__":
    sys.exit(main())

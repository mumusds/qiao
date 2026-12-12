#!/usr/bin/env python3
"""信任根对比与嫁接（rotate_lab.sh 第 8a 步用；只读写不含秘密的 trust.json 与引导文件）。

用法：
  trustdiff.py 旧trust.json 新trust.json 期望世代
      网络编号与网段不变、新世代等于期望值、两份里没有一个相同的公钥（长度不小于 32 的字符串）时退出码 0。
  trustdiff.py --graft 信任根来源 引导文件 输出
      把“信任根来源”（trust.json，或带 trust 字段的引导文件）的信任根放进“引导文件”的副本：
      得到一份网关地址与 TLS 指纹是真的、信任根是别人的引导文件，用来核对网关与安装器拒绝它。
"""
import json
import sys

SAME = ("network_id", "overlay", "generation")


def keys(v, out):
    if isinstance(v, dict):
        for k, x in v.items():
            if k not in SAME:
                keys(x, out)
    elif isinstance(v, list):
        for x in v:
            keys(x, out)
    elif isinstance(v, str) and len(v) >= 32:
        out.add(v)
    return out


def main():
    if sys.argv[1] == "--graft":
        src, boot = json.load(open(sys.argv[2])), json.load(open(sys.argv[3]))
        boot["trust"] = src.get("trust", src)
        json.dump(boot, open(sys.argv[4], "w"), indent=2)
        return 0
    old, new = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
    ko, kn = keys(old, set()), keys(new, set())
    same = old["network_id"] == new["network_id"] and old["overlay"] == new["overlay"]
    return 0 if same and new["generation"] == int(sys.argv[3]) and kn and not (ko & kn) else 1


if __name__ == "__main__":
    sys.exit(main())

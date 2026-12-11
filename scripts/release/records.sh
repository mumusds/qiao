#!/usr/bin/env bash
# 按验收手册把一次实验网全量回归写成每个用例的运行记录（M3-A 第十批起；dev/08 第 4 节，dev/16）。
#
# 用法：scripts/release/records.sh <回归目录> <运行编号> [证据根目录]
#   回归目录  test/integration/regress.sh 的输出目录（有 regress.tsv、candidate.txt、env.txt）
#   运行编号  <日期>-netns-<序号>，如 20261211-netns-01
#   证据根目录 默认 docs/evidence
#
# 对 dev/16 里的每一项（T01～T32、X01～X05）写 <证据根目录>/<用例>/<运行编号>/record.md：
#   - 需求编号、预期取自 dev/16 该项；对应的实验脚本取自该项的“实验网对照”；
#   - 候选包取自 candidate.txt，各脚本的退出码、耗时、程序来源取自 regress.tsv，输出文件附 SHA-256；
#   - 结论：引用的脚本有未通过的写“失败”；本次一个也没运行的写“未执行”；全部通过时，用例总账里该项
#     模拟环境的结论是“证据不足”的照写“证据不足”并抄上缺口，否则写“通过”。真机部分一律“未执行”。
# 已有的记录不覆盖。只读回归目录、手册与总账，不运行任何实验。
set -euo pipefail
[ $# -ge 2 ] || { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
REG="$(cd "$1" && pwd)"; RUN="$2"; ROOT="${3:-$REPO/docs/evidence}"
[[ "$RUN" =~ ^[0-9]{8}-netns-[0-9]{2,}$ ]] || { echo "运行编号须形如 20261211-netns-01：$RUN" >&2; exit 2; }
for f in regress.tsv candidate.txt env.txt; do [ -f "$REG/$f" ] || { echo "回归目录里没有 $f" >&2; exit 1; }; done
mkdir -p "$ROOT"
python3 -I - "$REPO" "$REG" "$RUN" "$(cd "$ROOT" && pwd)" <<'PY'
import glob, hashlib, os, re, sys

repo, reg, run, root = sys.argv[1:5]
manual = os.path.join(repo, "docs/dev/16-内网真机验收手册.md")
ledger = os.path.join(repo, "docs/evidence/用例总账.md")

NAMES = sorted(("install paths grants local site tray web audit links open account business firstuse mail renew "
                "restore revoke rotate audit_local failover interrupt overload secrecy underlay adversary propagate egress "
                "release upgrade scale relay_ciphertext tun_leak smtp_lab").split(), key=len, reverse=True)
LAB = re.compile(r"(?<![\w/.-])(" + "|".join(NAMES) + r")(?:_lab(?:\.txt)?)?(?=\s*第|（|的|\s*$|；|、|，|。|\s*与|\s*\(|）)")


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# 手册：每项的标题、需求、预期、实验网对照里点名的脚本
cases, order, cur, mode = {}, [], None, None
for line in open(manual, encoding="utf-8"):
    m = re.match(r"^### ([TX]\d\d) (.*)$", line)
    if m:
        cur = m.group(1); order.append(cur); mode = None
        cases[cur] = {"title": f"{cur} {m.group(2).strip()}", "req": "", "expect": [], "labs": []}
        continue
    if cur is None:
        continue
    if line.startswith("## "):
        cur = None; continue
    c = cases[cur]
    if line.startswith("需求："):
        c["req"] = line[3:].strip()
    elif line.startswith("**预期**"):
        mode = "expect"; rest = re.sub(r"^\*\*预期\*\*：?", "", line).strip()
        if rest:
            c["expect"].append(rest)
    elif line.startswith("**实验网对照**"):
        mode = "labs"; c["labs"] += LAB.findall(line)
    elif line.startswith("**"):
        mode = None
    elif mode == "expect" and line.strip():
        c["expect"].append(line.rstrip())
    elif mode == "labs" and line.lstrip().startswith("- "):
        c["labs"] += LAB.findall(line)
    elif mode == "labs" and line.strip():
        mode = None

# 总账：模拟环境的结论与缺口
book = {}
for line in open(ledger, encoding="utf-8"):
    m = re.match(r"^\| ([TX]\d\d) ", line)
    if m:
        cols = [x.strip() for x in line.split("|")]
        book[m.group(1)] = {"sim": cols[2], "gap": cols[5]}

rows = {}
with open(os.path.join(reg, "regress.tsv"), encoding="utf-8") as f:
    next(f)
    for line in f:
        p = line.rstrip("\n").split("\t")
        rows[p[0]] = {"script": p[1], "rc": int(p[2]), "start": p[3], "end": p[4], "secs": p[5], "prog": p[6]}
cand = open(os.path.join(reg, "candidate.txt"), encoding="utf-8").read().strip().splitlines()
env = open(os.path.join(reg, "env.txt"), encoding="utf-8").read().strip().splitlines()


def mainlog(name):
    d = os.path.join(reg, name)
    for pat in ("*_lab.txt", "result.txt", f"{name}.txt"):
        hits = sorted(glob.glob(os.path.join(d, pat)))
        if hits:
            return hits[0]
    return None


def ref(path, here):
    if os.path.commonpath([path, repo]) == repo and os.path.commonpath([here, repo]) == repo:
        rel = os.path.relpath(path, here)
        return f"[{os.path.basename(path)}]({rel})"
    return f"`{path}`（不在仓库里）"


def mlink(here):
    if os.path.commonpath([here, repo]) == repo:
        return f"[dev/16]({os.path.relpath(manual, here)})"
    return "docs/dev/16"


made = 0
for cid in order:
    c = cases[cid]
    d = os.path.join(root, cid, run)
    if os.path.exists(d):
        print(f"已存在，跳过：{d}")
        continue
    labs = list(dict.fromkeys(c["labs"]))
    table, ran, failed = [], 0, []
    for n in labs:
        r = rows.get(n)
        if r is None:
            table.append(f"| {n} | 本次未运行 | — | — | — |")
            continue
        ran += 1
        res = "通过" if r["rc"] == 0 else f"未通过（退出码 {r['rc']}）"
        if r["rc"] != 0:
            failed.append(n)
        files = []
        for p in (mainlog(n), os.path.join(reg, f"{n}.console")):
            if p and os.path.exists(p):
                files.append(f"{ref(p, d)} `{sha(p)[:16]}…`")
        table.append(f"| {n}（`{r['script']}`） | {res} | {r['secs']} 秒 | {r['prog']} | {'<br>'.join(files)} |")
    b = book.get(cid, {"sim": "（总账里没有这一项）", "gap": ""})
    if failed:
        verdict = f"失败：{'、'.join(failed)} 未通过"
    elif ran == 0:
        verdict = "未执行：本次回归没有运行这一项对应的脚本" + ("（这一项在模拟环境只有单元测试或进程内测试，见总账）" if not labs else "")
    elif ran < len(labs):
        verdict = "证据不足：本次没有运行 " + "、".join(n for n in labs if n not in rows) + "，其余引用的脚本全部通过"
    elif b["sim"] == "证据不足":
        verdict = f"证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：{b['gap']}"
    else:
        verdict = "通过（模拟环境）：本次引用的脚本全部通过"
    os.makedirs(d)
    out = [
        f"# {c['title']} · {run}",
        "",
        f"实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 {mlink(d)} 的 {cid} 一节生成。"
        "真机部分不在这里，见 dev/16。",
        "",
        "| 字段 | 内容 |",
        "|---|---|",
        f"| 运行编号 | {run} |",
        f"| 日期 | {min((rows[n]['start'] for n in labs if n in rows), default='—')[:10]}（UTC） |",
        "| 执行人 | 开发轮次（自动运行） |",
        f"| 候选包 / 提交 | {'；'.join(cand)} |",
        f"| 需求编号 | {c['req']} |",
        f"| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；{'；'.join(env)} |",
        "| 输入 | 下表各脚本，参数为默认值 |",
        "| 复核人 | （待填） |",
        "",
        "## 预期",
        "",
        *c["expect"],
        "",
        "## 实际与证据",
        "",
        "| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |",
        "|---|---|---|---|---|",
        *(table or ["| — | 这一项没有实验网脚本 | — | — | — |"]),
        "",
        "各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。",
        "",
        "## 差异与结论",
        "",
        "- 与真机的差异：见 dev/16 该项的“与真机的差异”。",
        f"- 用例总账里模拟环境的结论：{b['sim']}。",
        f"- 本次结论：{verdict}。",
        "- 真机：未执行。",
        "",
    ]
    with open(os.path.join(d, "record.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    made += 1
print(f"写了 {made} 份记录：{root}/<用例>/{run}/record.md")
PY

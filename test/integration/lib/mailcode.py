#!/usr/bin/env python3
"""从 smtpsink 的存放目录里取发给某个地址的最近一封邮件。

用法: mailcode.py <目录> <收件地址> [code|body|count]
  code  打印正文里的验证码（默认）
  body  打印解码后的正文
  count 打印发给该地址的邮件数
"""
import base64, email, glob, os, re, sys

def main():
    d, to = sys.argv[1], sys.argv[2].lower()
    what = sys.argv[3] if len(sys.argv) > 3 else "code"
    hits = []
    for p in sorted(glob.glob(os.path.join(d, "*.eml"))):
        with open(p, "rb") as f:
            raw = f.read()
        m = email.message_from_bytes(raw)  # smtpsink 把信封记在最前面的 X-Envelope-* 头里
        if to in (m.get("X-Envelope-To") or "").lower():
            hits.append(m)
    if what == "count":
        print(len(hits)); return
    if not hits:
        sys.exit("没有发给 %s 的邮件" % to)
    body = hits[-1].get_payload(decode=True).decode("utf-8")
    if what == "body":
        print(body); return
    m = re.search(r"验证码：(\d+)", body)
    if not m:
        sys.exit("正文里没有验证码")
    print(m.group(1))

main()

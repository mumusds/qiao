#!/usr/bin/env python3
"""实验网用：向网关控制通路（G:8443）POST 一段 JSON，打印 HTTP 状态码。

用法：ctlpost.py URL 请求体 [应答写到的文件]
  请求体以 @ 开头时从该文件读。连不上或握手失败时打印 000、退出码 7，
  与 `curl -sk -o 文件 -w '%{http_code}'` 的用法相同。

控制通路只收 X25519MLKEM768（ADR 0023），系统 curl 用的 OpenSSL 3.0 没有这个组，
握手失败；这里用链接 OpenSSL 3.5 的 Python。不核对证书（同 curl -k）：这几步测的是
网关对请求的处理，证书钉选由 qiaod 与 doctor 的步骤核对。不经代理。
"""
import http.client
import ssl
import sys
import urllib.parse


def main():
    url, body = sys.argv[1], sys.argv[2]
    out = sys.argv[3] if len(sys.argv) > 3 else None
    data = open(body[1:], "rb").read() if body.startswith("@") else body.encode()
    u = urllib.parse.urlsplit(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    path = u.path + ("?" + u.query if u.query else "")
    try:
        c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=10, context=ctx)
        c.request("POST", path, body=data, headers={"Content-Type": "application/json"})
        r = c.getresponse()
        b = r.read()
    except Exception as e:  # 与 curl 一样：没有应答时打印 000
        print("000")
        print(f"ctlpost: {e}", file=sys.stderr)
        sys.exit(7)
    if out:
        with open(out, "wb") as f:
            f.write(b)
    print(r.status)


if __name__ == "__main__":
    main()

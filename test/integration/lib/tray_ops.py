"""实验网里代替“人在托盘上点按钮”：用托盘自己的接口客户端与显示逻辑，对着真实的 qiaod 操作。

用法：tray_ops.py 托盘库目录 套接字 动作 参数…
  card 申请编号                 打印卡片（JSON）
  approve 申请编号 时长键 [修订偏移]  按卡片上的修订与摘要批准；偏移非 0 用来模拟“拿旧卡片批准”
  op 申请编号 种类              deny / withdraw / cancel / delete
  request 设备名 协议 端口 时长键  在“申请访问”里按名字选设备（与设备页显示的一致）、填端口，发出申请；打印申请编号
  find 文本                     在两栏的搜索框里输入文本：打印匹配的行（管理窗显示的内容与可用按钮，JSON）
退出码与 qiaoctl 一致：0 成功，2 界面本身拒绝（超出可选范围），5 无权限，6 申请已变化，7 服务未运行。
"""

import json
import sys

sys.path.insert(0, sys.argv[1])
from qiao_tray import ipc, model  # noqa: E402

client = ipc.Client(sys.argv[2])
action, rid = sys.argv[3], sys.argv[4]
try:
    st = client.status()
    rows = st["inbound"] + st["outbound"]
    if action == "request":
        name, proto, port, key = sys.argv[4:8]
        peer = next((p for p in model.devices(st)["peers"] if p["related"] and p["name"] == name), None)
        if peer is None:
            print("设备页里没有可申请的“%s”" % name, file=sys.stderr)
            sys.exit(2)
        print(client.do(model.request_op(peer["device_id"], proto, port, key))["request_id"])
        sys.exit(0)
    if action == "find":
        out = []
        for r in model.search(rows, rid):
            v = model.row_view(r)
            out.append({"direction": r.get("direction"), "id": v["id"], "peer": v["peer"], "scope": v["scope"], "stage": v["stage"],
                        "actions": [k for k, _ in v["actions"]]})
        print(json.dumps(out, ensure_ascii=False))
        sys.exit(0)
    row = next((r for r in rows if r["request_id"] == rid), None)
    if row is None:
        sys.exit(1)
    if action == "card":
        print(json.dumps(model.card(st, row), ensure_ascii=False))
    elif action == "approve":
        op = model.approve_op(row, sys.argv[5])
        if len(sys.argv) > 6:
            op["expect_revision"] += int(sys.argv[6])
        client.do(op)
    elif action == "op":
        client.do(model.simple_op(sys.argv[5], row))
    else:
        sys.exit(2)
except ValueError as e:
    print(e, file=sys.stderr)
    sys.exit(2)
except ipc.IPCError as e:
    print(e.message, file=sys.stderr)
    sys.exit({ipc.FORBIDDEN: 5, ipc.CONFLICT: 6, ipc.UNAVAILABLE: 7}.get(e.code, 1))

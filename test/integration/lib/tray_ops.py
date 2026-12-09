"""实验网里代替“人在托盘上点按钮”：用托盘自己的接口客户端与显示逻辑，对着真实的 qiaod 操作。

用法：tray_ops.py 托盘库目录 套接字 动作 申请编号 [参数]
  card                打印卡片（JSON）
  approve 时长键 [修订偏移]  按卡片上的修订与摘要批准；偏移非 0 用来模拟“拿旧卡片批准”
  op 种类             deny / withdraw / cancel / delete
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
    row = next((r for r in st["inbound"] + st["outbound"] if r["request_id"] == rid), None)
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

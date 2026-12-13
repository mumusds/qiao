# test

- `integration/m0a/`：对上游原版程序的行为观测（中继只见密文），不是 qiao 的实现。
- `integration/`：依赖 `scripts/lab` 五节点 netns 实验网的集成测试，需 root。每个里程碑一个目录（`m0c`～`m3a`），脚本的第一个参数是证据输出目录。
- `integration/regress.sh`：全量回归，逐个运行各实验脚本并记下退出码与耗时；可以指向一份签名的候选包（用法见脚本开头）。
- `integration/lib/`：实验脚本共用的函数与小程序（`lab.sh` 建网与起停进程，`candidate.sh` 做候选包，其余是发包、抓包、驱动托盘与网页的辅助脚本）。
- `tools/`：实验用的 Go 小工具（测试邮件服务器 `smtpsink`、动态码 `totpgen`、冒充端点的 `rogue`、延迟注入 `delayq` 等），不进发行包。
- `e2e/`：对应规格第 12 节 T01～T32 的内网真机验收脚本与步骤（项目完成后由负责人执行），含补充用例 X01～X05。证据存放见 [docs/evidence](../docs/evidence/README.md)。

分层与规范见 [docs/dev/08-测试策略与证据规范.md](../docs/dev/08-测试策略与证据规范.md)。

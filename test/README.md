# test

- `integration/m0a/`：对上游原版程序的行为观测（中继只见密文），不是 qiao 的实现。
- `integration/`：依赖 `scripts/lab` 五节点 netns 实验网的集成测试，需 root。
- `e2e/`：对应规格第 12 节 T01～T32 的内网真机验收脚本与步骤（项目完成后由负责人执行），含补充用例 X01～X05。证据存放见 [docs/evidence](../docs/evidence/README.md)。

分层与规范见 [docs/dev/08-测试策略与证据规范.md](../docs/dev/08-测试策略与证据规范.md)。

# T15 轻量与运维 · 20261218-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T15 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-02 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.9；提交 ee46a254e6518d5e02a763199e45f1a5780c53dd；release.json SHA-256 28844e0ac96ebe4ee9dc212853e1f70ac591c6699499e58e2c510de369b55ecf；发布根指纹 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 |
| 需求编号 | NFR-01～06、SC-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

满足规格第 10 节的阈值，或在发布前修订并签批；提交原始数据与操作计时。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| scale | 本次未运行 | — | — | — |
| firstuse（`test/integration/m2a/firstuse_lab.sh`） | 通过 | 36 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [firstuse_lab.txt](../../打磨/regress-rc9-2/firstuse/firstuse_lab.txt) `5118269005119bf6…`<br>[firstuse.console](../../打磨/regress-rc9-2/firstuse.console) `fd2e4825e96c0ea5…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 80 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [rotate_lab.txt](../../打磨/regress-rc9-2/rotate/rotate_lab.txt) `3b9dd6caa28d9ba8…`<br>[rotate.console](../../打磨/regress-rc9-2/rotate.console) `654b899f61eecdfb…` |
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 47 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [restore_lab.txt](../../打磨/regress-rc9-2/restore/restore_lab.txt) `d4b0fe1b8dfb615c…`<br>[restore.console](../../打磨/regress-rc9-2/restore.console) `ed03623daec43419…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：证据不足：本次没有运行 scale，其余引用的脚本全部通过。
- 真机：未执行。

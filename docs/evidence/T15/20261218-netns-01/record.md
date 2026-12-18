# T15 轻量与运维 · 20261218-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T15 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-01 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.9；提交 ee46a254e6518d5e02a763199e45f1a5780c53dd；release.json SHA-256 28844e0ac96ebe4ee9dc212853e1f70ac591c6699499e58e2c510de369b55ecf；发布根指纹 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 |
| 需求编号 | NFR-01～06、SC-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

满足规格第 10 节的阈值，或在发布前修订并签批；提交原始数据与操作计时。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| scale（`test/integration/m3a/scale_lab.sh`） | 通过 | 6144 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [scale_lab.txt](../../打磨/regress-rc9/scale/scale_lab.txt) `7c9651b61578589d…`<br>[scale.console](../../打磨/regress-rc9/scale.console) `5eced9804aa1c929…` |
| firstuse（`test/integration/m2a/firstuse_lab.sh`） | 通过 | 37 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [firstuse_lab.txt](../../打磨/regress-rc9/firstuse/firstuse_lab.txt) `1562576a6b942730…`<br>[firstuse.console](../../打磨/regress-rc9/firstuse.console) `46da6d082ff5a137…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 81 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [rotate_lab.txt](../../打磨/regress-rc9/rotate/rotate_lab.txt) `bcd754f0e8975af1…`<br>[rotate.console](../../打磨/regress-rc9/rotate.console) `b468e73169c7eeee…` |
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 50 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [restore_lab.txt](../../打磨/regress-rc9/restore/restore_lab.txt) `631d9644d7f66816…`<br>[restore.console](../../打磨/regress-rc9/restore.console) `293025032ca11417…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。
- 补充（人工）：scale 是 2026-12-18T10:32:15Z 至 12:14:39Z 跑的，业务段 60 分钟（`FLOW_MIN` 默认值），本记录在它之后生成。NFR-05 要求的 24 小时持续运行在 rc.9 上**未执行**（开发容器撑不满 24 小时，负责人留到内网真机上跑）；本记录的“通过”不含 24 小时。

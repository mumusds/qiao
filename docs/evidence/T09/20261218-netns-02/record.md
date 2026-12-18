# T09 双端证据 · 20261218-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T09 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-02 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.9；提交 ee46a254e6518d5e02a763199e45f1a5780c53dd；release.json SHA-256 28844e0ac96ebe4ee9dc212853e1f70ac591c6699499e58e2c510de369b55ecf；发布根指纹 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 |
| 需求编号 | AUD-01～04（按勘误 D1、D2 验收） |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 来源与持续时长标注明确，双端、单端、冲突、未知可区分；
- 幂等上报，缺口告警；
- 没有业务正文；
- 写明哪些 IP、端口与时间可由中央审计角色读取。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| links（`test/integration/m1e/links_lab.sh`） | 通过 | 9 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [links_lab.txt](../../打磨/regress-rc9-2/links/links_lab.txt) `d80b270a1e17c9d8…`<br>[links.console](../../打磨/regress-rc9-2/links.console) `32f9ff788f95e6e9…` |
| audit_local（`test/integration/m2b/audit_local_lab.sh`） | 通过 | 25 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [audit_local_lab.txt](../../打磨/regress-rc9-2/audit_local/audit_local_lab.txt) `f8ab50f461bc2665…`<br>[audit_local.console](../../打磨/regress-rc9-2/audit_local.console) `3b7a74fafa8ec3a9…` |
| audit（`test/integration/m1e/audit_lab.sh`） | 通过 | 49 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [audit_lab.txt](../../打磨/regress-rc9-2/audit/audit_lab.txt) `5e180f8b0d7b44fd…`<br>[audit.console](../../打磨/regress-rc9-2/audit.console) `ba130236536a2240…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

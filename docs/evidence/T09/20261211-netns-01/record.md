# T09 双端证据 · 20261211-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T09 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261211-netns-01 |
| 日期 | 2026-12-11（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.3；提交 b8988041db5101c63baa44eb0edc0c4b6d7bf0f7；release.json SHA-256 35efa7e29e8d5b1fc824453e14ab4f39ef1862519644c05e4b95292450495a39；发布根指纹 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad |
| 需求编号 | AUD-01～04（按勘误 D1、D2 验收） |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1523 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.4 |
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
| links（`test/integration/m1e/links_lab.sh`） | 通过 | 11 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [links_lab.txt](../../M3-A/regress/links/links_lab.txt) `b9d77c06322fb1e6…`<br>[links.console](../../M3-A/regress/links.console) `a81f22d56c55aa5f…` |
| audit_local（`test/integration/m2b/audit_local_lab.sh`） | 通过 | 23 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [audit_local_lab.txt](../../M3-A/regress/audit_local/audit_local_lab.txt) `a25cd7aa638dc1e7…`<br>[audit_local.console](../../M3-A/regress/audit_local.console) `fabd2f8fe09a89b1…` |
| audit（`test/integration/m1e/audit_lab.sh`） | 通过 | 51 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [audit_lab.txt](../../M3-A/regress/audit/audit_lab.txt) `cd25990b9ce848be…`<br>[audit.console](../../M3-A/regress/audit.console) `9f247188e62cc604…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

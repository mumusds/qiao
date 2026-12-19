# T09 双端证据 · 20261219-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T09 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261219-netns-01 |
| 日期 | 2026-12-19（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.11；提交 16f1f9fb182e9cfc2db4c615a36aefec8c253b3c；release.json SHA-256 18d240567b17373aa0b8e96c61a295f6198a8df080864a6fe273217e9e9af2cb；发布根指纹 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 |
| 需求编号 | AUD-01～04（按勘误 D1、D2 验收） |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| links（`test/integration/m1e/links_lab.sh`） | 通过 | 10 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [links_lab.txt](../../打磨/regress-rc11/links/links_lab.txt) `c7511bb350a4635b…`<br>[links.console](../../打磨/regress-rc11/links.console) `1324e68014b87b9b…` |
| audit_local（`test/integration/m2b/audit_local_lab.sh`） | 通过 | 27 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [audit_local_lab.txt](../../打磨/regress-rc11/audit_local/audit_local_lab.txt) `1d57910370fd86c3…`<br>[audit_local.console](../../打磨/regress-rc11/audit_local.console) `4bc36526baa424ef…` |
| audit（`test/integration/m1e/audit_lab.sh`） | 通过 | 52 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [audit_lab.txt](../../打磨/regress-rc11/audit/audit_lab.txt) `b6c580923d7e0754…`<br>[audit.console](../../打磨/regress-rc11/audit.console) `328e5d3ad328374d…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

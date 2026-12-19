# T26 网络和控制面故障 · 20261219-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T26 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261219-netns-01 |
| 日期 | 2026-12-19（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.11；提交 16f1f9fb182e9cfc2db4c615a36aefec8c253b3c；release.json SHA-256 18d240567b17373aa0b8e96c61a295f6198a8df080864a6fe273217e9e9af2cb；发布根指纹 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 |
| 需求编号 | NET-01、POL-5、NFR-03/04/06 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 安全规则全程一致；
- 记录断流与恢复、路径、有效租约截止与 P95；
- 中继单独停机时已建直连持续，确以中继为唯一路径的关系中断；
- 网关整机失联时另检无法续期后的停流。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| paths（`test/integration/m1b/paths_lab.sh`） | 通过 | 144 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [paths_lab.txt](../../打磨/regress-rc11/paths/paths_lab.txt) `786dc1f0e5bbb6d4…`<br>[paths.console](../../打磨/regress-rc11/paths.console) `8a8bd2bc11c5b17f…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1791 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [failover_lab.txt](../../打磨/regress-rc11/failover/failover_lab.txt) `5fbe3c13d0b0b9f5…`<br>[failover.console](../../打磨/regress-rc11/failover.console) `40c82ed316128c7c…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 730 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [underlay_lab.txt](../../打磨/regress-rc11/underlay/underlay_lab.txt) `cefa3eaeef4dc552…`<br>[underlay.console](../../打磨/regress-rc11/underlay.console) `4ba4bec0dbb35590…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

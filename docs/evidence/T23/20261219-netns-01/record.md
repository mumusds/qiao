# T23 我的授权与身份可见性 · 20261219-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T23 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261219-netns-01 |
| 日期 | 2026-12-19（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.11；提交 16f1f9fb182e9cfc2db4c615a36aefec8c253b3c；release.json SHA-256 18d240567b17373aa0b8e96c61a295f6198a8df080864a6fe273217e9e9af2cb；发布根指纹 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 |
| 需求编号 | UX-04、AUD-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- CLI 与桌面显示名称、虚拟 IP、协议与端口、指纹、策略，以及带来源的状态；
- 没有证据的显示未知；
- 端点无法浏览无关设备的关系。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 26 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [local_lab.txt](../../打磨/regress-rc11/local/local_lab.txt) `be4013364247ad2e…`<br>[local.console](../../打磨/regress-rc11/local.console) `72a31f0203db3e62…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 73 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [site_lab.txt](../../打磨/regress-rc11/site/site_lab.txt) `fc40666d51ac7cb9…`<br>[site.console](../../打磨/regress-rc11/site.console) `e5f6b3c9075cd131…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1791 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [failover_lab.txt](../../打磨/regress-rc11/failover/failover_lab.txt) `5fbe3c13d0b0b9f5…`<br>[failover.console](../../打磨/regress-rc11/failover.console) `40c82ed316128c7c…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

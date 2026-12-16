# T26 网络和控制面故障 · 20261215-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T26 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261215-netns-01 |
| 日期 | 2026-12-15（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.7；提交 8a6cdbff02cf2389fbba6cb567c80d977a24c38f；release.json SHA-256 2c7fa2e063fc159b75c781f3d12269ce7d1c4e6fe93a50ad1124767882b37eeb；发布根指纹 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 |
| 需求编号 | NET-01、POL-5、NFR-03/04/06 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1782 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| paths（`test/integration/m1b/paths_lab.sh`） | 未通过（退出码 1） | 333 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [paths_lab.txt](../../打磨/regress-rc7/paths/paths_lab.txt) `f2aa1136fe2ce20f…`<br>[paths.console](../../打磨/regress-rc7/paths.console) `8e152d591890515c…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1761 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [failover_lab.txt](../../打磨/regress-rc7/failover/failover_lab.txt) `e027083c303ea20c…`<br>[failover.console](../../打磨/regress-rc7/failover.console) `08c4910d7271f3e4…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 710 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [underlay_lab.txt](../../打磨/regress-rc7/underlay/underlay_lab.txt) `977cbe9eeae9dd47…`<br>[underlay.console](../../打磨/regress-rc7/underlay.console) `8373e5a992eae4e4…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：失败：paths 未通过。
- 真机：未执行。
- 补充（人工）：未通过的是 paths 第 6 步“只恢复 G”（40 秒内业务没有经中继恢复）。同一候选包随后单独重跑 6 遍（3 遍空闲、3 遍叠加 CPU 负载）全部通过（[paths-rc7-rerun](../../打磨/paths-rc7-rerun/)），没有复现；未通过那次的服务日志没有留下，**原因未查明**，见[打磨轮交接记录](../../打磨/README.md)第 9 节。本记录的结论仍按全量回归那一次记为失败。

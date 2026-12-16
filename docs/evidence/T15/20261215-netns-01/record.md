# T15 轻量与运维 · 20261215-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T15 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261215-netns-01 |
| 日期 | 2026-12-15（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.7；提交 8a6cdbff02cf2389fbba6cb567c80d977a24c38f；release.json SHA-256 2c7fa2e063fc159b75c781f3d12269ce7d1c4e6fe93a50ad1124767882b37eeb；发布根指纹 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 |
| 需求编号 | NFR-01～06、SC-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1782 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

满足规格第 10 节的阈值，或在发布前修订并签批；提交原始数据与操作计时。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| scale（`test/integration/m3a/scale_lab.sh`） | 通过 | 6132 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [scale_lab.txt](../../打磨/regress-rc7/scale/scale_lab.txt) `451a55cde03b253c…`<br>[scale.console](../../打磨/regress-rc7/scale.console) `ade8d300e3b8ad69…` |
| firstuse（`test/integration/m2a/firstuse_lab.sh`） | 通过 | 36 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [firstuse_lab.txt](../../打磨/regress-rc7/firstuse/firstuse_lab.txt) `a50aa38ff647aa1c…`<br>[firstuse.console](../../打磨/regress-rc7/firstuse.console) `ce80e7c4ac69e941…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 80 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [rotate_lab.txt](../../打磨/regress-rc7/rotate/rotate_lab.txt) `7ddcda5300b7b2c6…`<br>[rotate.console](../../打磨/regress-rc7/rotate.console) `1a5355b0b22fcf31…` |
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 48 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [restore_lab.txt](../../打磨/regress-rc7/restore/restore_lab.txt) `bdd8583c31c94dde…`<br>[restore.console](../../打磨/regress-rc7/restore.console) `2f03a1591b0b39bc…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。
- 补充（人工）：scale 这一遍是 2026-12-15T22:25:06Z 至 2026-12-16T00:07:18Z 在全量回归之后单独跑的，业务段 60 分钟（`FLOW_MIN` 默认值），与回归同一台主机。NFR-05 要求的 24 小时持续运行在 rc.7 上**未执行**（开发容器开机约 8 小时即被回收，见[打磨轮交接记录](../../打磨/README.md)第 7、9 节）；本记录的“通过”不含 24 小时。

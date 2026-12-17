# T15 轻量与运维 · 20261216-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T15 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261216-netns-01 |
| 日期 | 2026-12-16（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.8；提交 c21f03f73364e3b17a202c2e4e1f9bcf9fe2c90b；release.json SHA-256 6f44fdced801b370af17be01948a938f2c6ca960843fe715f80f2c4a32a3956e；发布根指纹 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad |
| 需求编号 | NFR-01～06、SC-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2641 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5；；规模实验（scale，具名规则，2026-12-17）在开发容器重启之后跑，主机不同：；内核 Linux 6.18.44-fc-v2771 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

满足规格第 10 节的阈值，或在发布前修订并签批；提交原始数据与操作计时。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| scale（`test/integration/m3a/scale_lab.sh`） | 通过 | 6119 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [scale_lab.txt](../../打磨/regress-rc8/scale/scale_lab.txt) `b1c1e67aa3307719…`<br>[scale.console](../../打磨/regress-rc8/scale.console) `31cb5d5541e97d68…` |
| firstuse（`test/integration/m2a/firstuse_lab.sh`） | 通过 | 37 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [firstuse_lab.txt](../../打磨/regress-rc8/firstuse/firstuse_lab.txt) `a5e8c46fdf1bb4e2…`<br>[firstuse.console](../../打磨/regress-rc8/firstuse.console) `0cddc8bcfa915e23…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 78 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [rotate_lab.txt](../../打磨/regress-rc8/rotate/rotate_lab.txt) `5dc64f5033d0e256…`<br>[rotate.console](../../打磨/regress-rc8/rotate.console) `96c0b0794e12ba77…` |
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 56 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [restore_lab.txt](../../打磨/regress-rc8/restore/restore_lab.txt) `15d0c73fc3c70a6d…`<br>[restore.console](../../打磨/regress-rc8/restore.console) `36e55be70308edc9…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。
- 补充（人工）：本记录在 2026-12-17 规模实验补跑之后重新生成。scale 是 2026-12-17T04:40:19Z 至 06:22:18Z 跑的，业务段 60 分钟（`FLOW_MIN` 默认值），在开发容器重启后的另一台主机上。NFR-05 要求的 24 小时持续运行在 rc.8 上**未执行**；本记录的“通过”不含 24 小时。

# T26 网络和控制面故障 · 20261216-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T26 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261216-netns-01 |
| 日期 | 2026-12-16（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.8；提交 c21f03f73364e3b17a202c2e4e1f9bcf9fe2c90b；release.json SHA-256 6f44fdced801b370af17be01948a938f2c6ca960843fe715f80f2c4a32a3956e；发布根指纹 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad |
| 需求编号 | NET-01、POL-5、NFR-03/04/06 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2641 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| paths（`test/integration/m1b/paths_lab.sh`） | 通过 | 147 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [paths_lab.txt](../../打磨/regress-rc8/paths/paths_lab.txt) `3a6d293a3f288048…`<br>[paths.console](../../打磨/regress-rc8/paths.console) `c31bb0b378e3d33d…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1852 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [failover_lab.txt](../../打磨/regress-rc8/failover/failover_lab.txt) `0fe8b6a0a8c99e4e…`<br>[failover.console](../../打磨/regress-rc8/failover.console) `bf98d0d31b79e8a9…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 761 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [underlay_lab.txt](../../打磨/regress-rc8/underlay/underlay_lab.txt) `f831032facd06b94…`<br>[underlay.console](../../打磨/regress-rc8/underlay.console) `e5a210fd7e24f2fa…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

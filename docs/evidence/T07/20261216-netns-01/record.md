# T07 撤销与断网 · 20261216-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261216-netns-01 |
| 日期 | 2026-12-16（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.8；提交 c21f03f73364e3b17a202c2e4e1f9bcf9fe2c90b；release.json SHA-256 6f44fdced801b370af17be01948a938f2c6ca960843fe715f80f2c4a32a3956e；发布根指纹 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad |
| 需求编号 | GW-04、POL-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2641 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 在线时在目标时限内失效；
- 隔离场景最迟在租约上限关闭；
- 时钟失信无法延长授权；
- 界面标注缺报。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 180 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [propagate_lab.txt](../../打磨/regress-rc8/propagate/propagate_lab.txt) `679c0d44c28d78d3…`<br>[propagate.console](../../打磨/regress-rc8/propagate.console) `584855eb24714aef…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 55 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [revoke_lab.txt](../../打磨/regress-rc8/revoke/revoke_lab.txt) `0d9f49ad2d811f6a…`<br>[revoke.console](../../打磨/regress-rc8/revoke.console) `483a4b53807b232e…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 116 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [business_lab.txt](../../打磨/regress-rc8/business/business_lab.txt) `73de42be4769a825…`<br>[business.console](../../打磨/regress-rc8/business.console) `6092fbeb48e4abfd…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1852 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [failover_lab.txt](../../打磨/regress-rc8/failover/failover_lab.txt) `0fe8b6a0a8c99e4e…`<br>[failover.console](../../打磨/regress-rc8/failover.console) `bf98d0d31b79e8a9…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 76 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [secrecy_lab.txt](../../打磨/regress-rc8/secrecy/secrecy_lab.txt) `58d51d25a3e2fd7c…`<br>[secrecy.console](../../打磨/regress-rc8/secrecy.console) `122cb28c042cabad…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 761 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [underlay_lab.txt](../../打磨/regress-rc8/underlay/underlay_lab.txt) `f831032facd06b94…`<br>[underlay.console](../../打磨/regress-rc8/underlay.console) `e5a210fd7e24f2fa…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

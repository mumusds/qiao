# T07 撤销与断网 · 20261217-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261217-netns-01 |
| 日期 | 2026-12-17（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.8；提交 c21f03f73364e3b17a202c2e4e1f9bcf9fe2c90b；release.json SHA-256 6f44fdced801b370af17be01948a938f2c6ca960843fe715f80f2c4a32a3956e；发布根指纹 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad |
| 需求编号 | GW-04、POL-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2771 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 169 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [propagate_lab.txt](../../打磨/regress-rc8-2/propagate/propagate_lab.txt) `21d3bd00d26453df…`<br>[propagate.console](../../打磨/regress-rc8-2/propagate.console) `e33c23eb449d4e18…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 55 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [revoke_lab.txt](../../打磨/regress-rc8-2/revoke/revoke_lab.txt) `3c40d235a736a1fa…`<br>[revoke.console](../../打磨/regress-rc8-2/revoke.console) `88fc7c3c669bbec1…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 120 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [business_lab.txt](../../打磨/regress-rc8-2/business/business_lab.txt) `bdb872f155328340…`<br>[business.console](../../打磨/regress-rc8-2/business.console) `8676134eb7a39d91…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 未通过（退出码 1） | 1792 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [failover_lab.txt](../../打磨/regress-rc8-2/failover/failover_lab.txt) `60dfc765de432957…`<br>[failover.console](../../打磨/regress-rc8-2/failover.console) `7217478395801db8…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 74 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [secrecy_lab.txt](../../打磨/regress-rc8-2/secrecy/secrecy_lab.txt) `d3b8ce076c28179d…`<br>[secrecy.console](../../打磨/regress-rc8-2/secrecy.console) `926f202ad9cccf21…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 800 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [underlay_lab.txt](../../打磨/regress-rc8-2/underlay/underlay_lab.txt) `5fe34b298a8b3ee6…`<br>[underlay.console](../../打磨/regress-rc8-2/underlay.console) `8d28c19d7a5744ec…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：失败：failover 未通过。
- 真机：未执行。
- 补充（人工）：未通过的是 failover 第 8 步“探测频率”：冷却结束后应在约 30、35、45、65、85 秒各探测一轮，这一遍只在 64.8、85.0 秒抓到测试包；冷却期内的测试包是 0 个。是产品行为，不是脚本问题：探测名额在候选地址为空时也被消耗（读代码与时间吻合得出，候选为空的原因未查明），后果是切回直连变慢。同一候选包重跑 2 遍通过（[failover-rc8-rerun](../../打磨/failover-rc8-rerun/)）。本记录的结论仍按这一遍回归记为失败；见[打磨轮交接记录](../../打磨/README.md)第 10 节。

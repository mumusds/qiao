# T14 管理与旁路 · 20261216-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T14 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261216-netns-01 |
| 日期 | 2026-12-16（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.8；提交 c21f03f73364e3b17a202c2e4e1f9bcf9fe2c90b；release.json SHA-256 6f44fdced801b370af17be01948a938f2c6ca960843fe715f80f2c4a32a3956e；发布根指纹 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad |
| 需求编号 | CL-03/04、GW-06、PRIV-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2641 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 拒绝越权并留痕；
- 旁路暴露有明确诊断；
- 声明为“仅组网可达”的服务，经所测其他接口确实不可达。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 24 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [local_lab.txt](../../打磨/regress-rc8/local/local_lab.txt) `369b2d495ee76ffa…`<br>[local.console](../../打磨/regress-rc8/local.console) `80db18d7c16ed86e…` |
| site（`test/integration/m1d/site_lab.sh`） | 未通过（退出码 1） | 70 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [site_lab.txt](../../打磨/regress-rc8/site/site_lab.txt) `83f35908592a585c…`<br>[site.console](../../打磨/regress-rc8/site.console) `a8f993f2c5e2d6d2…` |
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 123 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [web_lab.txt](../../打磨/regress-rc8/web/web_lab.txt) `6aced6f03d7d41a1…`<br>[web.console](../../打磨/regress-rc8/web.console) `2afcdca0707e0530…` |
| adversary（`test/integration/m3a/adversary_lab.sh`） | 通过 | 135 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [adversary_lab.txt](../../打磨/regress-rc8/adversary/adversary_lab.txt) `f095abfb61c4fd41…`<br>[adversary.console](../../打磨/regress-rc8/adversary.console) `7e113ff2bf2c8e86…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：失败：site 未通过。
- 真机：未执行。
- 补充（人工）：未通过的是 site 第 4 步“C 看不到 A–B 之间的规则”。这条核对当时是在 C 的两份状态 JSON 里搜子串 9000、9001、5353，而 JSON 里有十六进制指纹与时间戳，会误中；未通过那次的两份 JSON 没有留下，**不能证明那次就是误中**。核对已改为按字段判定（规则、授权各列表为空，目录条目都不是有规则的对端），同一候选包随后重跑 site 4 遍全部通过（[site-rc8-rerun](../../打磨/site-rc8-rerun/)），见[打磨轮交接记录](../../打磨/README.md)第 10 节。本记录的结论仍按全量回归那一次记为失败。

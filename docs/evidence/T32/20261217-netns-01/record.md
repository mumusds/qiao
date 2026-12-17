# T32 自动选路、出站隐私与审计 · 20261217-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T32 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261217-netns-01 |
| 日期 | 2026-12-17（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.8；提交 c21f03f73364e3b17a202c2e4e1f9bcf9fe2c90b；release.json SHA-256 6f44fdced801b370af17be01948a938f2c6ca960843fe715f80f2c4a32a3956e；发布根指纹 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad |
| 需求编号 | GW-02、AUD-01/03、PRIV-01、NET-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2771 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 同一虚拟目标依次显示直连、自动经自有网关中继、自动切回直连；
- 两条路径都中断时显示不可达，网络恢复后自动重试；
- 各阶段的身份与端口权限一致，撤回在切路后仍有效；
- 没有公共中继或未说明的外连，后台元数据符合审计声明。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| relay_ciphertext（`test/integration/m0a/relay_ciphertext.sh`） | 通过 | 48 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc8-2/relay_ciphertext/result.txt) `f1e3d063304eb977…`<br>[relay_ciphertext.console](../../打磨/regress-rc8-2/relay_ciphertext.console) `c2a70110da5df715…` |
| paths（`test/integration/m1b/paths_lab.sh`） | 通过 | 144 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [paths_lab.txt](../../打磨/regress-rc8-2/paths/paths_lab.txt) `3f7b3fe04f030559…`<br>[paths.console](../../打磨/regress-rc8-2/paths.console) `4e640b696b0729a3…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 未通过（退出码 1） | 1792 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [failover_lab.txt](../../打磨/regress-rc8-2/failover/failover_lab.txt) `60dfc765de432957…`<br>[failover.console](../../打磨/regress-rc8-2/failover.console) `7217478395801db8…` |
| egress（`test/integration/m3a/egress_lab.sh`） | 通过 | 323 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [egress_lab.txt](../../打磨/regress-rc8-2/egress/egress_lab.txt) `abfeb2008c1a1e5a…`<br>[egress.console](../../打磨/regress-rc8-2/egress.console) `92379d74d54e95f9…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：失败：failover 未通过。
- 真机：未执行。
- 补充（人工）：未通过的是 failover 第 8 步“探测频率”：冷却结束后应在约 30、35、45、65、85 秒各探测一轮，这一遍只在 64.8、85.0 秒抓到测试包；冷却期内的测试包是 0 个。是产品行为，不是脚本问题：探测名额在候选地址为空时也被消耗（读代码与时间吻合得出，候选为空的原因未查明），后果是切回直连变慢。同一候选包重跑 2 遍通过（[failover-rc8-rerun](../../打磨/failover-rc8-rerun/)）。本记录的结论仍按这一遍回归记为失败；见[打磨轮交接记录](../../打磨/README.md)第 10 节。

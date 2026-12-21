# T32 自动选路、出站隐私与审计 · 20261221-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T32 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261221-netns-01 |
| 日期 | 2026-12-21（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.12；提交 b6b8aaaf7bcd2b570d4117010c5aa13f71ec757c；release.json SHA-256 5d4eac323985c52dd97115658376502f2dc9721c57e4a5f0a40c737cd2f8354b；发布根指纹 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc |
| 需求编号 | GW-02、AUD-01/03、PRIV-01、NET-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| relay_ciphertext（`test/integration/m0a/relay_ciphertext.sh`） | 通过 | 27 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc12/relay_ciphertext/result.txt) `f1e3d063304eb977…`<br>[relay_ciphertext.console](../../打磨/regress-rc12/relay_ciphertext.console) `377435c2cb477bc2…` |
| paths（`test/integration/m1b/paths_lab.sh`） | 通过 | 148 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [paths_lab.txt](../../打磨/regress-rc12/paths/paths_lab.txt) `370c309a2a4c0c9d…`<br>[paths.console](../../打磨/regress-rc12/paths.console) `38a71ba3c3275617…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1855 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [failover_lab.txt](../../打磨/regress-rc12/failover/failover_lab.txt) `780a10b467bdefe4…`<br>[failover.console](../../打磨/regress-rc12/failover.console) `4377db2091fba462…` |
| egress（`test/integration/m3a/egress_lab.sh`） | 通过 | 362 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [egress_lab.txt](../../打磨/regress-rc12/egress/egress_lab.txt) `0239960c06693b4f…`<br>[egress.console](../../打磨/regress-rc12/egress.console) `38a8a761351d7075…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

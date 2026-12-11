# T32 自动选路、出站隐私与审计 · 20261211-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T32 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261211-netns-01 |
| 日期 | 2026-12-11（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.3；提交 b8988041db5101c63baa44eb0edc0c4b6d7bf0f7；release.json SHA-256 35efa7e29e8d5b1fc824453e14ab4f39ef1862519644c05e4b95292450495a39；发布根指纹 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad |
| 需求编号 | GW-02、AUD-01/03、PRIV-01、NET-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1523 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.4 |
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
| relay_ciphertext（`test/integration/m0a/relay_ciphertext.sh`） | 通过 | 18 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../M3-A/regress/relay_ciphertext/result.txt) `f1e3d063304eb977…`<br>[relay_ciphertext.console](../../M3-A/regress/relay_ciphertext.console) `eb97b64cd2c9a60f…` |
| paths（`test/integration/m1b/paths_lab.sh`） | 通过 | 144 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [paths_lab.txt](../../M3-A/regress/paths/paths_lab.txt) `751dbc6450b66ba1…`<br>[paths.console](../../M3-A/regress/paths.console) `370ae4a30b9f2ce3…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1776 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [failover_lab.txt](../../M3-A/regress/failover/failover_lab.txt) `40a3b26b64518949…`<br>[failover.console](../../M3-A/regress/failover.console) `a77629f6e5176142…` |
| egress（`test/integration/m3a/egress_lab.sh`） | 通过 | 357 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [egress_lab.txt](../../M3-A/regress/egress/egress_lab.txt) `21255cbeee98e3c0…`<br>[egress.console](../../M3-A/regress/egress.console) `3076512a6e5498b7…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

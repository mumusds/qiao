# T07 撤销与断网 · 20261211-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261211-netns-01 |
| 日期 | 2026-12-11（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.3；提交 b8988041db5101c63baa44eb0edc0c4b6d7bf0f7；release.json SHA-256 35efa7e29e8d5b1fc824453e14ab4f39ef1862519644c05e4b95292450495a39；发布根指纹 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad |
| 需求编号 | GW-04、POL-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1523 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.4 |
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
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 208 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [propagate_lab.txt](../../M3-A/regress/propagate/propagate_lab.txt) `0c27695620dac405…`<br>[propagate.console](../../M3-A/regress/propagate.console) `53285ce521092654…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 56 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [revoke_lab.txt](../../M3-A/regress/revoke/revoke_lab.txt) `0a2e4db16ad4bd73…`<br>[revoke.console](../../M3-A/regress/revoke.console) `a31a9b43da78be6e…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 120 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [business_lab.txt](../../M3-A/regress/business/business_lab.txt) `d8984a5d6f482d27…`<br>[business.console](../../M3-A/regress/business.console) `88215b0d09f06282…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1776 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [failover_lab.txt](../../M3-A/regress/failover/failover_lab.txt) `40a3b26b64518949…`<br>[failover.console](../../M3-A/regress/failover.console) `a77629f6e5176142…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 78 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [secrecy_lab.txt](../../M3-A/regress/secrecy/secrecy_lab.txt) `a5f04cfc2603037b…`<br>[secrecy.console](../../M3-A/regress/secrecy.console) `c3f436a90156ce69…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 708 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [underlay_lab.txt](../../M3-A/regress/underlay/underlay_lab.txt) `7a51a1ba67b45d6e…`<br>[underlay.console](../../M3-A/regress/underlay.console) `c11c0d885919a156…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

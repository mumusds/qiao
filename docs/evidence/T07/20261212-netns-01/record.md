# T07 撤销与断网 · 20261212-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261212-netns-01 |
| 日期 | 2026-12-12（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.5；提交 867fe999d2369e02e9e356806ab2d4327f87a1ed；release.json SHA-256 a5e3bd46607f01bbfc64134b1f41a80efce2c018dd4fda450f5850ad23d85b83；发布根指纹 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 |
| 需求编号 | GW-04、POL-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 184 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [propagate_lab.txt](../../M3-A/regress-rc5/propagate/propagate_lab.txt) `74525cc1878d076d…`<br>[propagate.console](../../M3-A/regress-rc5/propagate.console) `088bdfe2bfbc02be…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 51 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [revoke_lab.txt](../../M3-A/regress-rc5/revoke/revoke_lab.txt) `9728c66355cbda2f…`<br>[revoke.console](../../M3-A/regress-rc5/revoke.console) `37ac590574edf611…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 109 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [business_lab.txt](../../M3-A/regress-rc5/business/business_lab.txt) `86f9fd3edbf0539c…`<br>[business.console](../../M3-A/regress-rc5/business.console) `0d72fd7f9a5b924a…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1820 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [failover_lab.txt](../../M3-A/regress-rc5/failover/failover_lab.txt) `c499b3a5c731cb34…`<br>[failover.console](../../M3-A/regress-rc5/failover.console) `8f120556122b14ee…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 67 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [secrecy_lab.txt](../../M3-A/regress-rc5/secrecy/secrecy_lab.txt) `371779e8cc8cbc5a…`<br>[secrecy.console](../../M3-A/regress-rc5/secrecy.console) `8e38b6478dc73ca0…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 841 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [underlay_lab.txt](../../M3-A/regress-rc5/underlay/underlay_lab.txt) `7dee83a87c77d39d…`<br>[underlay.console](../../M3-A/regress-rc5/underlay.console) `a82837daed53b6eb…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

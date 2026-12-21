# T07 撤销与断网 · 20261212-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261212-netns-02 |
| 日期 | 2026-12-12（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.6；提交 eb9aad603223225703fccd51628a513d9b2e465a；release.json SHA-256 fa7d4f981904b9421be12fb638191bbec39034b9bae2c63ecab340ef2dba39e5；发布根指纹 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c |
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
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 161 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [propagate_lab.txt](../../M3-A/regress-rc6/propagate/propagate_lab.txt) `a65c0a809719acee…`<br>[propagate.console](../../M3-A/regress-rc6/propagate.console) `3e93f6afbf447228…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 51 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [revoke_lab.txt](../../M3-A/regress-rc6/revoke/revoke_lab.txt) `186821f937ba650d…`<br>[revoke.console](../../M3-A/regress-rc6/revoke.console) `ad8168cf1833be03…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 109 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [business_lab.txt](../../M3-A/regress-rc6/business/business_lab.txt) `202940c27cf59634…`<br>[business.console](../../M3-A/regress-rc6/business.console) `eba6e06fb55f7620…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1789 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [failover_lab.txt](../../M3-A/regress-rc6/failover/failover_lab.txt) `06af0c6e859ba49b…`<br>[failover.console](../../M3-A/regress-rc6/failover.console) `bb47bdc4efb34ddf…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 68 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [secrecy_lab.txt](../../M3-A/regress-rc6/secrecy/secrecy_lab.txt) `4c4d0b29174dccae…`<br>[secrecy.console](../../M3-A/regress-rc6/secrecy.console) `0a5dd10fe43f2756…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 737 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [underlay_lab.txt](../../M3-A/regress-rc6/underlay/underlay_lab.txt) `8fdfb2b2f4e17371…`<br>[underlay.console](../../M3-A/regress-rc6/underlay.console) `a4137948834f06b8…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

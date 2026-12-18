# T07 撤销与断网 · 20261218-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-01 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.9；提交 ee46a254e6518d5e02a763199e45f1a5780c53dd；release.json SHA-256 28844e0ac96ebe4ee9dc212853e1f70ac591c6699499e58e2c510de369b55ecf；发布根指纹 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 |
| 需求编号 | GW-04、POL-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 180 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [propagate_lab.txt](../../打磨/regress-rc9/propagate/propagate_lab.txt) `5c613ca127ed1633…`<br>[propagate.console](../../打磨/regress-rc9/propagate.console) `7ed96ef5861ba2f0…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 56 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [revoke_lab.txt](../../打磨/regress-rc9/revoke/revoke_lab.txt) `9f43399995e8ead0…`<br>[revoke.console](../../打磨/regress-rc9/revoke.console) `ca6850e00fa43aee…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 116 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [business_lab.txt](../../打磨/regress-rc9/business/business_lab.txt) `a21dc8b5f538423c…`<br>[business.console](../../打磨/regress-rc9/business.console) `d290389155e55019…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1824 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [failover_lab.txt](../../打磨/regress-rc9/failover/failover_lab.txt) `fc536b94b040ac34…`<br>[failover.console](../../打磨/regress-rc9/failover.console) `f22e4bdc1f7a71bd…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 78 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [secrecy_lab.txt](../../打磨/regress-rc9/secrecy/secrecy_lab.txt) `7a0b659b648d67a0…`<br>[secrecy.console](../../打磨/regress-rc9/secrecy.console) `54f07fc2f5d450be…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 727 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [underlay_lab.txt](../../打磨/regress-rc9/underlay/underlay_lab.txt) `b3acebda8ba64efe…`<br>[underlay.console](../../打磨/regress-rc9/underlay.console) `fcd58553362835d5…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

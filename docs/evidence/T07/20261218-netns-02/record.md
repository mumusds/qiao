# T07 撤销与断网 · 20261218-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-02 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.9；提交 ee46a254e6518d5e02a763199e45f1a5780c53dd；release.json SHA-256 28844e0ac96ebe4ee9dc212853e1f70ac591c6699499e58e2c510de369b55ecf；发布根指纹 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 |
| 需求编号 | GW-04、POL-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 191 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [propagate_lab.txt](../../打磨/regress-rc9-2/propagate/propagate_lab.txt) `85984a494063d9c2…`<br>[propagate.console](../../打磨/regress-rc9-2/propagate.console) `dc3f6cb8a5ade80c…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 52 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [revoke_lab.txt](../../打磨/regress-rc9-2/revoke/revoke_lab.txt) `2ade23a797c82923…`<br>[revoke.console](../../打磨/regress-rc9-2/revoke.console) `5afaccdb888825e8…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 114 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [business_lab.txt](../../打磨/regress-rc9-2/business/business_lab.txt) `65bad05399aed08a…`<br>[business.console](../../打磨/regress-rc9-2/business.console) `0c3e890f0e84742b…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1791 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [failover_lab.txt](../../打磨/regress-rc9-2/failover/failover_lab.txt) `ec1b10572bbe3d11…`<br>[failover.console](../../打磨/regress-rc9-2/failover.console) `e66ddb2a4d464670…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 75 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [secrecy_lab.txt](../../打磨/regress-rc9-2/secrecy/secrecy_lab.txt) `17eb53eb0bff5866…`<br>[secrecy.console](../../打磨/regress-rc9-2/secrecy.console) `6eaad8d447d5bbf3…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 702 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [underlay_lab.txt](../../打磨/regress-rc9-2/underlay/underlay_lab.txt) `db06ced2c90c36f3…`<br>[underlay.console](../../打磨/regress-rc9-2/underlay.console) `66752138e7960d2f…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

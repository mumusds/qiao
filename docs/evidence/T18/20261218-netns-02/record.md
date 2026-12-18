# T18 邮件故障与出口 · 20261218-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T18 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-02 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.9；提交 ee46a254e6518d5e02a763199e45f1a5780c53dd；release.json SHA-256 28844e0ac96ebe4ee9dc212853e1f70ac591c6699499e58e2c510de369b55ecf；发布根指纹 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 |
| 需求编号 | WEB-04、PRIV-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 用户能重试或联系管理员；
- 过期邮件不重投；
- 既有隧道与本地控制按租约运行；
- 严格部署中所有收发信与网页资源都在声明范围内。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| mail（`test/integration/m2a/mail_lab.sh`） | 通过 | 113 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [mail_lab.txt](../../打磨/regress-rc9-2/mail/mail_lab.txt) `5a59ac0dfb9d9fe5…`<br>[mail.console](../../打磨/regress-rc9-2/mail.console) `3498fe86f10078e4…` |
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 120 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [web_lab.txt](../../打磨/regress-rc9-2/web/web_lab.txt) `833670a3fcc64f60…`<br>[web.console](../../打磨/regress-rc9-2/web.console) `22f779139617e0c7…` |
| smtp_lab（`test/integration/m0c/smtp_lab.sh`） | 通过 | 1 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc9-2/smtp_lab/result.txt) `890a7355b924e459…`<br>[smtp_lab.console](../../打磨/regress-rc9-2/smtp_lab.console) `890a7355b924e459…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 75 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [secrecy_lab.txt](../../打磨/regress-rc9-2/secrecy/secrecy_lab.txt) `17eb53eb0bff5866…`<br>[secrecy.console](../../打磨/regress-rc9-2/secrecy.console) `6eaad8d447d5bbf3…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

# T18 邮件故障与出口 · 20261212-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T18 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261212-netns-01 |
| 日期 | 2026-12-12（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.5；提交 867fe999d2369e02e9e356806ab2d4327f87a1ed；release.json SHA-256 a5e3bd46607f01bbfc64134b1f41a80efce2c018dd4fda450f5850ad23d85b83；发布根指纹 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 |
| 需求编号 | WEB-04、PRIV-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| mail（`test/integration/m2a/mail_lab.sh`） | 通过 | 111 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [mail_lab.txt](../../M3-A/regress-rc5/mail/mail_lab.txt) `a249650c6c48930a…`<br>[mail.console](../../M3-A/regress-rc5/mail.console) `1a81b39b8a4c540f…` |
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 119 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [web_lab.txt](../../M3-A/regress-rc5/web/web_lab.txt) `8a6fdb70e17990b3…`<br>[web.console](../../M3-A/regress-rc5/web.console) `5fa43c714ee383f5…` |
| smtp_lab（`test/integration/m0c/smtp_lab.sh`） | 通过 | 0 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../M3-A/regress-rc5/smtp_lab/result.txt) `5cc4f2b8b59bdca4…`<br>[smtp_lab.console](../../M3-A/regress-rc5/smtp_lab.console) `5cc4f2b8b59bdca4…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 67 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [secrecy_lab.txt](../../M3-A/regress-rc5/secrecy/secrecy_lab.txt) `371779e8cc8cbc5a…`<br>[secrecy.console](../../M3-A/regress-rc5/secrecy.console) `8e38b6478dc73ca0…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

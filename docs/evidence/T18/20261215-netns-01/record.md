# T18 邮件故障与出口 · 20261215-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T18 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261215-netns-01 |
| 日期 | 2026-12-15（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.7；提交 8a6cdbff02cf2389fbba6cb567c80d977a24c38f；release.json SHA-256 2c7fa2e063fc159b75c781f3d12269ce7d1c4e6fe93a50ad1124767882b37eeb；发布根指纹 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 |
| 需求编号 | WEB-04、PRIV-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1782 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| mail（`test/integration/m2a/mail_lab.sh`） | 通过 | 115 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [mail_lab.txt](../../打磨/regress-rc7/mail/mail_lab.txt) `fdf201e166bf19c5…`<br>[mail.console](../../打磨/regress-rc7/mail.console) `080d3b695710973d…` |
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 123 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [web_lab.txt](../../打磨/regress-rc7/web/web_lab.txt) `06d41ec29ae18146…`<br>[web.console](../../打磨/regress-rc7/web.console) `cf7d706e28f42169…` |
| smtp_lab（`test/integration/m0c/smtp_lab.sh`） | 通过 | 0 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc7/smtp_lab/result.txt) `95206bbb1535c745…`<br>[smtp_lab.console](../../打磨/regress-rc7/smtp_lab.console) `95206bbb1535c745…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 77 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [secrecy_lab.txt](../../打磨/regress-rc7/secrecy/secrecy_lab.txt) `59946ecd6003f6e1…`<br>[secrecy.console](../../打磨/regress-rc7/secrecy.console) `5588cc7fd4fe80d7…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

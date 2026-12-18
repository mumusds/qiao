# T18 邮件故障与出口 · 20261218-netns-03

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T18 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-03 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.10；提交 1fb26f41bfc37193f9b398210cf1f581384b7d26；release.json SHA-256 d5b14bec5f1aabcb65a7f3405c296724a3fcb9a093d11d9840c5fc23db92f674；发布根指纹 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 |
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
| mail（`test/integration/m2a/mail_lab.sh`） | 通过 | 114 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [mail_lab.txt](../../打磨/regress-rc10/mail/mail_lab.txt) `1d43e5ef1389b44b…`<br>[mail.console](../../打磨/regress-rc10/mail.console) `2c6a6178d8c73ad3…` |
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 118 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [web_lab.txt](../../打磨/regress-rc10/web/web_lab.txt) `2f09d388018b2f84…`<br>[web.console](../../打磨/regress-rc10/web.console) `d75110c2178c2e24…` |
| smtp_lab（`test/integration/m0c/smtp_lab.sh`） | 通过 | 1 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc10/smtp_lab/result.txt) `e92267b7b4707145…`<br>[smtp_lab.console](../../打磨/regress-rc10/smtp_lab.console) `e92267b7b4707145…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 72 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [secrecy_lab.txt](../../打磨/regress-rc10/secrecy/secrecy_lab.txt) `382de782c58587a3…`<br>[secrecy.console](../../打磨/regress-rc10/secrecy.console) `51f51ac23b24d6d9…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

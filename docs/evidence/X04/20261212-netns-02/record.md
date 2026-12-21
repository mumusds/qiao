# X04 本地日志与诊断包 · 20261212-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 X04 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261212-netns-02 |
| 日期 | 2026-12-12（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.6；提交 eb9aad603223225703fccd51628a513d9b2e465a；release.json SHA-256 fa7d4f981904b9421be12fb638191bbec39034b9bae2c63ecab340ef2dba39e5；发布根指纹 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c |
| 需求编号 | CL-05、AUD-04、PRIV-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 本地可查全部事件，重启后不丢；
- 导出可离线验签；
- 诊断包先预览、已脱敏、只写到用户指定的位置，不含私钥、验证码、邀请码与业务正文；
- 队列水位告警，以及 AUD-04 的停止新建行为出现。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| audit_local（`test/integration/m2b/audit_local_lab.sh`） | 通过 | 23 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [audit_local_lab.txt](../../M3-A/regress-rc6/audit_local/audit_local_lab.txt) `d00a7f78344fd882…`<br>[audit_local.console](../../M3-A/regress-rc6/audit_local.console) `59d7dd27231c6dee…` |
| links（`test/integration/m1e/links_lab.sh`） | 通过 | 55 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [links_lab.txt](../../M3-A/regress-rc6/links/links_lab.txt) `0ea5976cd38a4d99…`<br>[links.console](../../M3-A/regress-rc6/links.console) `2883a48e373bc5d3…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

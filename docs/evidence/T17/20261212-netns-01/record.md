# T17 OTP 与恢复 · 20261212-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T17 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261212-netns-01 |
| 日期 | 2026-12-12（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.5；提交 867fe999d2369e02e9e356806ab2d4327f87a1ed；release.json SHA-256 a5e3bd46607f01bbfc64134b1f41a80efce2c018dd4fda450f5850ad23d85b83；发布根指纹 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 |
| 需求编号 | WEB-03、GW-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 绑定须验首码；
- 有效窗口内只用一次；
- 邮件单独不能禁用已开启的验证；
- 恢复后旧种子、旧会话作废，审计可追。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 119 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [web_lab.txt](../../M3-A/regress-rc5/web/web_lab.txt) `8a6fdb70e17990b3…`<br>[web.console](../../M3-A/regress-rc5/web.console) `5fa43c714ee383f5…` |
| account（`test/integration/m2a/account_lab.sh`） | 通过 | 65 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [account_lab.txt](../../M3-A/regress-rc5/account/account_lab.txt) `afc7cdfe48acda72…`<br>[account.console](../../M3-A/regress-rc5/account.console) `770b08af90cc020a…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

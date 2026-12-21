# T24 操作者与恢复路径 · 20261221-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T24 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261221-netns-01 |
| 日期 | 2026-12-21（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.12；提交 b6b8aaaf7bcd2b570d4117010c5aa13f71ec757c；release.json SHA-256 5d4eac323985c52dd97115658376502f2dc9721c57e4a5f0a40c737cd2f8354b；发布根指纹 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc |
| 需求编号 | CL-03、WEB-04、OPS-02 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 服务端按本机 OS 凭据拒绝越权；
- 管理恢复留痕，不能借网站或邮件代签设备身份；
- 恢复不自动解除普通端点的拒绝。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 26 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [local_lab.txt](../../打磨/regress-rc12/local/local_lab.txt) `173f3d9735cc784c…`<br>[local.console](../../打磨/regress-rc12/local.console) `8b7bff53f68e5369…` |
| tray（`test/integration/m1d/tray_lab.sh`） | 通过 | 35 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [tray_lab.txt](../../打磨/regress-rc12/tray/tray_lab.txt) `490c256cbdb61f1b…`<br>[tray.console](../../打磨/regress-rc12/tray.console) `8c5d5c930cb4c9ab…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1855 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [failover_lab.txt](../../打磨/regress-rc12/failover/failover_lab.txt) `780a10b467bdefe4…`<br>[failover.console](../../打磨/regress-rc12/failover.console) `4377db2091fba462…` |
| renew（`test/integration/m2a/renew_lab.sh`） | 通过 | 146 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [renew_lab.txt](../../打磨/regress-rc12/renew/renew_lab.txt) `ba3fc61b6a6bb43f…`<br>[renew.console](../../打磨/regress-rc12/renew.console) `e7619ad70a15ba73…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

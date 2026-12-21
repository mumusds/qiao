# T08 端点失陷与替换 · 20261221-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T08 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261221-netns-01 |
| 日期 | 2026-12-21（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.12；提交 b6b8aaaf7bcd2b570d4117010c5aa13f71ec757c；release.json SHA-256 5d4eac323985c52dd97115658376502f2dc9721c57e4a5f0a40c737cd2f8354b；发布根指纹 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc |
| 需求编号 | ID-01、KEY-02、POL-02 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- B、C 的私钥与本地规则不能被 A 取得或改写；
- 未授权的端口关闭；
- 原已授权服务的风险单列；
- 替换须重新审批。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 121 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [business_lab.txt](../../打磨/regress-rc12/business/business_lab.txt) `38c98bb41ced51d7…`<br>[business.console](../../打磨/regress-rc12/business.console) `c876015f257b7a5b…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 82 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [rotate_lab.txt](../../打磨/regress-rc12/rotate/rotate_lab.txt) `15fa96d670a41612…`<br>[rotate.console](../../打磨/regress-rc12/rotate.console) `66f4b29d78e06607…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 57 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [revoke_lab.txt](../../打磨/regress-rc12/revoke/revoke_lab.txt) `a9391c97cd867def…`<br>[revoke.console](../../打磨/regress-rc12/revoke.console) `38cac9223b4129bc…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

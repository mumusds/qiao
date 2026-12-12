# T14 管理与旁路 · 20261212-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T14 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261212-netns-02 |
| 日期 | 2026-12-12（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.6；提交 eb9aad603223225703fccd51628a513d9b2e465a；release.json SHA-256 fa7d4f981904b9421be12fb638191bbec39034b9bae2c63ecab340ef2dba39e5；发布根指纹 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c |
| 需求编号 | CL-03/04、GW-06、PRIV-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 拒绝越权并留痕；
- 旁路暴露有明确诊断；
- 声明为“仅组网可达”的服务，经所测其他接口确实不可达。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 20 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [local_lab.txt](../../M3-A/regress-rc6/local/local_lab.txt) `a06b92a3fa688d48…`<br>[local.console](../../M3-A/regress-rc6/local.console) `3ecf006c129dc01b…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 54 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [site_lab.txt](../../M3-A/regress-rc6/site/site_lab.txt) `969361e67d3a92a7…`<br>[site.console](../../M3-A/regress-rc6/site.console) `705a69516e3c48e0…` |
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 118 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [web_lab.txt](../../M3-A/regress-rc6/web/web_lab.txt) `4abfca19824d61f9…`<br>[web.console](../../M3-A/regress-rc6/web.console) `9c8214a26ab4c0eb…` |
| adversary（`test/integration/m3a/adversary_lab.sh`） | 通过 | 137 秒 | 候选包 v1.0.0-rc.6（eb9aad603223），发布根 SHA256:f440fe4857b6f546713771de94c3d9aa74f92ac312e36022d867e770e564398c | [adversary_lab.txt](../../M3-A/regress-rc6/adversary/adversary_lab.txt) `f88b8b617bff33a5…`<br>[adversary.console](../../M3-A/regress-rc6/adversary.console) `d67cac41a996d8e1…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

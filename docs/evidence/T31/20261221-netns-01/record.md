# T31 主机执行与中断 · 20261221-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T31 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261221-netns-01 |
| 日期 | 2026-12-21（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.12；提交 b6b8aaaf7bcd2b570d4117010c5aa13f71ec757c；release.json SHA-256 5d4eac323985c52dd97115658376502f2dc9721c57e4a5f0a40c737cd2f8354b；发布根指纹 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc |
| 需求编号 | CL-02/04、POL-04、NFR-03/06 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 没有错误绿勾，本机已持久保存的阻断跨重启生效，新旧流遵循实际版本；
- 外部接口没有受保护业务的明文回落；
- 即使系统启用转发，也只交付匹配本机虚拟地址的业务，组网外的正常流量仍使用原路由。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| tun_leak（`test/integration/m0c/tun_leak.sh`） | 通过 | 15 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc12/tun_leak/result.txt) `2b31dcec4857eebf…`<br>[tun_leak.console](../../打磨/regress-rc12/tun_leak.console) `2b31dcec4857eebf…` |
| grants（`test/integration/m1c/grants_lab.sh`） | 通过 | 292 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [grants_lab.txt](../../打磨/regress-rc12/grants/grants_lab.txt) `f78f571f8653cf0d…`<br>[grants.console](../../打磨/regress-rc12/grants.console) `4989d4d105ccafc5…` |
| interrupt（`test/integration/m2b/interrupt_lab.sh`） | 通过 | 286 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [interrupt_lab.txt](../../打磨/regress-rc12/interrupt/interrupt_lab.txt) `e49b12a9c85805f6…`<br>[interrupt.console](../../打磨/regress-rc12/interrupt.console) `e64bdeb26219f1ff…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

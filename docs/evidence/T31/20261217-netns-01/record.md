# T31 主机执行与中断 · 20261217-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T31 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261217-netns-01 |
| 日期 | 2026-12-17（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.8；提交 c21f03f73364e3b17a202c2e4e1f9bcf9fe2c90b；release.json SHA-256 6f44fdced801b370af17be01948a938f2c6ca960843fe715f80f2c4a32a3956e；发布根指纹 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad |
| 需求编号 | CL-02/04、POL-04、NFR-03/06 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2771 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 没有错误绿勾，本机已持久保存的阻断跨重启生效，新旧流遵循实际版本；
- 外部接口没有受保护业务的明文回落；
- 即使系统启用转发，也只交付匹配本机虚拟地址的业务，组网外的正常流量仍使用原路由。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| tun_leak（`test/integration/m0c/tun_leak.sh`） | 通过 | 14 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc8-2/tun_leak/result.txt) `7e96ccb0189ec950…`<br>[tun_leak.console](../../打磨/regress-rc8-2/tun_leak.console) `7e96ccb0189ec950…` |
| grants（`test/integration/m1c/grants_lab.sh`） | 通过 | 292 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [grants_lab.txt](../../打磨/regress-rc8-2/grants/grants_lab.txt) `42df1c5766588d00…`<br>[grants.console](../../打磨/regress-rc8-2/grants.console) `8cd998e77862c038…` |
| interrupt（`test/integration/m2b/interrupt_lab.sh`） | 通过 | 289 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [interrupt_lab.txt](../../打磨/regress-rc8-2/interrupt/interrupt_lab.txt) `857bcd7e276e634e…`<br>[interrupt.console](../../打磨/regress-rc8-2/interrupt.console) `f5f0daf7d4645a32…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

# T31 主机执行与中断 · 20261214-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T31 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261214-netns-02 |
| 日期 | 2026-12-14（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.6；提交 b0cffece5c90d0210bf953dce9e369b54c0ecfea；release.json SHA-256 1e5be969458bb2ca0d64dd48281c7b842d3c44aebe894424a2f3f300880424c6；发布根指纹 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d |
| 需求编号 | CL-02/04、POL-04、NFR-03/06 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 没有错误绿勾，本机已持久保存的阻断跨重启生效，新旧流遵循实际版本；
- 外部接口没有受保护业务的明文回落；
- 即使系统启用转发，也只交付匹配本机虚拟地址的业务，组网外的正常流量仍使用原路由。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| tun_leak（`test/integration/m0c/tun_leak.sh`） | 通过 | 14 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc6/tun_leak/result.txt) `55961ccda3c9e390…`<br>[tun_leak.console](../../打磨/regress-rc6/tun_leak.console) `55961ccda3c9e390…` |
| grants（`test/integration/m1c/grants_lab.sh`） | 通过 | 292 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [grants_lab.txt](../../打磨/regress-rc6/grants/grants_lab.txt) `b9a1124e177da99c…`<br>[grants.console](../../打磨/regress-rc6/grants.console) `52dd25d51474376b…` |
| interrupt（`test/integration/m2b/interrupt_lab.sh`） | 通过 | 295 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [interrupt_lab.txt](../../打磨/regress-rc6/interrupt/interrupt_lab.txt) `478562642d186399…`<br>[interrupt.console](../../打磨/regress-rc6/interrupt.console) `6c0c984ecad8baba…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

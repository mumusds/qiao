# T14 管理与旁路 · 20261211-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T14 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261211-netns-02 |
| 日期 | 2026-12-11（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.4；提交 8d705a68875daa2bba537b1d1a5b77926d3065b8；release.json SHA-256 88927d3d36893a297cfc820484c7b3e7951a800bef014ffc21ddec41979f347f；发布根指纹 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b |
| 需求编号 | CL-03/04、GW-06、PRIV-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1523 x86_64（relay_ciphertext 至 underlay 共 27 个脚本）；开发容器中途重启，之后 Linux 6.18.44-fc-v1607 x86_64（adversary、propagate、release、upgrade、egress，以及 24 小时持续运行 scale）；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 拒绝越权并留痕；
- 旁路暴露有明确诊断；
- 声明为“仅组网可达”的服务，经所测其他接口确实不可达。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 23 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [local_lab.txt](../../M3-A/regress-rc4/local/local_lab.txt) `9022254d241dfc1b…`<br>[local.console](../../M3-A/regress-rc4/local.console) `115c5855f70c4d7b…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 57 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [site_lab.txt](../../M3-A/regress-rc4/site/site_lab.txt) `35320240ecce47e3…`<br>[site.console](../../M3-A/regress-rc4/site.console) `ceb9f8f3269dc0b7…` |
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 120 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [web_lab.txt](../../M3-A/regress-rc4/web/web_lab.txt) `0fe1d5c2243cd0af…`<br>[web.console](../../M3-A/regress-rc4/web.console) `cb2f91a1e6beae94…` |
| adversary（`test/integration/m3a/adversary_lab.sh`） | 通过 | 243 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [adversary_lab.txt](../../M3-A/regress-rc4/adversary/adversary_lab.txt) `18c3add3a1aa9d4e…`<br>[adversary.console](../../M3-A/regress-rc4/adversary.console) `7ad2a70894c1f9c1…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

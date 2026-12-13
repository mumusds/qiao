# T07 撤销与断网 · 20261211-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261211-netns-02 |
| 日期 | 2026-12-11（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.4；提交 8d705a68875daa2bba537b1d1a5b77926d3065b8；release.json SHA-256 88927d3d36893a297cfc820484c7b3e7951a800bef014ffc21ddec41979f347f；发布根指纹 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b |
| 需求编号 | GW-04、POL-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1523 x86_64（relay_ciphertext 至 underlay 共 27 个脚本）；开发容器中途重启，之后 Linux 6.18.44-fc-v1607 x86_64（adversary、propagate、release、upgrade、egress，以及 24 小时持续运行 scale）；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 在线时在目标时限内失效；
- 隔离场景最迟在租约上限关闭；
- 时钟失信无法延长授权；
- 界面标注缺报。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 173 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [propagate_lab.txt](../../M3-A/regress-rc4/propagate/propagate_lab.txt) `d5032de30f35b055…`<br>[propagate.console](../../M3-A/regress-rc4/propagate.console) `f99d622483b57a2f…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 53 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [revoke_lab.txt](../../M3-A/regress-rc4/revoke/revoke_lab.txt) `9a3b8db47761f431…`<br>[revoke.console](../../M3-A/regress-rc4/revoke.console) `92d8d92031cb251b…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 114 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [business_lab.txt](../../M3-A/regress-rc4/business/business_lab.txt) `cf32a24ee1635d49…`<br>[business.console](../../M3-A/regress-rc4/business.console) `277efc8e27c800ef…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1825 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [failover_lab.txt](../../M3-A/regress-rc4/failover/failover_lab.txt) `0f86aa3e09039659…`<br>[failover.console](../../M3-A/regress-rc4/failover.console) `e7720f991aa96484…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 70 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [secrecy_lab.txt](../../M3-A/regress-rc4/secrecy/secrecy_lab.txt) `d9c25b5972ccf3c0…`<br>[secrecy.console](../../M3-A/regress-rc4/secrecy.console) `9c8c87f890c2d578…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 823 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [underlay_lab.txt](../../M3-A/regress-rc4/underlay/underlay_lab.txt) `2407d91829c7a0a3…`<br>[underlay.console](../../M3-A/regress-rc4/underlay.console) `c06654f2096c7533…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

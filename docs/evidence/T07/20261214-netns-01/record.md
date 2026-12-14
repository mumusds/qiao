# T07 撤销与断网 · 20261214-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261214-netns-01 |
| 日期 | 2026-12-14（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.5；提交 3d0ef802ec7406fea00feef6359b390f0164aebe；release.json SHA-256 985e969f53cde20b38e337c1eda120158a807746e6245fafe12c098fbddd43d1；发布根指纹 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 |
| 需求编号 | GW-04、POL-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 183 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [propagate_lab.txt](../../打磨/regress-rc5/propagate/propagate_lab.txt) `c1aee298ca92c7fb…`<br>[propagate.console](../../打磨/regress-rc5/propagate.console) `e20812e81d281fb1…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 55 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [revoke_lab.txt](../../打磨/regress-rc5/revoke/revoke_lab.txt) `f115d8686c5091af…`<br>[revoke.console](../../打磨/regress-rc5/revoke.console) `c0f7954204fcff8b…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 116 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [business_lab.txt](../../打磨/regress-rc5/business/business_lab.txt) `f41679dd2b494299…`<br>[business.console](../../打磨/regress-rc5/business.console) `5da1ce1ea6bb0c6c…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1792 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [failover_lab.txt](../../打磨/regress-rc5/failover/failover_lab.txt) `dd03f7eb6ad39eaf…`<br>[failover.console](../../打磨/regress-rc5/failover.console) `4c052f5d889c25a7…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 76 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [secrecy_lab.txt](../../打磨/regress-rc5/secrecy/secrecy_lab.txt) `42293542a99bf7da…`<br>[secrecy.console](../../打磨/regress-rc5/secrecy.console) `305486a3b07f4521…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 701 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [underlay_lab.txt](../../打磨/regress-rc5/underlay/underlay_lab.txt) `f53f3bbd8344eda2…`<br>[underlay.console](../../打磨/regress-rc5/underlay.console) `0de6ecf04de8c94b…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

# T07 撤销与断网 · 20261218-netns-03

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-03 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.10；提交 1fb26f41bfc37193f9b398210cf1f581384b7d26；release.json SHA-256 d5b14bec5f1aabcb65a7f3405c296724a3fcb9a093d11d9840c5fc23db92f674；发布根指纹 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 |
| 需求编号 | GW-04、POL-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 176 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [propagate_lab.txt](../../打磨/regress-rc10/propagate/propagate_lab.txt) `d55e023f364686b2…`<br>[propagate.console](../../打磨/regress-rc10/propagate.console) `c52b2f89d11caaf1…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 52 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [revoke_lab.txt](../../打磨/regress-rc10/revoke/revoke_lab.txt) `8525305241993df0…`<br>[revoke.console](../../打磨/regress-rc10/revoke.console) `364d01eaf3b3dbc6…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 110 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [business_lab.txt](../../打磨/regress-rc10/business/business_lab.txt) `af57568b4107f7e9…`<br>[business.console](../../打磨/regress-rc10/business.console) `0a0f05817c06b01c…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1757 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [failover_lab.txt](../../打磨/regress-rc10/failover/failover_lab.txt) `0e631fe450baf3c6…`<br>[failover.console](../../打磨/regress-rc10/failover.console) `ef5bdd4cf60d0f19…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 72 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [secrecy_lab.txt](../../打磨/regress-rc10/secrecy/secrecy_lab.txt) `382de782c58587a3…`<br>[secrecy.console](../../打磨/regress-rc10/secrecy.console) `51f51ac23b24d6d9…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 818 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [underlay_lab.txt](../../打磨/regress-rc10/underlay/underlay_lab.txt) `23435e3904569b6b…`<br>[underlay.console](../../打磨/regress-rc10/underlay.console) `d0980681986a7f81…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

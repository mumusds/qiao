# T07 撤销与断网 · 20261214-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T07 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261214-netns-02 |
| 日期 | 2026-12-14（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.6；提交 b0cffece5c90d0210bf953dce9e369b54c0ecfea；release.json SHA-256 1e5be969458bb2ca0d64dd48281c7b842d3c44aebe894424a2f3f300880424c6；发布根指纹 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d |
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
| propagate（`test/integration/m3a/propagate_lab.sh`） | 通过 | 205 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [propagate_lab.txt](../../打磨/regress-rc6/propagate/propagate_lab.txt) `ee438b58f45489da…`<br>[propagate.console](../../打磨/regress-rc6/propagate.console) `e2feca89c1647455…` |
| revoke（`test/integration/m2a/revoke_lab.sh`） | 通过 | 55 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [revoke_lab.txt](../../打磨/regress-rc6/revoke/revoke_lab.txt) `fd4c262b9c5bfc66…`<br>[revoke.console](../../打磨/regress-rc6/revoke.console) `4572390ac3f277f4…` |
| business（`test/integration/m2a/business_lab.sh`） | 通过 | 119 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [business_lab.txt](../../打磨/regress-rc6/business/business_lab.txt) `38f3c5da5a37e280…`<br>[business.console](../../打磨/regress-rc6/business.console) `542637df98082cfc…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1763 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [failover_lab.txt](../../打磨/regress-rc6/failover/failover_lab.txt) `ec55fd0302abcb78…`<br>[failover.console](../../打磨/regress-rc6/failover.console) `6e8e62f8586bef64…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 77 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [secrecy_lab.txt](../../打磨/regress-rc6/secrecy/secrecy_lab.txt) `5e49f77eab10eae1…`<br>[secrecy.console](../../打磨/regress-rc6/secrecy.console) `baa50407ceea22a9…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 735 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [underlay_lab.txt](../../打磨/regress-rc6/underlay/underlay_lab.txt) `c2f4a4d6ab8fb236…`<br>[underlay.console](../../打磨/regress-rc6/underlay.console) `707edd979d33e87b…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：时钟回退只有单元测试，实验网做不了，归真机；“时钟质量”的记录也须真机。M2-B 有三种说法，以本表为准。
- 真机：未执行。

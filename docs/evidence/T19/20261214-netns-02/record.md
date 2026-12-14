# T19 命名与身份 · 20261214-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T19 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261214-netns-02 |
| 日期 | 2026-12-14（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.6；提交 b0cffece5c90d0210bf953dce9e369b54c0ecfea；release.json SHA-256 1e5be969458bb2ca0d64dd48281c7b842d3c44aebe894424a2f3f300880424c6；发布根指纹 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d |
| 需求编号 | UX-01/02、ID-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 名称可读且唯一，旧名可在事件历史查到；
- 旧批准不转移；
- 续证可区分公钥指纹与证书指纹；
- 待审批卡片不静默更换对象。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| install（`test/integration/m1a/install_lab.sh`） | 通过 | 31 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [install_lab.txt](../../打磨/regress-rc6/install/install_lab.txt) `91582d8f19492bd1…`<br>[install.console](../../打磨/regress-rc6/install.console) `449903b24afc0f00…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 74 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [site_lab.txt](../../打磨/regress-rc6/site/site_lab.txt) `82c569b26479ae8f…`<br>[site.console](../../打磨/regress-rc6/site.console) `a75b95e3a64c8941…` |
| renew（`test/integration/m2a/renew_lab.sh`） | 通过 | 147 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [renew_lab.txt](../../打磨/regress-rc6/renew/renew_lab.txt) `2b34008e6d98da07…`<br>[renew.console](../../打磨/regress-rc6/renew.console) `d9a1a0a391c80b12…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

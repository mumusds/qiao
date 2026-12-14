# T32 自动选路、出站隐私与审计 · 20261214-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T32 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261214-netns-02 |
| 日期 | 2026-12-14（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.6；提交 b0cffece5c90d0210bf953dce9e369b54c0ecfea；release.json SHA-256 1e5be969458bb2ca0d64dd48281c7b842d3c44aebe894424a2f3f300880424c6；发布根指纹 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d |
| 需求编号 | GW-02、AUD-01/03、PRIV-01、NET-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 同一虚拟目标依次显示直连、自动经自有网关中继、自动切回直连；
- 两条路径都中断时显示不可达，网络恢复后自动重试；
- 各阶段的身份与端口权限一致，撤回在切路后仍有效；
- 没有公共中继或未说明的外连，后台元数据符合审计声明。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| relay_ciphertext（`test/integration/m0a/relay_ciphertext.sh`） | 通过 | 36 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc6/relay_ciphertext/result.txt) `f1e3d063304eb977…`<br>[relay_ciphertext.console](../../打磨/regress-rc6/relay_ciphertext.console) `a6289ee5dc0b5119…` |
| paths（`test/integration/m1b/paths_lab.sh`） | 通过 | 143 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [paths_lab.txt](../../打磨/regress-rc6/paths/paths_lab.txt) `d9c7f062ebd43c8c…`<br>[paths.console](../../打磨/regress-rc6/paths.console) `f19bed3d4c82fcc6…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1763 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [failover_lab.txt](../../打磨/regress-rc6/failover/failover_lab.txt) `ec55fd0302abcb78…`<br>[failover.console](../../打磨/regress-rc6/failover.console) `6e8e62f8586bef64…` |
| egress（`test/integration/m3a/egress_lab.sh`） | 通过 | 353 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [egress_lab.txt](../../打磨/regress-rc6/egress/egress_lab.txt) `4cc7105fd606e36a…`<br>[egress.console](../../打磨/regress-rc6/egress.console) `5a53d922ca5935fd…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

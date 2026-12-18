# T26 网络和控制面故障 · 20261218-netns-03

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T26 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-03 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.10；提交 1fb26f41bfc37193f9b398210cf1f581384b7d26；release.json SHA-256 d5b14bec5f1aabcb65a7f3405c296724a3fcb9a093d11d9840c5fc23db92f674；发布根指纹 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 |
| 需求编号 | NET-01、POL-5、NFR-03/04/06 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 安全规则全程一致；
- 记录断流与恢复、路径、有效租约截止与 P95；
- 中继单独停机时已建直连持续，确以中继为唯一路径的关系中断；
- 网关整机失联时另检无法续期后的停流。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| paths（`test/integration/m1b/paths_lab.sh`） | 通过 | 144 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [paths_lab.txt](../../打磨/regress-rc10/paths/paths_lab.txt) `f5d01bcce7d0ca65…`<br>[paths.console](../../打磨/regress-rc10/paths.console) `56cbd5e8509ee3a3…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1757 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [failover_lab.txt](../../打磨/regress-rc10/failover/failover_lab.txt) `0e631fe450baf3c6…`<br>[failover.console](../../打磨/regress-rc10/failover.console) `ef5bdd4cf60d0f19…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 818 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [underlay_lab.txt](../../打磨/regress-rc10/underlay/underlay_lab.txt) `23435e3904569b6b…`<br>[underlay.console](../../打磨/regress-rc10/underlay.console) `d0980681986a7f81…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。
- 补充（人工）：rc.10 相对 rc.9 多了“建中继卡死时重建到网关的会话”的兜底（提交 7683273）。这一遍 failover 第 6 步（A 只通 HTTPS）里 C 因网关仍报 A 在线而白重建了 2 次，各步仍通过；paths 第 6 步 1324 毫秒，没有碰到死锁，这一遍没有检验到兜底解开死锁（打磨轮交接记录第 13、14 节）。

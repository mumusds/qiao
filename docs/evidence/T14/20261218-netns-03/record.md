# T14 管理与旁路 · 20261218-netns-03

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T14 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-03 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.10；提交 1fb26f41bfc37193f9b398210cf1f581384b7d26；release.json SHA-256 d5b14bec5f1aabcb65a7f3405c296724a3fcb9a093d11d9840c5fc23db92f674；发布根指纹 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 |
| 需求编号 | CL-03/04、GW-06、PRIV-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 拒绝越权并留痕；
- 旁路暴露有明确诊断；
- 声明为“仅组网可达”的服务，经所测其他接口确实不可达。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 23 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [local_lab.txt](../../打磨/regress-rc10/local/local_lab.txt) `92af7b81a6a73ac8…`<br>[local.console](../../打磨/regress-rc10/local.console) `23d05ad1a482e8a4…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 64 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [site_lab.txt](../../打磨/regress-rc10/site/site_lab.txt) `304fbf70968c5a2f…`<br>[site.console](../../打磨/regress-rc10/site.console) `dfb4fcb3d45f8d54…` |
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 118 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [web_lab.txt](../../打磨/regress-rc10/web/web_lab.txt) `2f09d388018b2f84…`<br>[web.console](../../打磨/regress-rc10/web.console) `d75110c2178c2e24…` |
| adversary（`test/integration/m3a/adversary_lab.sh`） | 通过 | 125 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [adversary_lab.txt](../../打磨/regress-rc10/adversary/adversary_lab.txt) `2d28acc0c26d695f…`<br>[adversary.console](../../打磨/regress-rc10/adversary.console) `4d48c2008bc19102…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

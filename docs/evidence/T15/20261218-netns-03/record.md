# T15 轻量与运维 · 20261218-netns-03

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T15 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-03 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.10；提交 1fb26f41bfc37193f9b398210cf1f581384b7d26；release.json SHA-256 d5b14bec5f1aabcb65a7f3405c296724a3fcb9a093d11d9840c5fc23db92f674；发布根指纹 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 |
| 需求编号 | NFR-01～06、SC-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

满足规格第 10 节的阈值，或在发布前修订并签批；提交原始数据与操作计时。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| scale（`test/integration/m3a/scale_lab.sh`） | 通过 | 6109 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [scale_lab.txt](../../打磨/regress-rc10/scale/scale_lab.txt) `606fca6f973a8973…`<br>[scale.console](../../打磨/regress-rc10/scale.console) `799ae910e77f0794…` |
| firstuse（`test/integration/m2a/firstuse_lab.sh`） | 通过 | 35 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [firstuse_lab.txt](../../打磨/regress-rc10/firstuse/firstuse_lab.txt) `a5b2183b8ef060df…`<br>[firstuse.console](../../打磨/regress-rc10/firstuse.console) `d4bc9721654b3357…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 73 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [rotate_lab.txt](../../打磨/regress-rc10/rotate/rotate_lab.txt) `b367fa2b5a1e2f1c…`<br>[rotate.console](../../打磨/regress-rc10/rotate.console) `c737a7bdcffc93fa…` |
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 51 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [restore_lab.txt](../../打磨/regress-rc10/restore/restore_lab.txt) `d7cf89d7ce7eed0c…`<br>[restore.console](../../打磨/regress-rc10/restore.console) `9d6bba1df673b931…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。
- 补充（人工）：scale 是 2026-12-18T21:24:30Z 至 23:06:19Z 跑的，业务段 60 分钟（`FLOW_MIN` 默认值），本记录在它之后生成。NFR-05 要求的 24 小时持续运行在 rc.10 上**未执行**（开发容器撑不满 24 小时，留待内网真机）；本记录的“通过”不含 24 小时。

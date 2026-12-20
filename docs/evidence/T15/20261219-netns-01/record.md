# T15 轻量与运维 · 20261219-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T15 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261219-netns-01 |
| 日期 | 2026-12-19（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.11；提交 16f1f9fb182e9cfc2db4c615a36aefec8c253b3c；release.json SHA-256 18d240567b17373aa0b8e96c61a295f6198a8df080864a6fe273217e9e9af2cb；发布根指纹 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 |
| 需求编号 | NFR-01～06、SC-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

满足规格第 10 节的阈值，或在发布前修订并签批；提交原始数据与操作计时。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| scale | 本次未运行 | — | — | — |
| firstuse（`test/integration/m2a/firstuse_lab.sh`） | 通过 | 38 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [firstuse_lab.txt](../../打磨/regress-rc11/firstuse/firstuse_lab.txt) `55341ae8c60e8bbd…`<br>[firstuse.console](../../打磨/regress-rc11/firstuse.console) `b927527c70daf957…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 78 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [rotate_lab.txt](../../打磨/regress-rc11/rotate/rotate_lab.txt) `00c9d75b5f1eb1c0…`<br>[rotate.console](../../打磨/regress-rc11/rotate.console) `6d61111ca33d7445…` |
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 54 秒 | 候选包 v1.0.0-rc.11（16f1f9fb182e），发布根 SHA256:1548f5975187108a2c6f6a7420c6c62943805d2d85457299e0b6a4ed2b651365 | [restore_lab.txt](../../打磨/regress-rc11/restore/restore_lab.txt) `5fab541224ba979a…`<br>[restore.console](../../打磨/regress-rc11/restore.console) `3fd30397fb8d5571…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：证据不足：本次没有运行 scale，其余引用的脚本全部通过。
- 真机：未执行。
- 补充（人工）：本记录生成之后，2026-12-20 在同一候选包 rc.11 上补跑了 60 分钟规模实验两遍：具名 04:36:08Z 至 06:18:24Z（`docs/evidence/打磨/scale-rc11-named/`）、通配 06:18:43Z 至 08:00:51Z（`docs/evidence/打磨/scale-rc11-wildcard/`），都通过。NFR-05 要求的 24 小时持续运行在 rc.11 上**未执行**，留待内网真机；这两遍不含 24 小时。

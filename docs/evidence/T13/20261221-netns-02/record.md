# T13 并发与回退 · 20261221-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T13 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261221-netns-02 |
| 日期 | 2026-12-21（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.13；提交 62f85fe29b59a3c511b0262aa03e306b01614735；release.json SHA-256 368b0d416e1fca3567175292e25e0f5f457674db1dfdf06e33a3076c70559857；发布根指纹 SHA256:ece45d4ea578f3dfa7bfdfcf5343a1ed8591ad0eb4a01e4223c8222999e42f37 |
| 需求编号 | GW-01、POL-03、CL-06 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 只有一个有效身份绑定，没有重复分配；
- 并发冲突明确；
- 没有版本回退，没有丢失本地拒绝。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 54 秒 | 候选包 v1.0.0-rc.13（62f85fe29b59），发布根 SHA256:ece45d4ea578f3dfa7bfdfcf5343a1ed8591ad0eb4a01e4223c8222999e42f37 | [restore_lab.txt](../../打磨/regress-rc13/restore/restore_lab.txt) `4ca025c501c780c4…`<br>[restore.console](../../打磨/regress-rc13/restore.console) `688d11ffed4bf1de…` |
| upgrade（`test/integration/m3a/upgrade_lab.sh`） | 通过 | 289 秒 | 候选包 v1.0.0-rc.13（62f85fe29b59），发布根 SHA256:ece45d4ea578f3dfa7bfdfcf5343a1ed8591ad0eb4a01e4223c8222999e42f37 | [upgrade_lab.txt](../../打磨/regress-rc13/upgrade/upgrade_lab.txt) `74308b06ef15f940…`<br>[upgrade.console](../../打磨/regress-rc13/upgrade.console) `6c3d8de08cdb492c…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

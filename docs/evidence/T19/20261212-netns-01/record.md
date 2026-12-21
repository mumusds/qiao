# T19 命名与身份 · 20261212-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T19 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261212-netns-01 |
| 日期 | 2026-12-12（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.5；提交 867fe999d2369e02e9e356806ab2d4327f87a1ed；release.json SHA-256 a5e3bd46607f01bbfc64134b1f41a80efce2c018dd4fda450f5850ad23d85b83；发布根指纹 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 |
| 需求编号 | UX-01/02、ID-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| install（`test/integration/m1a/install_lab.sh`） | 通过 | 45 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [install_lab.txt](../../M3-A/regress-rc5/install/install_lab.txt) `7ce12dfcdd38c6e9…`<br>[install.console](../../M3-A/regress-rc5/install.console) `bc80e0e0896074ac…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 54 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [site_lab.txt](../../M3-A/regress-rc5/site/site_lab.txt) `6fdda41e7cc5b0a7…`<br>[site.console](../../M3-A/regress-rc5/site.console) `94e53cfeb5cd2e77…` |
| renew（`test/integration/m2a/renew_lab.sh`） | 通过 | 236 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [renew_lab.txt](../../M3-A/regress-rc5/renew/renew_lab.txt) `7986ee80c9ad82ca…`<br>[renew.console](../../M3-A/regress-rc5/renew.console) `c97b6ae13073b261…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

# T19 命名与身份 · 20261218-netns-03

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T19 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-03 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.10；提交 1fb26f41bfc37193f9b398210cf1f581384b7d26；release.json SHA-256 d5b14bec5f1aabcb65a7f3405c296724a3fcb9a093d11d9840c5fc23db92f674；发布根指纹 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 |
| 需求编号 | UX-01/02、ID-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| install（`test/integration/m1a/install_lab.sh`） | 通过 | 27 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [install_lab.txt](../../打磨/regress-rc10/install/install_lab.txt) `cba51524695c5cd6…`<br>[install.console](../../打磨/regress-rc10/install.console) `6ecbbd0c1d9d1391…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 64 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [site_lab.txt](../../打磨/regress-rc10/site/site_lab.txt) `304fbf70968c5a2f…`<br>[site.console](../../打磨/regress-rc10/site.console) `dfb4fcb3d45f8d54…` |
| renew（`test/integration/m2a/renew_lab.sh`） | 通过 | 143 秒 | 候选包 v1.0.0-rc.10（1fb26f41bfc3），发布根 SHA256:9dd28fdcbacc3e0aec26a0a56717615251fc4544a03834d6408ea7893e494fe0 | [renew_lab.txt](../../打磨/regress-rc10/renew/renew_lab.txt) `f0161af249c45602…`<br>[renew.console](../../打磨/regress-rc10/renew.console) `f14351fa7bfbb0f5…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

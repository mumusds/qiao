# T14 管理与旁路 · 20261215-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T14 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261215-netns-01 |
| 日期 | 2026-12-15（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.7；提交 8a6cdbff02cf2389fbba6cb567c80d977a24c38f；release.json SHA-256 2c7fa2e063fc159b75c781f3d12269ce7d1c4e6fe93a50ad1124767882b37eeb；发布根指纹 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 |
| 需求编号 | CL-03/04、GW-06、PRIV-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1782 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 拒绝越权并留痕；
- 旁路暴露有明确诊断；
- 声明为“仅组网可达”的服务，经所测其他接口确实不可达。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 26 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [local_lab.txt](../../打磨/regress-rc7/local/local_lab.txt) `20f4b83fadc2573c…`<br>[local.console](../../打磨/regress-rc7/local.console) `c3ddb856fccba84b…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 70 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [site_lab.txt](../../打磨/regress-rc7/site/site_lab.txt) `a1ccd880bbf08a29…`<br>[site.console](../../打磨/regress-rc7/site.console) `9a007957dbad986c…` |
| web（`test/integration/m1d/web_lab.sh`） | 通过 | 123 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [web_lab.txt](../../打磨/regress-rc7/web/web_lab.txt) `06d41ec29ae18146…`<br>[web.console](../../打磨/regress-rc7/web.console) `cf7d706e28f42169…` |
| adversary（`test/integration/m3a/adversary_lab.sh`） | 通过 | 129 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [adversary_lab.txt](../../打磨/regress-rc7/adversary/adversary_lab.txt) `968b803e0471f82a…`<br>[adversary.console](../../打磨/regress-rc7/adversary.console) `8c4f9a321785e527…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

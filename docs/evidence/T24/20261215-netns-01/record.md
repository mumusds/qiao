# T24 操作者与恢复路径 · 20261215-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T24 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261215-netns-01 |
| 日期 | 2026-12-15（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.7；提交 8a6cdbff02cf2389fbba6cb567c80d977a24c38f；release.json SHA-256 2c7fa2e063fc159b75c781f3d12269ce7d1c4e6fe93a50ad1124767882b37eeb；发布根指纹 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 |
| 需求编号 | CL-03、WEB-04、OPS-02 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1782 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 服务端按本机 OS 凭据拒绝越权；
- 管理恢复留痕，不能借网站或邮件代签设备身份；
- 恢复不自动解除普通端点的拒绝。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 26 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [local_lab.txt](../../打磨/regress-rc7/local/local_lab.txt) `20f4b83fadc2573c…`<br>[local.console](../../打磨/regress-rc7/local.console) `c3ddb856fccba84b…` |
| tray（`test/integration/m1d/tray_lab.sh`） | 通过 | 33 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [tray_lab.txt](../../打磨/regress-rc7/tray/tray_lab.txt) `4c6a0f876d53ad47…`<br>[tray.console](../../打磨/regress-rc7/tray.console) `135f842e4bb54de1…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1761 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [failover_lab.txt](../../打磨/regress-rc7/failover/failover_lab.txt) `e027083c303ea20c…`<br>[failover.console](../../打磨/regress-rc7/failover.console) `08c4910d7271f3e4…` |
| renew（`test/integration/m2a/renew_lab.sh`） | 通过 | 142 秒 | 候选包 v1.0.0-rc.7（8a6cdbff02cf），发布根 SHA256:2c4dd813fe885f05481d95c0b3c3caad2d40cdcf6bcf04786db5d6a6b6b960c1 | [renew_lab.txt](../../打磨/regress-rc7/renew/renew_lab.txt) `9d7b701f417e3ac4…`<br>[renew.console](../../打磨/regress-rc7/renew.console) `9537abf6faa62b3a…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

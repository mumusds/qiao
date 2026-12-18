# T24 操作者与恢复路径 · 20261218-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T24 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-02 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.9；提交 ee46a254e6518d5e02a763199e45f1a5780c53dd；release.json SHA-256 28844e0ac96ebe4ee9dc212853e1f70ac591c6699499e58e2c510de369b55ecf；发布根指纹 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 |
| 需求编号 | CL-03、WEB-04、OPS-02 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 服务端按本机 OS 凭据拒绝越权；
- 管理恢复留痕，不能借网站或邮件代签设备身份；
- 恢复不自动解除普通端点的拒绝。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 23 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [local_lab.txt](../../打磨/regress-rc9-2/local/local_lab.txt) `3571264f30d2ebb6…`<br>[local.console](../../打磨/regress-rc9-2/local.console) `1a2d050b971f904a…` |
| tray（`test/integration/m1d/tray_lab.sh`） | 通过 | 33 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [tray_lab.txt](../../打磨/regress-rc9-2/tray/tray_lab.txt) `674c2a010aba48c0…`<br>[tray.console](../../打磨/regress-rc9-2/tray.console) `bde4da36f9f69e9e…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1791 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [failover_lab.txt](../../打磨/regress-rc9-2/failover/failover_lab.txt) `ec1b10572bbe3d11…`<br>[failover.console](../../打磨/regress-rc9-2/failover.console) `e66ddb2a4d464670…` |
| renew（`test/integration/m2a/renew_lab.sh`） | 通过 | 140 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [renew_lab.txt](../../打磨/regress-rc9-2/renew/renew_lab.txt) `45151496a5f75bfa…`<br>[renew.console](../../打磨/regress-rc9-2/renew.console) `70b7aa7fccf237f2…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

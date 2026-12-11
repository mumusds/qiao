# T02 单网关失陷 · 20261211-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T02 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261211-netns-01 |
| 日期 | 2026-12-11（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.3；提交 b8988041db5101c63baa44eb0edc0c4b6d7bf0f7；release.json SHA-256 35efa7e29e8d5b1fc824453e14ab4f39ef1862519644c05e4b95292450495a39；发布根指纹 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad |
| 需求编号 | ID-02、CRY-02、SC-03 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1523 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.4 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 诚实端拒绝三类对象（未签设备绑定、扩权快照、替换的发布清单）；
- 本机拒绝保留，没有新授权；
- 网关单独调用受限状态签名器，不能任意选摘要或签批扩权；
- 网关没有内层会话密钥。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| adversary（`test/integration/m3a/adversary_lab.sh`） | 通过 | 115 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [adversary_lab.txt](../../M3-A/regress/adversary/adversary_lab.txt) `43c32e3c58ac5f7e…`<br>[adversary.console](../../M3-A/regress/adversary.console) `a9c956eb7e465561…` |
| release（`test/integration/m3a/release_lab.sh`） | 通过 | 88 秒 | （输出里没有“程序：”行，见该脚本的说明） | [release_lab.txt](../../M3-A/regress/release/release_lab.txt) `8671eda4aa85debc…`<br>[release.console](../../M3-A/regress/release.console) `8671eda4aa85debc…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

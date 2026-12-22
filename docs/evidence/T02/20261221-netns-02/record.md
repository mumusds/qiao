# T02 单网关失陷 · 20261221-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T02 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261221-netns-02 |
| 日期 | 2026-12-22（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.13；提交 62f85fe29b59a3c511b0262aa03e306b01614735；release.json SHA-256 368b0d416e1fca3567175292e25e0f5f457674db1dfdf06e33a3076c70559857；发布根指纹 SHA256:ece45d4ea578f3dfa7bfdfcf5343a1ed8591ad0eb4a01e4223c8222999e42f37 |
| 需求编号 | ID-02、CRY-02、SC-03 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| adversary（`test/integration/m3a/adversary_lab.sh`） | 通过 | 131 秒 | 候选包 v1.0.0-rc.13（62f85fe29b59），发布根 SHA256:ece45d4ea578f3dfa7bfdfcf5343a1ed8591ad0eb4a01e4223c8222999e42f37 | [adversary_lab.txt](../../打磨/regress-rc13/adversary/adversary_lab.txt) `4da8b0959f476bf8…`<br>[adversary.console](../../打磨/regress-rc13/adversary.console) `8e2afb2e788d31d0…` |
| release（`test/integration/m3a/release_lab.sh`） | 通过 | 85 秒 | （输出里没有“程序：”行，见该脚本的说明） | [release_lab.txt](../../打磨/regress-rc13/release/release_lab.txt) `56d5e67636ba9e28…`<br>[release.console](../../打磨/regress-rc13/release.console) `56d5e67636ba9e28…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

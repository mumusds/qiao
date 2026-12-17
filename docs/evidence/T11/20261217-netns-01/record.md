# T11 发布与隐私 · 20261217-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T11 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261217-netns-01 |
| 日期 | 2026-12-17（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.8；提交 c21f03f73364e3b17a202c2e4e1f9bcf9fe2c90b；release.json SHA-256 6f44fdced801b370af17be01948a938f2c6ca960843fe715f80f2c4a32a3956e；发布根指纹 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad |
| 需求编号 | PRIV-01、SC-01～04 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2771 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 可重验产物关联；
- 异常包不安装；
- 没有未说明的第三方请求；
- 管理员网页登录没有外部静态资源。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| release（`test/integration/m3a/release_lab.sh`） | 通过 | 104 秒 | （输出里没有“程序：”行，见该脚本的说明） | [release_lab.txt](../../打磨/regress-rc8-2/release/release_lab.txt) `44bbcaf7181bdf39…`<br>[release.console](../../打磨/regress-rc8-2/release.console) `44bbcaf7181bdf39…` |
| egress（`test/integration/m3a/egress_lab.sh`） | 通过 | 323 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [egress_lab.txt](../../打磨/regress-rc8-2/egress/egress_lab.txt) `abfeb2008c1a1e5a…`<br>[egress.console](../../打磨/regress-rc8-2/egress.console) `92379d74d54e95f9…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

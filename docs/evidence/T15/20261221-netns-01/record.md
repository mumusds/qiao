# T15 轻量与运维 · 20261221-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T15 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261221-netns-01 |
| 日期 | 2026-12-21（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.12；提交 b6b8aaaf7bcd2b570d4117010c5aa13f71ec757c；release.json SHA-256 5d4eac323985c52dd97115658376502f2dc9721c57e4a5f0a40c737cd2f8354b；发布根指纹 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc |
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
| firstuse（`test/integration/m2a/firstuse_lab.sh`） | 通过 | 39 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [firstuse_lab.txt](../../打磨/regress-rc12/firstuse/firstuse_lab.txt) `23630a019438f068…`<br>[firstuse.console](../../打磨/regress-rc12/firstuse.console) `690863648d8f7f09…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 82 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [rotate_lab.txt](../../打磨/regress-rc12/rotate/rotate_lab.txt) `15fa96d670a41612…`<br>[rotate.console](../../打磨/regress-rc12/rotate.console) `66f4b29d78e06607…` |
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 51 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [restore_lab.txt](../../打磨/regress-rc12/restore/restore_lab.txt) `a228c99fcdd71670…`<br>[restore.console](../../打磨/regress-rc12/restore.console) `52251b19a213d900…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：证据不足：本次没有运行 scale，其余引用的脚本全部通过。
- 真机：未执行。
- 补充（人工）：本记录生成之后，同日在同一候选包 rc.12 上补跑了 60 分钟规模实验两遍：具名 19:25:27Z 至 21:07:57Z（`docs/evidence/打磨/scale-rc12-named/`）、通配 21:09:57Z 至 22:52:33Z（`docs/evidence/打磨/scale-rc12-wildcard/`），都通过。NFR-05 要求的 24 小时持续运行在 rc.12 上**未执行**，留待内网真机；这两遍不含 24 小时。

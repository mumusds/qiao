# T03 路径等价 · 20261214-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T03 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261214-netns-01 |
| 日期 | 2026-12-14（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.5；提交 3d0ef802ec7406fea00feef6359b390f0164aebe；release.json SHA-256 985e969f53cde20b38e337c1eda120158a807746e6245fafe12c098fbddd43d1；发布根指纹 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 |
| 需求编号 | CRY-01、GW-02、AUD-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 两端身份相同，ACL 一致；
- 中继路径只能观察到外层信息；
- 审计组件主动接收的端点报告另查 T09。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| relay_ciphertext（`test/integration/m0a/relay_ciphertext.sh`） | 通过 | 60 秒 | （输出里没有“程序：”行，见该脚本的说明） | [result.txt](../../打磨/regress-rc5/relay_ciphertext/result.txt) `f1e3d063304eb977…`<br>[relay_ciphertext.console](../../打磨/regress-rc5/relay_ciphertext.console) `871654d7de947c78…` |
| paths（`test/integration/m1b/paths_lab.sh`） | 通过 | 150 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [paths_lab.txt](../../打磨/regress-rc5/paths/paths_lab.txt) `5565c0a1d1e10027…`<br>[paths.console](../../打磨/regress-rc5/paths.console) `7615e260cf9105a5…` |
| secrecy（`test/integration/m2b/secrecy_lab.sh`） | 通过 | 76 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [secrecy_lab.txt](../../打磨/regress-rc5/secrecy/secrecy_lab.txt) `42293542a99bf7da…`<br>[secrecy.console](../../打磨/regress-rc5/secrecy.console) `305486a3b07f4521…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

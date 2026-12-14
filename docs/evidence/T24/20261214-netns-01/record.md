# T24 操作者与恢复路径 · 20261214-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T24 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261214-netns-01 |
| 日期 | 2026-12-14（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.5；提交 3d0ef802ec7406fea00feef6359b390f0164aebe；release.json SHA-256 985e969f53cde20b38e337c1eda120158a807746e6245fafe12c098fbddd43d1；发布根指纹 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 |
| 需求编号 | CL-03、WEB-04、OPS-02 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 服务端按本机 OS 凭据拒绝越权；
- 管理恢复留痕，不能借网站或邮件代签设备身份；
- 恢复不自动解除普通端点的拒绝。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 24 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [local_lab.txt](../../打磨/regress-rc5/local/local_lab.txt) `c9a4f014a3a5e5ab…`<br>[local.console](../../打磨/regress-rc5/local.console) `d99e71d5e009b2bf…` |
| tray（`test/integration/m1d/tray_lab.sh`） | 通过 | 33 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [tray_lab.txt](../../打磨/regress-rc5/tray/tray_lab.txt) `f80b4d66d080e290…`<br>[tray.console](../../打磨/regress-rc5/tray.console) `d028a348aa47561a…` |
| failover（`test/integration/m2b/failover_lab.sh`） | 通过 | 1792 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [failover_lab.txt](../../打磨/regress-rc5/failover/failover_lab.txt) `dd03f7eb6ad39eaf…`<br>[failover.console](../../打磨/regress-rc5/failover.console) `4c052f5d889c25a7…` |
| renew（`test/integration/m2a/renew_lab.sh`） | 通过 | 144 秒 | 候选包 v1.0.0-rc.5（3d0ef802ec74），发布根 SHA256:728c2c5c981ac3f9b6f0ce29adf67b78b24ebd6677d48e1b5ca507fb75767658 | [renew_lab.txt](../../打磨/regress-rc5/renew/renew_lab.txt) `70aeeacae137b13d…`<br>[renew.console](../../打磨/regress-rc5/renew.console) `d088d8d44e356115…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

# T29 自定义网段与分流 · 20261221-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T29 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261221-netns-01 |
| 日期 | 2026-12-21（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.12；提交 b6b8aaaf7bcd2b570d4117010c5aa13f71ec757c；release.json SHA-256 5d4eac323985c52dd97115658376502f2dc9721c57e4a5f0a40c737cd2f8354b；发布根指纹 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc |
| 需求编号 | GW-01、CL-02/04、OPS-05、NFR-06 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 合法网段按池分配唯一虚拟 IP；
- 预检指出冲突的接口与前缀，拒绝冲突路由，已登记的服务没有明文回落；
- 普通目的走原有路径，应用不需要名单；
- 重装保持原网段，有活跃设备时禁止直接改网段。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| install（`test/integration/m1a/install_lab.sh`） | 通过 | 32 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [install_lab.txt](../../打磨/regress-rc12/install/install_lab.txt) `9112e8b99da14ca0…`<br>[install.console](../../打磨/regress-rc12/install.console) `6d5288380d414b01…` |
| underlay（`test/integration/m2b/underlay_lab.sh`） | 通过 | 701 秒 | 候选包 v1.0.0-rc.12（b6b8aaaf7bcd），发布根 SHA256:5bc816979e4ea462862e4a66f0e3894a4917c70a4676abbad5855426a42a93fc | [underlay_lab.txt](../../打磨/regress-rc12/underlay/underlay_lab.txt) `c795cb06937025f4…`<br>[underlay.console](../../打磨/regress-rc12/underlay.console) `2219d843f2636eb4…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

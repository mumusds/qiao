# T30 状态证明与授权世代 · 20261217-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T30 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261217-netns-01 |
| 日期 | 2026-12-17（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.8；提交 c21f03f73364e3b17a202c2e4e1f9bcf9fe2c90b；release.json SHA-256 6f44fdced801b370af17be01948a938f2c6ca960843fe715f80f2c4a32a3956e；发布根指纹 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad |
| 需求编号 | POL-03/05/07、ID-02 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2771 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 只有匹配正确范围、内容、水位与截止的整组状态可用；
- 控制通路能打破冷启动依赖，业务仍需端点同意；
- 无关修改不重复打扰，重建的授权依据不能复用旧同意。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| grants（`test/integration/m1c/grants_lab.sh`） | 通过 | 292 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [grants_lab.txt](../../打磨/regress-rc8-2/grants/grants_lab.txt) `42df1c5766588d00…`<br>[grants.console](../../打磨/regress-rc8-2/grants.console) `8cd998e77862c038…` |
| adversary（`test/integration/m3a/adversary_lab.sh`） | 未通过（退出码 1） | 133 秒 | 候选包 v1.0.0-rc.8（c21f03f73364），发布根 SHA256:fa5391ef5a6c354ecdf0e3653c5f415d1d6ecc987f144108a6dccedb05b9a4ad | [adversary_lab.txt](../../打磨/regress-rc8-2/adversary/adversary_lab.txt) `bfddf96e303e2314…`<br>[adversary.console](../../打磨/regress-rc8-2/adversary.console) `72790e7e8b5ea4d5…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：失败：adversary 未通过。
- 真机：未执行。
- 补充（人工）：未通过的是 adversary 第 5 步“假中继”的路径采样：A 记下警告后 36 毫秒，A 到真 C 的旧直连才拆掉，第一次采样读到了 direct（[节选](../../打磨/adversary-rc8-rerun/失败那次-a-qiaod-节选.log)）；经 B 的中继是 0 次。是实验脚本的采样时序，脚本已改为先等旧直连拆掉（等不到算未通过）再采样，同一候选包重跑 3 遍通过（[adversary-rc8-rerun](../../打磨/adversary-rc8-rerun/)）。本记录的结论仍按这一遍回归记为失败；见[打磨轮交接记录](../../打磨/README.md)第 10 节。

# T15 轻量与运维 · 20261214-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T15 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261214-netns-02 |
| 日期 | 2026-12-14（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.6；提交 b0cffece5c90d0210bf953dce9e369b54c0ecfea；release.json SHA-256 1e5be969458bb2ca0d64dd48281c7b842d3c44aebe894424a2f3f300880424c6；发布根指纹 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d |
| 需求编号 | NFR-01～06、SC-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5；；规模实验（scale，2026-12-15）在开发容器重启之后跑，主机不同：；内核 Linux 6.18.44-fc-v1782 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

满足规格第 10 节的阈值，或在发布前修订并签批；提交原始数据与操作计时。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| scale（`test/integration/m3a/scale_lab.sh`） | 通过 | 6142 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [scale_lab.txt](../../打磨/regress-rc6/scale/scale_lab.txt) `322b5c59547e89c2…`<br>[scale.console](../../打磨/regress-rc6/scale.console) `717a7b5b34f1fc85…` |
| firstuse（`test/integration/m2a/firstuse_lab.sh`） | 通过 | 38 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [firstuse_lab.txt](../../打磨/regress-rc6/firstuse/firstuse_lab.txt) `896271734ec11a35…`<br>[firstuse.console](../../打磨/regress-rc6/firstuse.console) `849b746495f1813d…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 78 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [rotate_lab.txt](../../打磨/regress-rc6/rotate/rotate_lab.txt) `326a2b6d32e0f8c4…`<br>[rotate.console](../../打磨/regress-rc6/rotate.console) `0802d896713cab08…` |
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 53 秒 | 候选包 v1.0.0-rc.6（b0cffece5c90），发布根 SHA256:bc8e929d424bfc9a554aa43c5045f8a5ca147fb95f599c351f25e4931836d81d | [restore_lab.txt](../../打磨/regress-rc6/restore/restore_lab.txt) `b91029269e6475be…`<br>[restore.console](../../打磨/regress-rc6/restore.console) `defe0359ca696bf4…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 补充（人工）：scale 这一遍是 2026-12-15T05:49:17Z 至 07:31:39Z 补跑的，业务段 60 分钟（`FLOW_MIN` 默认值），在开发容器重启后的另一台主机上。NFR-05 要求的 24 小时持续运行在 rc.6 上**未执行**（跑到第 320 分钟时容器被回收，见[打磨轮交接记录](../../打磨/README.md)第 7 节）；本记录的“通过”不含 24 小时。
- 真机：未执行。

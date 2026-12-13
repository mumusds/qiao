# T15 轻量与运维 · 20261211-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 T15 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261211-netns-02 |
| 日期 | 2026-12-11（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.4；提交 8d705a68875daa2bba537b1d1a5b77926d3065b8；release.json SHA-256 88927d3d36893a297cfc820484c7b3e7951a800bef014ffc21ddec41979f347f；发布根指纹 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b |
| 需求编号 | NFR-01～06、SC-05 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1523 x86_64（relay_ciphertext 至 underlay 共 27 个脚本）；开发容器中途重启，之后 Linux 6.18.44-fc-v1607 x86_64（adversary、propagate、release、upgrade、egress，以及 24 小时持续运行 scale）；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值；只有 scale 设了 `FLOW_MIN=1440`（业务 24 小时，2026-12-12T04:20:59Z 至 2026-12-13T05:02:55Z），脚本因此把授权时长设为 permanent（见 scale_lab.txt 开头的“参数”一行）。这一格是生成后手工改的 |
| 复核人 | （待填） |

## 预期

满足规格第 10 节的阈值，或在发布前修订并签批；提交原始数据与操作计时。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| scale（`test/integration/m3a/scale_lab.sh`） | 通过 | 88916 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [scale_lab.txt](../../M3-A/regress-rc4/scale/scale_lab.txt) `da1828e58a015a80…`<br>[scale.console](../../M3-A/regress-rc4/scale.console) `315d2fa74ea5d0fe…` |
| firstuse（`test/integration/m2a/firstuse_lab.sh`） | 通过 | 36 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [firstuse_lab.txt](../../M3-A/regress-rc4/firstuse/firstuse_lab.txt) `a29f8f97d4a58ac3…`<br>[firstuse.console](../../M3-A/regress-rc4/firstuse.console) `1ba8ef7844e97abe…` |
| rotate（`test/integration/m2a/rotate_lab.sh`） | 通过 | 81 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [rotate_lab.txt](../../M3-A/regress-rc4/rotate/rotate_lab.txt) `29fd485fa5d5523a…`<br>[rotate.console](../../M3-A/regress-rc4/rotate.console) `4bb4255d1dab9246…` |
| restore（`test/integration/m2a/restore_lab.sh`） | 通过 | 50 秒 | 候选包 v1.0.0-rc.4（8d705a68875d），发布根 SHA256:2b87648894c4e9b513fa4b0452ca8af0012de1e2cbf912b8256f8a1e92c8b26b | [restore_lab.txt](../../M3-A/regress-rc4/restore/restore_lab.txt) `5799b0d3612363f8…`<br>[restore.console](../../M3-A/regress-rc4/restore.console) `9991a995d089398e…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

原始样本（dev/08 第 4 节；手工补记）：scale 的各端进程资源采样与每次巡检的 JSON 不入库，留在运行回归的开发容器的临时目录，会话结束后不保留。

| 文件 | SHA-256 |
|---|---|
| procstat.csv（21,772,177 字节） | `05a932ecb89dec179d5d329491bc1699ea09c77ab92e5b9ea60ea81f21b0ed19` |
| survey-flows.jsonl（1,074,210 字节） | `7c4279800d900f818b6d1c0fc860453d6a2edca5e65902447a9291a5550e1f1a` |

同样记在 [scale/raw-sha256.txt](../../M3-A/regress-rc4/scale/raw-sha256.txt)。由它们算出的摘要（flows-report.txt、idle-report.txt、log-volume.txt）已入库。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：通过。
- 本次结论：通过（模拟环境）：本次引用的脚本全部通过。
- 真机：未执行。

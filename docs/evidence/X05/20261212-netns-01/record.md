# X05 策略可见性与模拟判定 · 20261212-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 X05 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261212-netns-01 |
| 日期 | 2026-12-12（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.5；提交 867fe999d2369e02e9e356806ab2d4327f87a1ed；release.json SHA-256 a5e3bd46607f01bbfc64134b1f41a80efce2c018dd4fda450f5850ad23d85b83；发布根指纹 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 |
| 需求编号 | POL-06、POL-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1607 x86_64；CPU Intel(R) Xeon(R) Processor，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
| 输入 | 下表各脚本，参数为默认值 |
| 复核人 | （待填） |

## 预期

- 只返回影响本机的规则与生效理由；
- 模拟结果标明时间、版本、对端状态未知项，且与真实判定一致；
- 无关关系不可见；
- 脱敏视图不泄露拓扑。

## 实际与证据

| 脚本 | 结果 | 耗时 | 程序 | 输出（SHA-256 前 16 位） |
|---|---|---|---|---|
| grants（`test/integration/m1c/grants_lab.sh`） | 通过 | 276 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [grants_lab.txt](../../M3-A/regress-rc5/grants/grants_lab.txt) `e15bbf0e05e1d484…`<br>[grants.console](../../M3-A/regress-rc5/grants.console) `12189afeda0abc41…` |
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 21 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [local_lab.txt](../../M3-A/regress-rc5/local/local_lab.txt) `fa4f1b412b8f4723…`<br>[local.console](../../M3-A/regress-rc5/local.console) `f34ea91c656cd6bf…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 54 秒 | 候选包 v1.0.0-rc.5（867fe999d236），发布根 SHA256:7cece75ac3a8da278475b602ab1b80c2d624f8845e3c84992281a3e23a6e42a0 | [site_lab.txt](../../M3-A/regress-rc5/site/site_lab.txt) `6fdda41e7cc5b0a7…`<br>[site.console](../../M3-A/regress-rc5/site.console) `94e53cfeb5cd2e77…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：端点只收到自己的视图（第六批），模拟判定的标注与生效策略摘要已补（第七批）。剩下“只读脱敏权限查看全网策略”这一步：产品不向普通设备展示全网策略，记为未执行（产品不提供），是否适用由负责人认定。
- 真机：未执行。

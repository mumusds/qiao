# X05 策略可见性与模拟判定 · 20261211-netns-01

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 X05 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261211-netns-01 |
| 日期 | 2026-12-11（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.3；提交 b8988041db5101c63baa44eb0edc0c4b6d7bf0f7；release.json SHA-256 35efa7e29e8d5b1fc824453e14ab4f39ef1862519644c05e4b95292450495a39；发布根指纹 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad |
| 需求编号 | POL-06、POL-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v1523 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.4 |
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
| grants（`test/integration/m1c/grants_lab.sh`） | 通过 | 295 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [grants_lab.txt](../../M3-A/regress/grants/grants_lab.txt) `09de404ee29e319c…`<br>[grants.console](../../M3-A/regress/grants.console) `e3069814e573bada…` |
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 25 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [local_lab.txt](../../M3-A/regress/local/local_lab.txt) `893c66d5efec5f0b…`<br>[local.console](../../M3-A/regress/local.console) `583b8ba3add426ee…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 63 秒 | 候选包 v1.0.0-rc.3（b8988041db51），发布根 SHA256:d72c0a11cd3e5f030acb977667dcaeb66b40efed7b8d601ddbe8bab573880dad | [site_lab.txt](../../M3-A/regress/site/site_lab.txt) `5cb96c7fc487ffe9…`<br>[site.console](../../M3-A/regress/site.console) `407e44b9dc467c4f…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：端点只收到自己的视图（第六批），模拟判定的标注与生效策略摘要已补（第七批）。剩下“只读脱敏权限查看全网策略”这一步：产品不向普通设备展示全网策略，记为未执行（产品不提供），是否适用由负责人认定。
- 真机：未执行。

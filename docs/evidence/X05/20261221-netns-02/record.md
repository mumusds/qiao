# X05 策略可见性与模拟判定 · 20261221-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 X05 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261221-netns-02 |
| 日期 | 2026-12-21（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.13；提交 62f85fe29b59a3c511b0262aa03e306b01614735；release.json SHA-256 368b0d416e1fca3567175292e25e0f5f457674db1dfdf06e33a3076c70559857；发布根指纹 SHA256:ece45d4ea578f3dfa7bfdfcf5343a1ed8591ad0eb4a01e4223c8222999e42f37 |
| 需求编号 | POL-06、POL-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v3140 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.10GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| grants（`test/integration/m1c/grants_lab.sh`） | 通过 | 292 秒 | 候选包 v1.0.0-rc.13（62f85fe29b59），发布根 SHA256:ece45d4ea578f3dfa7bfdfcf5343a1ed8591ad0eb4a01e4223c8222999e42f37 | [grants_lab.txt](../../打磨/regress-rc13/grants/grants_lab.txt) `04c809c0eaff9317…`<br>[grants.console](../../打磨/regress-rc13/grants.console) `60593ef6167193f9…` |
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 27 秒 | 候选包 v1.0.0-rc.13（62f85fe29b59），发布根 SHA256:ece45d4ea578f3dfa7bfdfcf5343a1ed8591ad0eb4a01e4223c8222999e42f37 | [local_lab.txt](../../打磨/regress-rc13/local/local_lab.txt) `0859489ab5983de9…`<br>[local.console](../../打磨/regress-rc13/local.console) `01bd2ae97f5c55a7…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 73 秒 | 候选包 v1.0.0-rc.13（62f85fe29b59），发布根 SHA256:ece45d4ea578f3dfa7bfdfcf5343a1ed8591ad0eb4a01e4223c8222999e42f37 | [site_lab.txt](../../打磨/regress-rc13/site/site_lab.txt) `2949f143d1759df8…`<br>[site.console](../../打磨/regress-rc13/site.console) `1bdb1cb11b0b64b1…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：端点只收到自己的视图（第六批），模拟判定的标注与生效策略摘要已补（第七批）。剩下“只读脱敏权限查看全网策略”这一步：产品不向普通设备展示全网策略，记为未执行（产品不提供），是否适用由负责人认定。site 第 4 步在 rc.8 第一遍回归里未通过一次，情况同 T23 一行。
- 真机：未执行。

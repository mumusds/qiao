# X05 策略可见性与模拟判定 · 20261218-netns-02

实验网（netns）全量回归的运行记录，由 `scripts/release/records.sh` 按 [dev/16](../../../dev/16-内网真机验收手册.md) 的 X05 一节生成。真机部分不在这里，见 dev/16。

| 字段 | 内容 |
|---|---|
| 运行编号 | 20261218-netns-02 |
| 日期 | 2026-12-18（UTC） |
| 执行人 | 开发轮次（自动运行） |
| 候选包 / 提交 | 版本 v1.0.0-rc.9；提交 ee46a254e6518d5e02a763199e45f1a5780c53dd；release.json SHA-256 28844e0ac96ebe4ee9dc212853e1f70ac591c6699499e58e2c510de369b55ecf；发布根指纹 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 |
| 需求编号 | POL-06、POL-01 |
| 拓扑与环境 | netns 实验网：G、S、A、B、C 五个命名空间接在同一网桥上（各脚本另有的拓扑见其开头的说明）；内核 Linux 6.18.44-fc-v2836 x86_64；CPU Intel(R) Xeon(R) Processor @ 2.30GHz，逻辑核数 4；内存 15.7 GiB；Go go1.27.5 |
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
| grants（`test/integration/m1c/grants_lab.sh`） | 通过 | 283 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [grants_lab.txt](../../打磨/regress-rc9-2/grants/grants_lab.txt) `eef4017e6c9e12fb…`<br>[grants.console](../../打磨/regress-rc9-2/grants.console) `6bf71a94ee8cdd2d…` |
| local（`test/integration/m1d/local_lab.sh`） | 通过 | 23 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [local_lab.txt](../../打磨/regress-rc9-2/local/local_lab.txt) `3571264f30d2ebb6…`<br>[local.console](../../打磨/regress-rc9-2/local.console) `1a2d050b971f904a…` |
| site（`test/integration/m1d/site_lab.sh`） | 通过 | 65 秒 | 候选包 v1.0.0-rc.9（ee46a254e651），发布根 SHA256:c75baf24d2b3e85d329109868bc01ea769aba372806089af8aa2a77ebfe32938 | [site_lab.txt](../../打磨/regress-rc9-2/site/site_lab.txt) `8d9b5a302795e6d8…`<br>[site.console](../../打磨/regress-rc9-2/site.console) `d8f6942f6d32a29e…` |

各脚本逐步的通过与未通过见其输出。完整 SHA-256 用 `sha256sum` 对照。

## 差异与结论

- 与真机的差异：见 dev/16 该项的“与真机的差异”。
- 用例总账里模拟环境的结论：证据不足。
- 本次结论：证据不足：本次引用的脚本全部通过，但模拟环境做不全这一项。缺口（用例总账）：端点只收到自己的视图（第六批），模拟判定的标注与生效策略摘要已补（第七批）。剩下“只读脱敏权限查看全网策略”这一步：产品不向普通设备展示全网策略，记为未执行（产品不提供），是否适用由负责人认定。site 第 4 步在 rc.8 第一遍回归里未通过一次，情况同 T23 一行。
- 真机：未执行。

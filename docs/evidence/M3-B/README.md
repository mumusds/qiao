# M3-B 交接记录：凭动态码批准访问申请

- 日期：2026-12-21
- 依据：负责人决定（[补充与勘误](../../spec/补充与勘误.md) D4）、[ADR 0029](../../adr/0029-凭动态码批准访问申请.md)
- 本功能**偏离规格** POL-01（L265）与 OPS-04：启用的设备上，“有权操作者在本机决定”可由“申请方出示本机种子算出的当前动态码”替代。默认关闭。

## 做了什么

| 部分 | 位置 |
|---|---|
| TOTP 算法移到共享包（网站登录与端点共用同一份；网关包里只留沿用的名字） | `internal/totp`、`internal/gateway/auth/totp.go` |
| 验码、批准、防重放、输错计数与锁定；入口行记批准方式（库模式第 7 版：`inbound.via`） | `internal/grants/otp.go`、`book.go`（`approveTx`） |
| 种子的落盘用途与文件名 | `internal/keystore/secret.go`（`PurposeEndpointOTP`、`OTPFileName`） |
| `qiaod`：启动时读种子；收“申请 + 动态码”；来源端把码随申请送一次；六个 `--otp-*` 参数 | `cmd/qiaod/main.go`、`loop.go`（`onRequestOTP`、`kickSend`、`otpRefused`）、`local.go`（`doOp`） |
| 启用、换绑、停用；安装时 `--otp`；向导一问；终端二维码 | `cmd/qiao-install/otp.go`、`main.go`、`wizard.go` |
| 来源端输入：`qiaoctl request --otp`（隐藏输入）/ `--otp-file` | `cmd/qiaoctl/grants.go` |
| 托盘申请窗的“对方的动态码”；三种新事件的名称 | `desktop/qiao_tray/window.py`、`model.py` |
| 本机接口：`Op.otp`、`Row.via`、事件 `otp_approved / otp_locked / otp_refused` | `internal/ipc/types.go`、`api/openapi/local-v1.yaml` |
| 实验网脚本；`totpgen` 改用共享包并接受 otpauth 地址 | `test/integration/m3b/otp_lab.sh`、`test/tools/totpgen` |

没有改：握手、密钥派生、重放规则、签名对象与 CDDL、`third_party/nebula`、`internal/tunnel`、`internal/hostnet`、网关的远端接口（`api/openapi/v1.yaml`）。没有新增依赖；`rsc.io/qr` 现在也链接进 `qiao-install`。

## 怎么用

```
# 在 B 上（root）：生成种子，终端显示一次二维码与手填种子；之后重启 qiaod
qiao-install otp enroll [--unlock-file 文件]
# 在 A 上：申请时隐藏输入 B 的当前六位码；通过后几秒内即可访问
qiaoctl request --to B --port 22 --otp
# 用完主动断开：B 随即去掉这条规则；不断开就一直保持
qiaoctl request --cancel 申请编号
# 换绑 / 停用（之后重启 qiaod）
qiao-install otp enroll --replace
qiao-install otp disable
```

## 与方案的出入

- 方案写的是“把码放在申请消息的信封里”。实现为对端控制端口上的一种新消息（种类 4：6 个数字接申请原文），没有改原有帧格式。不认识它的旧版本会要求重送，重送时码已丢掉，退回人工批准。
- “未凭动态码通过”的应答用应答帧里已有的种类字节表示（种类 5，不带对象），没有新增应答状态：旧版本的发送端只认 0～2 三种状态。
- 启用、换绑、停用要重启 `qiaod` 才生效（`qiaod` 只在启动时持有解锁秘密）。
- 审计事件没有可用字段记批准方式（各列固定，种类有白名单），所以方式只记在本机的入口行与本机事件里；上传网关的审计批次里，凭动态码的批准与人工批准同为 `grant.approved`，区分不出来。要在中央区分须改审计对象，没有做。

## 已从源码核实

- 验码之前先过的判定：对端在已验证的成员里、签名与修订（`handleRequest`）、同一对端同一修订且原文逐字节相同、待处理且未过待处理截止、`judgeCentral`（本机与对端身份有效期、未被撤销、状态证明有效、中央规则与授权世代一致）、审计队列有余量、未在锁定期（`approveByOTP`）。
- 验码通过后调用的是 `approveTx`，与 `Approve` 同一段代码；回执仍由 `recompute` 在闸门读回放行之后经 `MarkApplied` 签发。
- 已用时间步水位（`meta.otp_step`）与批准在同一个事务里写；输错计数与锁定（`meta.otp_fail:*`、`otp_lock:*`、`otp_total`、`otp_win`、`otp_lock`）在事务里写并提交。
- 码不进 `AccessRequest`、不进 `outbox`；`ipc.Server` 的操作日志只记种类、编号与是否成功（`internal/ipc/server.go`）。
- 本机接口上没有新增批准操作。

## 已运行验证

单元测试（`make all`、`make race` 均通过）：

- `internal/grants/otp_test.go`：正确的码批准并走完回执，来源端取消后目的端不再放行；未启用、错码、格式不对、全部端口、状态证明过期、签名者与连接对端不符、旧修订都不批准；证明过期时不消耗时间步；中央上限与 `MaxSeconds` 生效；同一步的码不能再用且重启后仍不能；对端锁定、整机锁定、锁定不影响别的对端与人工批准、重启不解除；库里各表没有码与种子。
- `internal/totp`：RFC 6238 附录 B 向量、偏差、重放。
- `cmd/qiao-install`：向导新增的一问（`TestClientThreeWays`）、二维码的行列与静区（`TestPrintQR`）。
- `desktop/qiao_tray/tests`：`request_op` 的动态码校验。

netns 实验网（五节点，当前源码编译；[lab/otp_lab.txt](lab/otp_lab.txt)，34 项通过、0 项未通过）：

- B 启用（`--seed-out`）、权限 0600、落盘为密文、重启前不生效、重启后生效；
- A 带正确的码申请：约 0.5 秒内 `qiaoctl` 返回 0，A 已验回执、B 入口行 `via=otp` 且已生效，A 能连上 B 的 tcp/9000；
- A 取消后 B 的入口行为已取消，A 连不上；
- 错码：`qiaoctl` 退出码 1，B 上待处理，随后人工批准成功（`via=operator`）；
- 同一步的码用于另一台设备的申请不批准，且不触发锁定；
- 连续输错 3 次（`--otp-peer-fails 3`）锁定 C，C 带正确的码不批准，B 重启后仍锁定，A 不受影响，人工批准 C 的申请成功；
- 用过的 8 个码与种子不在 `qiaod`、网关、签名器的日志，本机接口的状态与事件，三台设备的本机库里；
- 停用并重启后带码申请只是待处理。

`make docs-check`、`make upstream-check` 通过。

## 尚待验证（待内网真机验证）

- 用真实手机认证器扫终端二维码、手填种子，并核对算出的码能通过。实验网用 `test/tools/totpgen` 代替认证器，二维码只核对了行列数与静区，没有用扫码器解码。浅色背景的终端上二维码是反色的，能否扫出取决于认证器。
- 托盘申请窗的动态码输入框：只测了 `model.request_op` 的校验，没有在真实桌面上操作，也没有跑 `make tray-gui-test`。
- `qiao-install otp enroll` 在真实终端上的显示（实验网不是终端，走的是 `--seed-out`）；交互向导里启用后紧接着显示二维码的完整过程。
- 真机时钟偏差超过一步时的表现（预期：验不过，只能人工批准）。
- `qiaoctl request --otp` 的隐藏输入（实验网用 `--otp-file`）。
- 新旧版本混用（旧版本目的端收到带码申请）：按代码推断会退回人工批准，没有用旧版本二进制实测。
- 整机锁定（`--otp-total-fails`）只有单元测试，实验网没有覆盖；`--otp-max-duration`、`--otp-skew 0` 同样只有单元测试或没有单独测试。

## 遗留

- 中央审计批次里区分不出凭动态码的批准（见“与方案的出入”）。
- 换绑或停用不会撤回此前凭动态码批准的访问，须在 B 上逐条撤回。
- 运维手册（`docs/dev/14`）与真机验收手册没有加这一项。

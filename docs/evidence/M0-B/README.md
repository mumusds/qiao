# M0-B 身份与控制：交接记录

- 日期：2026-12-08
- 环境：开发容器（Ubuntu 24.04，Go 1.27.4），全部为单元测试与模糊测试；本卡没有 netns 或真机运行项
- 结论：通过条件中可在模拟环境验证的部分已满足；需要完整入网流程或真机的部分如实列在第 4 节

## 1. 交付物

| 路径 | 内容 |
|---|---|
| `internal/core` | 消息类型与用途、COSE_Sign1 信封的签名与验证、对象定义、入网申请持有证明 |
| `internal/keystore` | 按用途分钥的签名密钥、加密密钥文件、受限文件读取 |
| `internal/tunnel/nebcert` | 隧道根证书与设备证书签发、证书合规检查 |
| `internal/identity` | 签发登记簿：地址唯一、标识与公钥不重用、续签规则 |
| `internal/freshness` | 端点侧状态证明校验器、签名器 |
| `api/schema/objects.cddl` | 对象模式 |
| [`docs/dev/11`](../../dev/11-签名对象与密钥.md) | 谁签什么、谁验、入网流程、冷启动 |
| ADR [0004](../../adr/0004-控制对象编码-CBOR-COSE.md) | 回写结论：已采纳 |

## 2. 已运行验证

测试输出见 [`unit-tests.txt`](unit-tests.txt)（带竞争检测，全部通过，0 失败）与 [`fuzz.txt`](fuzz.txt)。

| 通过条件 / 用例 | 测试 | 结果 |
|---|---|---|
| 新机不能靠网关自举信任（T01、发布阻断项“网关能单独引入受信设备”） | `TestVerifyRejections/未知密钥`：不在本机受信集合里的密钥签的设备绑定被拒；`TestVerifyRejectsWrongPurposeKey`：受信但用途不符的密钥同样被拒 | 通过 |
| 签发、策略、状态三种角色分开（ID-02、T02） | `TestVerifyRejectsWrongPurposeKey`（5 种其他用途逐一尝试）、`TestKeyIDBindsPurpose`、`TestProofFieldChecks` 末段 | 通过 |
| 签名端不能替网关对任意摘要签署（POL-07） | `TestAuthorityOnlySignsVerifiedCommittedState`：未提交不能签发；未受信密钥的策略、版本不匹配、回退、断链都不能提交；`Authority` 没有接受摘要的方法 | 通过 |
| 证明与内容整组匹配（T30、发布阻断项“可用新证明激活旧权限”） | `TestBundleCombinationsExhaustive`：32 种组合，3 种接受、29 种拒绝；`TestNewProofCannotActivateOldPolicy` | 通过 |
| 撤销不能被无限延长（T07、T22 的证明到期部分） | `TestAcceptAndExpire`：到期时刻起拒绝；`TestProofFieldChecks`：超过上限的有效期被拒，签名器把请求的 24 小时压到 15 分钟 | 通过 |
| 同版本不同内容须隔离 | `TestEquivocationQuarantines`，隔离标志随高水位保留到重启后 | 通过 |
| 同一地址并发确认只成功一个（T04、T13） | `TestConcurrentActivationSameIP`：64 个并发 × 20 轮，每轮恰 1 个成功 | 通过 |
| 替换设备不继承旧身份（T13） | `TestReplaceDoesNotResurrectOldIdentity` | 通过 |
| 证书只签单地址、无不安全网络（M0-A 差距 G3 的签发侧） | `TestIssueRejections`（9 种）、`TestConformsRejectsOutOfProfileCerts`；签出的证书通过上游 CA 池校验 | 通过 |
| 只复制密钥文件不可用（T15 的密钥部分） | `TestCopiedFileUselessWithoutSecret`、`TestOpenRejectsTampering`（逐字节翻转）、`TestSaveLoadAndPermissions` | 通过 |
| 入网申请的持有证明（ID-01） | `TestVerifyEnrollment` | 通过 |
| 编码规则：重复键、未知字段、非规范编码、未受保护头、尾部数据、超限 | `TestVerifyRejections` 各子项，含逐字节翻转 | 通过 |
| 与另一实现互操作 | `TestInteropWithGoCose`：编码字节相同，互相验签通过 | 通过 |
| 模糊测试 | `FuzzVerify` 30 秒约 180 万次输入，无崩溃、无误接受 | 通过 |

## 3. 已从源码核实

- 上游 `cert.TBSCertificate.SignWith` 接受签名回调，私钥可以留在 `internal/keystore`，不需要把密钥字节交给上游（`cert/sign.go:77`）。
- 上游签发时校验设备证书的有效期与网段不超出根证书（`checkCAConstraints`），空名称在签发阶段即被拒。
- `go-cose` 要求内容类型头为 `type/subtype` 形式，据此把内容类型定为 `application/<消息类型>+cbor`。

## 4. 尚待验证

| 项 | 原因 | 归属 |
|---|---|---|
| T01 完整的首次安装流程（带外引导、预检、落地） | 需要安装器与网关 | M1-A |
| T24 操作者与恢复路径 | 需要本机操作者凭据与恢复流程 | M1-D、M2-A |
| X02 套件与密钥保护组合的双端互操作 | 目前只有一种套件和软件密钥文件一种保护方式；硬件路径未实现 | M2-B |
| 隧道 DH 密钥的持有证明 | 设计为激活阶段的认证握手，需要隧道跑起来 | M1-B |
| TPM / systemd 凭据解封解锁秘密 | 容器内没有 TPM，PID 1 不是 systemd | **待内网真机验证** |
| 安全自启的实际前提 | 取决于上一项；当前结论是：没有硬件或 OS 密钥设施时，重启后需要操作者输入解锁秘密，业务在此之前保持关闭 | **待内网真机验证** |
| 登记簿与签名器的持久化 | 现为内存实现 | M1-A |

## 5. 留给后续卡的注意事项

- `core.Verify` 的 `out` 在返回错误时内容不可用，调用方不得读取。
- 高水位要在使用新状态之前落盘。
- `freshness.Authority` 的提交序号必须持久化且不回退；丢失序号等于端点全部拒绝新证明。
- Argon2id 默认参数每次解锁占 64 MiB，只在启动解锁时发生一次，不计入空闲内存。
- 本卡期间负责人做了两项决定，已记录：成员目录默认对端点可见（[ADR 0008](../../adr/0008-成员目录对端点可见.md)）；Nebula 改为裁剪提取（[ADR 0009](../../adr/0009-裁剪提取Nebula而非整体嵌入.md)，新任务卡 M0-D）。`nebcert` 目前仍从 module 导入上游 `cert` 包，M0-D 时改导入路径。

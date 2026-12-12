# 上游来源清单

REUSE-01 的交付物，由任务卡 M0-A 建立（2026-12-08）。此后每次升级或打补丁时更新。

证据等级：**源码** = 已在锁定提交的源码中核实；**运行** = 已运行验证，输出存于 [evidence/M0-A](../evidence/M0-A/README.md)；**待验** = 尚待验证。

文中的行号均指 v1.12.0 的文件。

## 1. 锚点

| 项 | 值 | 等级 |
|---|---|---|
| 上游 | https://github.com/slackhq/nebula | — |
| 标签 | v1.12.0（2026-10-29） | 源码 |
| 提交 | `fb4ef139cbb4af67d142c72083fb735f56460e50` | 源码（Go 模块代理的 Origin.Hash） |
| 模块摘要 | `h1:MNiemg4HtLIwYuAvLFjHy7cVvRK4SMcvHFH/Jtg4p3I=` | 源码（`go.sum`） |
| 许可证 | MIT，`LICENSE` 在模块根 | 源码 |
| 最低 Go | 1.27.3；本仓库用 1.27.5 | 运行 |
| Noise 库 | `github.com/flynn/noise` v1.1.0 | 源码 |
| 引入方式 | **裁剪提取源码**到 `third_party/nebula/`（[ADR 0009](../adr/0009-裁剪提取Nebula而非整体嵌入.md)，M0-D 完成）；`go.mod` 不依赖上游模块。删除清单、补丁与校验见 [`third_party/nebula/CHANGES.md`](../../third_party/nebula/CHANGES.md) | — |
| 上游公告负责人 | 发行者指定（SC-05） | — |

## 2. 责任定位

沿一条成功握手和一条证书校验失败的路径核对。

| 职责 | 源码位置 | 维护方 | 等级 |
|---|---|---|---|
| 握手模式表：只有 IX 生效，XX 被注释掉 | `handshake/patterns.go:26-48` | 上游 | 源码 |
| 握手状态机：推进 Noise、重组对端证书、编解码载荷 | `handshake/machine.go`（`Machine`、`Initiate`、`ProcessPacket`） | 上游 | 源码 + 运行 |
| 证书与握手静态公钥绑定：握手中传的证书不含公钥，接收方用 Noise 的对端静态公钥重组后再验签 | `handshake/machine.go:342-362`（`cert.Recombine`、`ErrPublicKeyMismatch`） | 上游 | 源码 |
| **拒绝不受信证书**：状态机把校验交给调用方的 `CertVerifier`；返回错误即置 `failed`，不产出 `Result` | 调用点 `handshake/machine.go:371-375`；类型定义 `:24-27` | 判定逻辑归**调用方** | 源码 + 运行 |
| 上游自带的校验实现：CA 受信、有效期、签名、阻断名单 | `cert/ca_pool.go`（`VerifyCertificate`）；装配点 `handshake_manager.go:1270-1275` | 上游 | 源码 + 运行 |
| 握手后的对端身份检查：拒绝与自己握手、远端地址白名单 | `handshake_manager.go:1104-1147`（`validatePeerCert`） | 上游 | 源码 |
| 会话密钥交接：`Result{EKey, DKey}` → `ConnectionState` | `connection_state.go:55-75`（`newConnectionStateFromResult`） | 上游 | 源码 |
| 数据帧认证加密：计数器作 nonce，帧头作关联数据 | 发送 `inside.go`（`sendInsideEncrypt`）；接收 `connection_state.go:99-119` | 上游 | 源码 |
| 反重放：8192 位滑动窗口，解密前检查、解密后更新 | `bits.go`；`connection_state.go:17,99-119` | 上游 | 源码 + 运行（上游 `TestRelayReplayProtection` 等） |
| 计数器上限与重握手：2^34 条后重握手，到硬上限拒发；重握手是新建会话而非原地换钥 | `connection_state.go:19-34`；`connection_manager.go:468,524-575` | 上游 | 源码 |
| 证书失效后断开：`pki.disconnect_invalid`（默认开）与 `pki.blocklist` | `connection_manager.go:493-520`；`pki.go:639-655` | 上游 | 源码 |
| **入站交付前的检查**：内层源地址必须等于证书地址；目的必须是本机可路由地址；连接跟踪；规则匹配 | `outside.go:482-496`（`handleOutsideMessagePacket`）→ `firewall.go:445-506`（`Drop`） | 上游执行，**规则由我们生成** | 源码 |
| 规则变更对已有流生效：连接跟踪项记录规则版本，版本变化时重新匹配，不匹配则删除 | `firewall.go:554-586` | 上游 | 源码 + 运行（实验网 `grants_lab` 第 3 步：B 阻断后已建立的 SSH 会话不再有数据交付） |
| 中继转发：中继只验外层认证标签，内层端到端密文原样转给目标 | `connection_state.go:121-148`（`VerifyRelay`）；`outside.go:188-266` | 上游 | 源码 + 运行（实验网实测） |
| 中继请求校验：请求方必须是 `relayFrom` 本人；只为有直连的目标建中继 | `relay_manager.go:528-545` | 上游 | 源码 |
| 发现：灯塔应答任何已认证成员对任意地址的查询 | `lighthouse.go:1195-1262` | 上游；**与本项目要求不符，见 G2** | 源码 |
| 嵌入入口 | `main.go:34`（`nebula.Main`，可注入 `overlay.DeviceFactory`）；`control.go`（`Control`） | 上游 | 源码 |

### 两个回答

- **哪段代码使不受信证书被拒？** `handshake.Machine.validateCert` 在 `machine.go:371` 调用调用方给的 `CertVerifier`。上游主程序给的是 `CAPool.VerifyCertificate`。校验失败时状态机置为不可恢复，不返回 `Result`，因此没有会话密钥、没有应答包。本仓库的 `internal/tunnel/upstream_handshake_test.go` 对此有四组测试。
- **谁拥有后续执行权？** 握手完成只建立会话。每个内层包在交付本机前都要过 `Firewall.Drop`。它先做源地址与证书的绑定检查，再匹配规则。规则内容由配置决定，也就是由 qiaod 决定。

## 3. 复用边界

### 包结构决定了边界

`handshake`、`cert`、`noiseutil`、`header`、`firewall`、`overlay`、`config` 是独立的子包。但会话状态、反重放窗口、数据帧收发、重握手、中继、主机表都在**根包** `github.com/slackhq/nebula` 里，而且大多未导出（`ConnectionState`、`HostInfo`、`Bits`、`relayManager`）。

所以只有两种选择：

| 方案 | 做法 | 评价 |
|---|---|---|
| **A（M0-A 采纳，运行方式仍沿用；引入方式已由 ADR 0009 改为裁剪提取）整体嵌入** | 通过 `nebula.Main` 运行完整的上游数据面，用配置和 `Control` 驱动；本项目只生成配置、规则、证书，并在其外侧加策略层 | 握手、数据帧、反重放、重握手、中继全部保持上游原样，满足 REUSE-01“保留完整组合” |
| B 只用 `handshake` 等子包 | 自己写会话、反重放、数据帧、中继 | 等于自行拼接协议，正是规格 3.2 禁止的做法 |

这是 M0-A 当时的结论：不需要提取源码到 `third_party/`，不需要的宿主功能用配置关闭（见 G6）。此后已由 [ADR 0009](../adr/0009-裁剪提取Nebula而非整体嵌入.md) 改为裁剪提取到 `third_party/nebula/`，以 ADR 为准。

### 复用清单

| 上游路径 | 用途 | 不能拆开的依赖 | 上游测试 | 是否修改 |
|---|---|---|---|---|
| 根包 `nebula`（`Main`、`Control`、接口、主机表、握手管理、连接管理、中继、灯塔、防火墙） | 数据面整体 | 下列全部子包 | 根包测试、`e2e/`（运行：通过） | 否 |
| `handshake` | Noise IX 状态机 | `cert`、`header`、`flynn/noise` | `handshake/*_test.go`（运行：通过） | 否 |
| `cert`、`cert/p256` | 证书 v1/v2 编码、签名、校验、阻断名单 | — | `cert/*_test.go`（运行：通过） | 否 |
| `noiseutil` | AES-GCM / ChaCha20-Poly1305 封装、P-256 DH、计数器上限 | `flynn/noise` | `noiseutil/*_test.go`（运行：通过） | 否 |
| `header` | 帧头编解码 | — | `header/*_test.go`（运行：通过） | 否 |
| `firewall` | 包解析、连接跟踪缓存 | — | `firewall/*_test.go`（运行：通过） | 否 |
| `overlay`、`udp`、`config`、`routing` 等 | TUN、UDP、配置 | — | 随根包 | 否 |
| `cert_test` | 测试用证书生成 | `cert` | — | 否；**只在测试中导入** |

**不复用**：`cmd/nebula`、`cmd/nebula-service`、`cmd/nebula-cert` 的进程入口（实验中用过原版程序观测行为，产品不打包）；`sshd`、DNS 服务、统计上报等宿主功能；`service` 包（gvisor 用户态网络栈）。

根包实际链接的第三方模块见 [evidence/M0-A/root-package-linked-modules.txt](../evidence/M0-A/root-package-linked-modules.txt)，共 28 个，其中包含 Prometheus 客户端、`miekg/dns`、gvisor（1 个包）。这是裁剪前的数字。M0-D 裁剪后为 13 个，Prometheus 客户端、`miekg/dns` 等已去掉，见 [evidence/M0-D](../evidence/M0-D/README.md)。剩余模块要进 SBOM 并在 M1-B 核对运行期没有因此产生出站连接。

## 4. 密码套件记录

| 项 | 取值 | 等级 |
|---|---|---|
| 握手模式 | Noise **IX**，两条消息；子类型名 `ix_psk0`，预共享密钥为空（`handshake/credential.go:38-48`） | 源码 + 运行 |
| DH | Curve25519（`noise.DH25519`）；或 P-256（`noiseutil.DHP256`，PKCS#11 时为 `DHP256PKCS11`）。曲线由证书决定（`pki.go:287-303`） | 源码 |
| AEAD | 配置项 `cipher`：`aes`（AES-256-GCM，默认）或 `chachapoly`；不能热切换，全网必须一致（`pki.go:67-77,136-160`） | 源码 |
| 散列 | SHA-256 | 源码 |
| 证书与静态公钥绑定 | 见第 2 节 | 源码 |
| 0-RTT 业务数据 | 无。握手消息只带索引、时间、证书（`handshake/patterns.go` 的 `msgFlags`） | 源码 |
| 允许发首份业务数据的时刻 | 应答方写出第 2 条消息后、发起方读入第 2 条消息后各自得到密钥。此前的业务包被缓存。**有密钥不等于可交付**：还要过 `Firewall.Drop` | 源码 |
| 握手失败 | 状态机置 `failed`，调用方丢弃；Noise 读失败可回滚并继续等合法重传（`machine.go:228-234`） | 源码 |
| 首版选择 | Curve25519 + AES-256-GCM + SHA-256。本仓库测试即用此组合 | 运行 |
| PKCS#11 | 需要构建标签 `cgo && pkcs11`（`pkclient/pkclient_cgo.go`），仅 P-256 | 源码；PKCS#11 已在 M0-D 裁掉，不再做互操作 |

### IX 的一个性质需要注意

IX 的第 1 条消息在任何 DH 之前发送，其中发起方的静态公钥和证书内容（名称、组网地址、组）**没有加密**。网络路径上的旁观者和中继都能读到。

影响与处理：证书的 `name` 字段不要放用户起的设备显示名，改放不透明的 `device_id`；显示名作为独立的签名元数据（UX-01 本来就要求显示名与身份分离）。此项为从 Noise 规范与源码推得；抓包已确认（M2-B 第五批，`secrecy_lab` 第 7 步：G 上看得到握手首包里发起方证书的设备编号与组网地址）。

## 5. 安全公告

| 公告 | 修复版本 | 对锚点的适用性 | 本项目的处理 |
|---|---|---|---|
| 2025-10-07 源地址伪造：发送方证书带 `unsafe_routes` 或多地址时，可能接受错误源 IP 的包 | 1.9.7（#1494） | 已含修复。`firewall.go:445-478` 按证书网络类型检查源地址；单地址且无不安全网络的证书走最简分支（`hostmap.go:894-899`） | 签发端只签**单地址、无不安全网络**的证书，并对此加测试；防御性回归用例（伪造内层源地址）放在 M1-B 的实验网中，因为 `Firewall.Drop` 的参数类型未导出，无法在包外做单元测试 |
| GHSA-69x3-g4r3-p962：P-256 签名有两种等价表示，可绕过阻断名单 | 1.10.3 | 已含修复：两种指纹都会比对，新签发的签名固定为低 s 形式 | 若启用 P-256，签发端同样固定低 s，并用两种表示测试阻断 |
| CVE-2023-48795（`x/crypto` SSH） | 1.8.x | 已含；且本项目不启用上游 `sshd` | 保持 `sshd.enabled: false` |

跟踪方式：发行者订阅上游 `SECURITY.md` 与 `CHANGELOG.md` 的 Security 小节；每次评估按**代码路径**判断适用性，不按版本号。

## 6. 与规格的差距

下面这些上游行为与规格不一致，必须由本项目补上。M0-A 时的方案是全部在上游外侧处理；按 ADR 0009 提取源码之后，G1、G3 也可以在调用处直接加检查（只加不减，登记到 `CHANGES.md`），具体做法在 M1-B、M1-C 定。表中“处理方案”一列是 M0-A 的外侧方案，仍然可用。

| # | 上游行为 | 冲突的要求 | 处理方案 | 归属 |
|---|---|---|---|---|
| G1 | 出站时**先握手后查规则**（`inside.go:82` 先 `getOrHandshake`，`:113` 才 `firewall.Drop`）。本机任何程序向组网段内任意地址发包，都会触发灯塔查询和对该地址的握手探测 | PRIV-01、发布阻断项 13“向未经批准的候选地址发起探测” | 用 `overlay.DeviceFactory` 注入一个包装设备：出站包先经 qiaod 的出站授权检查，未授权的目的地址直接丢弃，不交给上游。主机 nftables 出站规则作第二道 | M1-B |
| G2 | 灯塔应答任何已认证成员对任意地址的查询；中继为任何已认证成员对建立中继 | GW-02“仅提供必要的对端候选地址”、POL-06 不泄露拓扑 | 候选地址由 qiao 网关按授权关系下发（签名对象），qiaod 写入 `static_host_map`；不让端点使用上游的灯塔查询。成员名单与在线状态另由网关的成员目录下发，默认对全体成员可见（[ADR 0008](../adr/0008-成员目录对端点可见.md)），其中不含真实地址。原待验的“不启用灯塔时中继信息能否仅靠配置给出”已核实：不能，只能经灯塔消息到达，见 6.1 | M1-B |
| G3 | `nebula.Main` 不能注入自定义 `CertVerifier`，握手只校验 CA、有效期、阻断名单 | ID-01、CRY-02 的设备绑定检查 | 三层：签发端保证同网同地址唯一活跃绑定且只签单地址证书；撤销与替换用 `pki.blocklist` 热加载；qiaod 在为某对端下发放行规则前，用 `Control.GetCertByVpnIp` 取该会话的证书指纹与 `DeviceBinding` 比对，不符则 `CloseTunnel` 且不放行 | M0-B、M1-C |
| G4 | 任何持有效证书的成员都能与本机完成握手并建立会话（但没有规则就交付不了数据） | 规格 3.1 第 3 点允许（握手成功不开放端口）；但会话占资源 | 接受。入站规则默认空，按授权逐条生成 `cidr: <对端>/32` + 协议 + 端口的规则 | M1-C |
| G5 | 规则由配置重载生效 | POL-04 阻断 ≤1 秒、放宽与收紧的顺序 | 收紧：qiaod 先在包装设备上丢弃该范围（立即生效），再重载上游规则并读回。放宽：反之。原待验的 `ReloadConfigString` 耗时已实测：收紧不等重载，见 6.2 | M1-C |
| G6 | 上游带有 SSH 调试服务、DNS 服务、统计上报、本机信息接口、打洞 | PRIV-01、GW-06 | 生成的配置固定：`sshd.enabled: false`、`lighthouse.serve_dns: false`、不设 `stats.type`、`local_api.info.enabled: false`。发行包审计监听端口与出站 | M1-B |
| G7 | 启动时无论是否配置都会创建主机 DNS 管理器，用于清理上次异常退出遗留的解析器设置（`main.go:64-80`） | NFR-06 不改 DNS | 原待验的“是否触碰系统解析器”已核实：DNS 管理器在裁剪时删除，见 6.1 | M1-B |
| G8 | 状态证明、授权时限、本地拒绝水位上游都没有 | POL-01、POL-05、POL-07 | 全部在 qiaod 的策略层实现；到期或撤回时改规则并 `CloseTunnel` | M1-C |
| G9 | Linux 上拒绝使用已存在的 TUN 设备（1.12.0 的破坏性变更）。后续（M3-A 第十九批）已核实：这条上游行为在 qiaod 里不生效，见 6.5 | CL-02 崩溃后的出站保护 | 出站保护不能依赖持久 TUN，必须是独立于进程寿命的 nftables 规则。已核实：出站保护是独立的 nftables 规则，接口已存在时也在；qiaod 附着后把接口改回不持久，见 6.5 | M0-C；实测 M3-A |

### 6.1 M1-B 之后的状态

| # | 状态 | 实际做法与验证 |
|---|---|---|
| G1 | 已补 | `internal/tunnel` 注入自己的隧道设备（`gatedDevice`）。出站包在交给上游之前过闸门：源必须是本机组网地址，目的必须是与本机有规则的对端。不满足就丢弃，上游看不到这个包，不会查灯塔也不会握手。验证：`TestEndpointsThroughGateway`、`TestGate`；实验网第 7 步（闸门计数增加，物理口上发往无规则成员的包为 0）。默认规则（ADR 0016）下“有规则的对端”是全部在册成员：闸门仍只放行发往在册成员控制端口与已授权端口的包，但握手可以发往任何在册成员；没有申请或授权往来的对端本机不主动探测 |
| G2 | 前半已补，后半遗留 | 候选地址：没有采用表中“写入 `static_host_map`”的方案（中继信息只能经灯塔消息到达），改为保留灯塔并加查询过滤，网关按已验证的策略快照只对“有规则的一对”应答（[ADR 0010](../adr/0010-受控灯塔发现与中继.md)）。中继的建立仍对任何两个成员开放，改它要动受保护文件；负责人决定不改（ADR 0010、勘误 D3） |
| G6 | 已补 | 配置由 `internal/tunnel/config.go` 生成，不读用户文件，只含用到的键；调试 SSH、DNS 应答、统计上报、本机信息接口在 ADR 0009 裁剪时已删除。套件固定一种（`aes`），没有选择项。验证：`TestRenderIsFixedAndMinimal`、`TestCipherMismatchFails` |
| G7 | 已消失 | `hostdns.go` 在 M0-D 裁剪时删除，`main.go` 不再创建主机 DNS 管理器。验证：实验网比对安装前后的 DNS 配置（M1-A 第 3～5 步，M1-B 后复测通过） |

链接进各命令的上游包清单在 [`linked-packages.txt`](linked-packages.txt)（`qiaod` 与 `qiao-gateway` 相同，22 个）；`qiaoctl`、`qiao-admin`、`qiao-install` 只链接证书包。`paths_lab.sh` 第 10 步用 `go list -deps` 逐项比对（X01）。

### 6.2 M1-C 之后的状态

| # | 状态 | 实际做法与验证 |
|---|---|---|
| G3 | 已补（轮询核对，非握手时） | `Tunnel.SetPeerCerts` 给出每个对端已验证绑定里的证书指纹；`Tunnel.Path`（每个探测周期）取会话证书比对，不符即拆会话。对端还要通过成员快照与撤销状态过滤才进入许可集（`endpoint.LoadWorld`）。握手那一刻不核对——那要改受保护的握手文件。局限记在 [ADR 0011](../adr/0011-授权对象与对端控制通道.md) |
| G4 | 已补 | 入站规则默认空；每条规则是“对端 /32 + 协议 + 端口”，只在六项判定通过时生成。验证：`grants_lab.sh` 第 1 步 |
| G5 | 已补，耗时已实测 | 收紧不等重载：`Tunnel.Block` 与 `SetRules` 的第一步都是直接换闸门（原子指针），之后才重载上游规则。实验网 100 轮：从阻断命令开始到返回 P95 约 30～40 毫秒，命令返回后没有数据再被交付（数值见 M1-C 交接记录）。验证：`TestSetRulesOrderAndBlock`、`grants_lab.sh` 第 3 步 |
| G8 | 已补 | 授权时限、决定序号（拒绝水位）、状态证明截止全部在 `internal/grants` 与 `cmd/qiaod` 的策略层；到期或撤回时先收闸门再改规则。验证：`internal/grants/book_test.go`、`grants_lab.sh` 第 4～6 步 |

M1-C 没有改动 `third_party/nebula`。

### 6.3 上游回移（M2-B 收口，2026-12-10）

受保护文件允许的差异扩为“导入路径 + 登记的上游回移”（[ADR 0024](../adr/0024-受保护文件只接受登记的上游回移.md)）。第一个回移取自上游主线 `v1.12.1-0.20261207185051-de4321eabc69`：`StartRelays` 改为持读锁复制中继列表（`RemoteList.CopyRelays`），消除它与 `Rebuild` 的数据竞争。补丁在 `third_party/nebula/patches/backport/`，`make upstream-check` 核对来源摘要、逐行核对新增行出自上游，再与受保护文件逐字比较。登记见 [CHANGES.md](../../third_party/nebula/CHANGES.md) 第 7a 节。

同一次核对看了上游主线相对 v1.12.0 的变更日志：“Unreleased”一节只列了移除 boringcrypto 构建一项，没有安全修复条目。主线在受保护文件里另有分片握手、握手修复、证书等改动，不是本项目要的功能，没有回移；发行前按第 5 节的方式再核一次公告（M3-A）。

### 6.4 原子化补丁（M2 收口 4A，2026-12-11）

受保护文件允许的差异再加一类：只把共享指针字段的读改为原子读（[ADR 0025](../adr/0025-受保护文件里的原子化本地补丁.md)，负责人决定）。

- 第一个字段是 `firewall`。规则热重载写它，数据包路径（`inside.go`、`outside.go`）不加锁地读它。上游主线快照 `v1.12.1-0.20261207185051-de4321eabc69` 仍是这样，没有可回移的修复。
- 补丁在 `third_party/nebula/patches/atomic/`。`make upstream-check` 核对每条新增行恰好是对应删除行把 `f.firewall.` 换成 `f.firewall.Load().`，再与受保护文件逐字比较。
- 登记见 [CHANGES.md](../../third_party/nebula/CHANGES.md) 第 7b 节。

### 6.5 G9 的实测（M3-A 第十九批，2026-12-12）

实验网 `test/integration/m1a/install_lab.sh` 第 5a 步，证据在 [evidence/M3-A/gaps-b19/](../evidence/M3-A/gaps-b19/README.md) 第 2.6 节。

- **qiaod 不拒绝已存在的隧道接口。** 隧道接口由 `internal/hostnet` 的 `OpenTUN` 打开（`IFF_TUN | IFF_NO_PI`，不带 `IFF_TUN_EXCL`），上游 `overlay/tun_linux.go` 里拒绝已存在接口的那段不在 qiaod 的路径上。先用 `ip tuntap add dev qiao0 mode tun` 造一个持久 TUN 再起 qiaod：它附着上去，正常启动。
- **出站保护不受影响。** 附着运行时、qiaod 被杀之后、接口带着地址留下来时，发往组网地址的包都没有出现在物理链路上；`qiao_guard` 表一直在内核里。
- **附着之后改回不持久。** 第一遍实测时 qiaod 不改，所以它被杀之后接口、组网地址与路由都留着；接口事先登记给非 root 账户时，该账户随后不需要特权就能附着上去，读到本机发往组网地址的明文包。同一批里已修：`OpenTUN` 附着之后把接口改回不持久、属主与属组改成 root，任何一步失败都不用这个接口。修正之后 qiaod 被杀，接口随进程消失，原先登记的账户附着不上。

## 7. 我们必须补的测试

| 测试 | 状态 |
|---|---|
| B 端拒绝不受信签发者、过期证书、同名新设备（指纹不符） | 已有，`internal/tunnel/upstream_handshake_test.go`，通过 |
| 发起方拒绝不受信的应答方 | 已有，同上，通过 |
| G 只转发密文：直连切断后经 G 中继，G 的网卡上无业务明文 | 已有，`test/integration/m0a/relay_ciphertext.sh`，实验网通过 |
| 伪造内层源地址被拒（2025-10-07 公告的防御性回归） | 已有：`TestEndpointsThroughGateway` 第 6 步（出站在本机闸门拦下）；入站由上游 `firewall.go` 的 `ErrInvalidRemoteIP` 拒绝，实验网 `business_lab` 第 4 步冒用 B 的地址访问 C 被拒 |
| 签发端拒绝签多地址或带不安全网络的证书 | 已有，`internal/tunnel/nebcert` 的 `TestConformsRejectsOutOfProfileCerts`，通过 |
| 规则收紧后已建立的流被切断 | 已有，实验网 `grants_lab` 第 3 步，通过 |
| 未授权目的地址不触发握手探测（G1） | 已有，实验网 `paths_lab` 第 7 步，通过 |
| 重放、乱序、计数器边界 | 上游已有并通过；实验网已复测：`adversary_lab` 第 2 步（窗口内迟到交付一次、重放不交付、计数器 2^64-1 与篡改不交付、落后超过 8192 不交付；M3-A 第十批） |
| 链接的包与本清单一致（X01） | 已有：`paths_lab` 第 10 步；发行构建时 relkit 的 `checkUpstream` 逐个程序核对（M3-A 第五批） |

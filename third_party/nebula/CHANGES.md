# third_party/nebula：来源与改动

- 上游：https://github.com/slackhq/nebula
- 版本：v1.12.0，提交 `fb4ef139cbb4af67d142c72083fb735f56460e50`，模块摘要 `h1:MNiemg4HtLIwYuAvLFjHy7cVvRK4SMcvHFH/Jtg4p3I=`
- 许可证：MIT，见本目录 `LICENSE`（上游原文）
- 决策：[ADR 0009](../../docs/adr/0009-裁剪提取Nebula而非整体嵌入.md)

本目录 = 上游该版本 − [`DROPPED.txt`](DROPPED.txt) + [`patches/qiao.patch`](patches/qiao.patch) + `metrics/`（qiao 自写）。
`make upstream-check` 按这个等式从上游重建并逐字节比较；改动本目录后先跑 `scripts/upstream/mkpatch.sh`，再更新本文件。

## 1. 没有提取的上游目录

| 目录 | 内容 | 不要的原因 |
|---|---|---|
| `sshd/` | 内置 SSH 调试服务 | PRIV-01、GW-06：不留调试入口 |
| `localapi/`、`commands/` | 本机信息与命令接口 | 同上；本机控制由 qiaod 的 IPC 提供 |
| `pkclient/` | PKCS#11 客户端 | 需要 cgo 与外部库；硬件密钥路径另行设计（CRY-03） |
| `cmd/`、`service/` | 上游命令行与系统服务封装 | 不分发上游程序（规格 3.2） |
| `wintun/`、`wfp/` | Windows 支持 | 首版只做 Linux |
| `dist/`、`docker/`、`examples/` | 打包与示例 | 不需要 |

保留包内只取在 linux（amd64、arm64）上参与构建或测试的文件，其他平台的文件不提取。

## 2. 保留包内删除的文件（`DROPPED.txt`）

| 文件 | 功能 | 原因 |
|---|---|---|
| `ssh.go` 及其测试 | SSH 调试服务的接线 | 见上 |
| `dns_server.go` 及其测试 | 灯塔 DNS 应答服务 | 不提供；去掉 `miekg/dns` |
| `hostdns.go` 及其测试 | 改写本机 DNS 解析配置 | qiao 不动主机 DNS（差距 G7）；去掉 `DefinedNet/dnsconfig` |
| `stats.go`、`graphite.go` 及其测试、`interface_emit_test.go` | Prometheus / Graphite 统计上报 | PRIV-01：不做上报；去掉 Prometheus 全家 |
| `info_api.go`、`commands.go`、`identity.go` 及其测试、`command_surfaces_test.go` | 本机信息接口与命令注册 | 随 `localapi/`、`commands/` 一并去掉 |
| `noiseutil/pkcs11.go` | 用 PKCS#11 做 P-256 密钥交换 | 随 `pkclient/` 去掉 |
| `pprof_nodebug.go` | 调试构建的性能剖析入口 | 不留调试端口 |
| `pki_hup_benchmark_test.go` | 依赖已删接口的基准测试 | 随之删除 |
| `e2e/sshd_test.go`、`e2e/info_api_test.go`、`e2e/commands_output_test.go` | 已删功能的端到端测试 | 随之删除 |

## 3. 修改的文件（`patches/qiao.patch`，24 个文件）

下面列出裁剪时改动的 18 个；另外 6 个只为后面几节而改：`connection_manager.go`（第 7 节的检查），`remote_list.go` 与 `relay_manager.go`（第 7a 节的上游回移），`inside.go`、`outside.go`、`interface_test.go`（第 7b 节的原子化）。`lighthouse.go`、`hostmap.go`、`interface.go`、`connection_manager_test.go` 不止一处有改动，第 3、7、7b 节分别登记。

**只改了一行导入路径**（`github.com/rcrowley/go-metrics` → 本目录的 `metrics`）的 12 个文件：
`bits.go`、`firewall.go`、`handshake_manager.go`、`lighthouse.go`、`message_metrics.go`、`punchy.go`、`overlay/tun_disabled.go`、`udp/udp_linux.go`，以及 4 个测试文件。

**为摘掉已删功能而改动**的 6 个文件：

| 文件 | 改动 |
|---|---|
| `main.go` | 去掉对 SSH 服务、主机 DNS、DNS 应答服务、统计服务、命令注册、性能剖析的创建与接线 |
| `control.go` | 去掉对应的启动回调字段与 `Commands()` 方法 |
| `interface.go` | 去掉 DNS 应答服务字段与统计输出函数 |
| `hostmap.go` | 去掉“新会话加入 DNS 记录”的 4 行 |
| `pki.go` | `pkcs11:` 形式的私钥改为明确报错，不再走 PKCS#11 |
| `main_test.go` | 去掉针对主机 DNS 配置的一个测试 |

这 6 个文件里没有握手、密钥派生、反重放、加解密的逻辑。

## 4. 没有改动、并由脚本强制保持一致的文件

`handshake/`、`noiseutil/`、`header/`、`cert/` 四个包，以及根包的 `bits.go`（反重放窗口）、`connection_state.go`、`inside.go`、`outside.go`、`handshake_manager.go`、`relay_manager.go`、`nebula.pb.go`、`notboring.go`，共 32 个非测试文件。`scripts/upstream/check.sh` 逐个与上游比较，允许的差异只有上面那一行导入路径、第 7a 节登记的上游回移（[ADR 0024](../../docs/adr/0024-受保护文件只接受登记的上游回移.md)），以及第 7b 节登记的原子化补丁（[ADR 0025](../../docs/adr/0025-受保护文件里的原子化本地补丁.md)）：回移补丁的每一条新增行都须在所写上游版本里逐字出现；原子化补丁的每一条新增行都须恰好是对应删除行把 `f.<字段>.` 换成 `f.<字段>.Load().`。两者由同一脚本核对。

## 5. `metrics/`

qiao 自写的替身，接口与上游用到的 `go-metrics` 子集相同：计数只留在进程内存里，不注册导出器，没有任何网络行为。上游测试里读取计数值的断言照常有效。

## 6. 仍然链接的第三方模块（13 个）

`flynn/noise`、`gaissmai/bart`、`gogo/protobuf`、`google.golang.org/protobuf`、`DefinedNet/netlink`、`vishvananda/netns`、`dario.cat/mergo`、`go.yaml.in/yaml/v3`、`filippo.io/bigmod`、`golang.org/x/{crypto,net,sys}`、`gvisor.dev/gvisor`（只链接其中的校验和计算包 `pkg/tcpip/checksum`，不含用户态网络栈）。

## 7. qiao 加的检查与入口（M1-B）

只加不减：没有去掉或放宽上游任何已有检查；除第 7a 节登记的上游回移外，没有改动第 4 节列出的受保护文件。qiao 自写的文件一律以 `qiao_` 开头，`scripts/upstream/check.sh` 把它们排除在“与上游比较”之外，`mkpatch.sh` 把它们计入补丁。

| 文件 | 改动 | 目的 |
|---|---|---|
| `lighthouse.go` | 结构体加一个字段 `qiaoQueryFilter`；`handleHostQuery` 在应答前加 3 行：过滤函数说不允许就直接返回（既不应答，也不向被查者发打洞通知） | 差距 G2 前半：灯塔只向获准的一对成员透露候选地址（GW-02）。未设置过滤函数时行为与上游完全相同 |
| `qiao_lhfilter.go`（新） | `LighthouseQueryFilter` 类型、`Control.SetLighthouseQueryFilter`、`LightHouse.qiaoQueryAllowed` | 上一行的设置入口与判定 |
| `qiao_lhfilter_test.go`（新） | 拒绝时不应答、不发打洞通知；允许时照常应答；未设置时与上游相同 | 回归 |
| `qiao_probe.go`（新） | `Control.QiaoRequestLivenessCheck`：把一条已有会话标记为“有发出”，让上游自己的失效检测在下一个周期核对它 | 上游不检查空闲会话，路径断了要等下一次业务流量才发现；显示当前路径与“无可用路径”诊断需要它（NET-01、T32）。它不发包、不建会话、不改判定条件 |
| `qiao_close.go`（新） | `Control.QiaoCloseIndex`：按本地索引拆掉一条已建立的会话并通知对端，做的是与上游 `Control.CloseTunnel` 相同的两步（发 CloseTunnel、调上游的 `closeTunnel`） | 上游的 `CloseTunnel` 按地址只找得到主会话；并存的非主会话证书不符时要能只拆那一条（ID-03、POL-07）。只拆不建，不改握手、密钥与判定条件 |
| `interface.go`（M2-B） | 结构体加一个字段 `qiaoPromote`；`RegisterConfigChangeCallbacks` 启动时读一次、并登记重载 `qiaoReloadPromote` | 回切冷却与探测频率上限（NET-01；规格“直连探测……限制探测频率”；补充与勘误第 2 节）。配置里没有 `qiao.promote_*` 键时三个值为 0，行为与上游相同 |
| `hostmap.go`（M2-B） | `TryPromoteBest`：会话经中继时，向候选地址发测试包的那段 `ForEach` 外面加一道 `qiaoPromote.allow` 检查（灯塔重查不受影响）；会话已是直连时清掉该对端的记录。候选地址为空时不问 `allow`（`RemoteList.qiaoHasAddrs`，在 `qiao_promote.go`；2026-12-18 加）：问了会排下一次并把间隔翻倍，却发不出包，rc.8 回归里 failover 第 8 步因此偶发地把第一批测试包推迟到约 65 秒。`unlockedInnerAddHostInfo`：经中继的会话顶替直连会话时记一次“失去直连” | 同上。只少发测试包，不改握手、认证与“收到经认证的直连应答即切回”（受保护的 `outside.go`） |
| `connection_manager.go`（M2-B） | 判定主会话失效的分支里加 3 行：失效的是直连会话就记一次“失去直连” | 同上 |
| `qiao_promote.go`（新） | `qiaoPromote`：按对端组网地址记失去直连的时刻；冷却期内不探测，之后按起始间隔、每次翻倍、到上限的间隔探测；计数原子化，没有记录时直连会话的快路径不加锁 | 同上 |
| `qiao_promote_test.go`（新） | 未配置时不限制；冷却、退避序列、按对端分开、回到直连后重置；配置键读取 | 回归 |
| `interface.go`（M2-B 第 3 批） | `rxContext.relayBatch` 的类型换成 `*qiaoRelayBatch`，`newRxContext` 用它包住上游原来的发送批；`flushSendBatch` 的参数改为只含 `Len`、`Flush` 的小接口 `qiaoSendBatch`；结构体加字段 `qiaoRelayLimit`；`RegisterConfigChangeCallbacks` 启动时读一次、并登记重载 `qiaoReloadRelayLimit` | 中继按节点限速（GW-02；补充与勘误 C9；ADR 0010）。配置里没有 `qiao.relay_rate_bytes` 时速率为 0，包装类型直接转交，行为与上游相同 |
| `qiao_relaylimit.go`（新） | `qiaoRelayBatch.Commit`：受保护的 `outside.go` 转发中继包时调用，此时外层头已用发送方会话验过；按头里的中继索引查出发送方节点，查它的字节令牌桶，超额就不排进发送批（丢弃）并按节点计数；查不到发送方时不转发。`qiaoRelayLimit`：每节点一个桶，桶深 100 毫秒，1 分钟无流量的项清掉。`Control.QiaoRelayDrops` 取出并清零各节点的丢弃计数 | 同上。只少转发，不改认证、解密、重新加密与中继的建立；`outside.go` 一字不改 |
| `qiao_relaylimit_test.go`（新） | 令牌桶：未配置不限、桶深、按节点分开、按时间补充、补充不超过桶深、计数取出即清零、清理空闲项、配置键读取；用上游自带的中继转发测试路径核对超额的包没有发出、计数记在发送方 | 回归 |
| `lighthouse.go`（M3-A 第八批） | 结构体加一个字段 `qiaoRelayAllow`；`reload` 末尾读 `qiao.relay_allow`；`handleHostQueryReply` 写入中继前经 `qiaoFilterRelays` 过滤 | 端点只向自有网关请求中继（规格“直连探测与出站审计”；发布阻断项 14）。上游里去连 B 时用的中继是 B 自己报告、经灯塔应答传来的，被攻破的成员可以把别的成员报成中继。配置里没有 `qiao.relay_allow` 时行为与上游相同 |
| `qiao_relayallow.go`（新） | `qiaoReloadRelayAllow`：读名单，写错的项丢掉（名单只会变小）；`qiaoFilterRelays`：只留名单里的地址，丢掉的记一条警告 | 同上。只少用中继，不改握手、认证与中继的建立；受保护的 `handshake_manager.go`、`relay_manager.go` 一字不改 |
| `qiao_relayallow_test.go`（新） | 灯塔应答里有名单外的中继：有名单时不进 `RemoteList`，没有名单时与上游相同；写错的项；去掉配置键后恢复。去掉过滤这一行时本测试失败 | 回归 |

验证：`make upstream-check`（32 个受保护文件除第 7a 节的回移、第 7b 节的原子化补丁与第 7c 节的加锁读补丁外与上游一致）、`make upstream-test`、`internal/tunnel` 的进程内测试、`test/integration/m1b/paths_lab.sh`。M2-B 的改动另见 `test/integration/m2b/failover_lab.sh`。

## 7a. 上游回移（[ADR 0024](../../docs/adr/0024-受保护文件只接受登记的上游回移.md)）

补丁在 [`patches/backport/`](patches/backport/)，一个补丁只改一个文件，文件头写来源模块版本与 `h1:` 摘要。`check.sh` 下载来源版本核对摘要、逐行核对新增行出自来源，再把补丁打到上游原文上与受保护文件逐字比较。

| 补丁 | 改动 | 来源 | 目的 |
|---|---|---|---|
| `relay_manager-copyrelays.patch` | `relay_manager.go` 的 `StartRelays` 开头 5 行：改为 `relays = hostinfo.remotes.CopyRelays()`；同一函数里上游主线的分片握手（参数 `now`、`later`）不回移。`CopyRelays` 本身加在 `remote_list.go`（非受保护，经 `qiao.patch`），与上游主线逐字相同 | 上游主线 `v1.12.1-0.20261207185051-de4321eabc69`（尚未发版） | 上游数据竞争：`StartRelays` 不加锁读 `hostinfo.remotes.relays`，`Rebuild` 持写锁原地改写它；`make race` 在 `internal/tunnel` 的 `TestSetCertRenewal` 里抓到过。M2-B 时在 `remote_list.go` 加的本地缓解（`qiao_relays.go`，只能让集合不变时不写）随之删除，`remote_list.go` 其余部分回到 v1.12.0 原文 |
| `qiao_relays_test.go`（新） | 一个协程反复 `StartRelays`、另一个协程反复换中继集合并 `Rebuild`：回移前竞争检测必报，回移后不报 | — | 回归 |

## 7b. 原子化补丁（[ADR 0025](../../docs/adr/0025-受保护文件里的原子化本地补丁.md)，负责人 2026-12-11 决定）

补丁在 [`patches/atomic/`](patches/atomic/)，一个补丁只改一个受保护文件，头部一行 `原子化: <字段>`，字段须在 `check.sh` 的白名单 `ATOMIC_FIELDS` 里。`check.sh` 逐行核对新增行恰好是删除行把 `f.<字段>.` 换成 `f.<字段>.Load().`，再把补丁打到上游原文上与受保护文件逐字比较。

| 文件 | 改动 | 目的 |
|---|---|---|
| `interface.go`（经 `qiao.patch`） | 字段 `firewall *Firewall` 改为 `atomic.Pointer[Firewall]`；构造后 `Store(c.Firewall)`；`reloadFirewall` 先 `Load()` 一次，用它做“配置是否变化”的比较与 `oldFw`，换上新防火墙用 `Store(fw)` | 上游数据竞争：规则热重载时写 `f.firewall`，数据包路径不加锁地读它。上游主线快照（`v1.12.1-0.20261207185051-de4321eabc69`）仍是同样写法 |
| `patches/atomic/inside-firewall.patch` | `inside.go` 四处：两处 `Drop`、`OutboundSendReject`、`InboundSendReject` | 同上 |
| `patches/atomic/outside-firewall.patch` | `outside.go` 一处 `Drop` | 同上 |
| `interface_test.go`、`connection_manager_test.go`（经 `qiao.patch`） | 结构体字面量里的 `firewall: …` 改为构造后 `Store`，断言里读 `f.firewall.Load()` | 随字段类型改动 |
| `qiao_firewall_test.go`（新） | 一个协程反复重载规则，另三个协程反复调用 `inside.go` 里的 `rejectInside`、`rejectOutside`：改动前竞争检测必报，改动后不报 | 回归 |

判定逻辑一字未改，只改读指针的方式。


## 7c. 加锁读补丁（[ADR 0029](../../docs/adr/0029-受保护文件里的加锁读本地补丁.md)，负责人 2026-12-15 决定）

补丁在 [`patches/lock/`](patches/lock/)，一个补丁只改一个受保护文件，第一行 `加锁读: <原式> => <新式>`，这一对替换须在 `check.sh` 的白名单 `LOCK_READS` 里。`check.sh` 逐行核对新增行恰好是删除行把原式换成新式，再把补丁打到上游原文上与受保护文件逐字比较。

| 文件 | 改动 | 目的 |
|---|---|---|
| `patches/lock/handshake_manager-packetstore.patch` | `handshake_manager.go` 的 `continueHandshake` 一处：日志字段 `"sentCachedPackets"` 的值由 `len(hh.packetStore)` 改为 `hm.qiaoPacketStoreLen(hh)` | 上游数据竞争：`cachePacket` 在握手管理器写锁下追加 `packetStore`，这里只持 `hh` 的锁读它的长度 |
| `qiao_packetstore.go`（新） | `qiaoPacketStoreLen`：持握手管理器的读锁返回 `len(hh.packetStore)` | 同上。不改握手消息、验证与放行 |
| `qiao_packetstore_test.go`（新） | 一个协程经 `StartHandshake` 的回调反复 `cachePacket`，另一个协程反复读长度：不加锁读时竞争检测必报，改后不报 | 回归 |

## 8. 尚未处理

- 回切：对端收到一次经认证的直连应答就切回直连（`outside.go` 的漫游处理，受保护文件）。qiao 只约束本端发起的探测（第 7 节）；两端都按同一规则冷却，所以冷却期内路径不会被拉回。例外是失效切换本身的握手：两端几乎同时判定直连失效时会各自发起握手（`handshake_manager.go`，受保护文件，对全部候选地址与中继同时重发），一端先以应答方接受经中继的握手；自己发起的那次握手若在重发期间（约 1 秒）赶上直连恢复，会从直连完成，路径在转入中继后不到 1 秒又回到直连。这不是冷却期内的探测，每次失效最多一次，再失效要等下一次判定（约 10 秒），不会放大成反复切换（2026-12-10 `failover_lab` 第 1 步 20 轮里出现 1 次；抖动的第 2 步不受影响）。做不到“持续可达一段时间再切回”，按负责人决定（2026-12-09）写进补充与勘误第 2 节，不改受保护文件。

- 中继限速（第 7 节）丢弃发生在认证与重新加密之后，限的是转发带宽，不是网关花在这些包上的 CPU；建中继的请求本身不经过它。两台在线端点之间建好而暂时不用的中继条目不单独回收，随两端到网关的会话回收（补充与勘误 C9）。要更早丢弃或单独回收，都得改受保护的 `outside.go`、`relay_manager.go`。

- 中继的建立（`relay_manager.go`，受保护文件）仍然对任何两个已入网成员开放。它不透露地址，没有规则的对端也收不到业务数据，但按“许可关系”拒绝建立中继需要在这个受保护文件里加检查。负责人已定不改（补充与勘误 D3，2026-12-09；[ADR 0010](../../docs/adr/0010-受控灯塔发现与中继.md)）。
- 灯塔（`lighthouse.go`）整体保留并已加查询过滤。“端点不用灯塔、只靠静态主机表加中继”经 M1-B 核实做不到：中继信息只能经灯塔消息到达（`RemoteList.unlockedSetRelay` 只在灯塔应答与更新通知的处理里被调用）。
- `config/` 仍用 YAML 配置（`mergo`、`yaml`）。`internal/tunnel` 由代码生成固定配置后经它加载，不读用户文件。
- 差距 G3（注入证书校验）、G5（即时阻断的顺序）属于 M1-C。做的时候只加检查，逐条登记到本文件。

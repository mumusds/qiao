# M2-B 失联与长期保密业务：交接记录

任务卡见 [07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)。本卡范围大，分五批做；本记录按批次追加，尚未做的批次见任务卡里的分批表。

所有结果来自开发容器里的模拟环境（单元测试与 netns 实验网）。**没有任何一项是真机结果**。

负责人 2026-12-09 已定的三条约束（控制通路 TLS 只用混合组、中继配额的做法、回切的做法）见任务卡；分别在第 2、3 批落地。

- [第一批：收紧途中中断、截止与时钟](#第一批收紧途中中断截止与时钟)
- [第二批：路径诊断、控制面失联、回切冷却](#第二批路径诊断控制面失联回切冷却)

# 第一批：收紧途中中断、截止与时钟

关联：POL-04（规格 L275～279）、POL-05（L281）、CL-04、NFR-03；T31、T06、T07（时钟部分）。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 拒绝、撤回写不进本机库时维持阻断，判定一律不放行，每秒重写直到写成；来源端取消同样处理。操作者看到“未完成”和原因 | `internal/grants/book.go`（`Refuse(…, rev)`、`Cancel`、`RetryHeld`、`IsHeld`、`Unwritten`）；`cmd/qiaod/local.go`、`loop.go`（`tick`） |
| 撤回、拒绝带上操作者看到的修订号：其间对端改了申请（修订号变了）就不替操作者否决他没看到的版本 | `grants.Book.Refuse` 返回 `ErrStale` |
| 启动时试写本机库，写不进则业务全部暂停（状态 `halt`），每秒重试，可写后自动恢复 | `grants.Book.ProbeWrite`；`cmd/qiaod/loop.go`（`startupChecks`、`halt`） |
| 闸门按包比对每条规则的绝对截止（授权、对端证书、状态证明、本机证书中最早的那个）；对端控制端口不受截止约束 | `internal/tunnel/gate.go`、`tunnel.go`（`Rule.Until`、`IsOpen`）；`cmd/qiaod/loop.go`（`conv`） |
| 时钟失信：墙上时钟相对 `CLOCK_BOOTTIME` 跳变超过 2 秒，或启动时早于库里的高水位，业务全部暂停，直到跳变之后开始的一次同步在当前时钟下取得有效证明 | `cmd/qiaod/clock.go`、`loop.go`（`tick`、`clockLost`、`onSynced`）；`grants.Book.WallHigh` |
| 阻断通知进度：“本机已阻断 · 通知待发送 / 通知已送达”。对端控制端口回了应答（采用，或判为过时不采用）即算送达 | `grants.Row.NoticeAt`（库第 5 版）、`Book.Delivered`；`ipc.Classify` |
| “业务访问 全部暂停：原因”在命令行、自检、托盘的显示；事件 `halt` | `cmd/qiaoctl/render.go`、`grants.go`；`internal/doctor/doctor.go`；`desktop/qiao_tray/model.py` |
| 中断注入构建：`-tags qiaofault` 时环境变量 `QIAO_FAULT=点名` 让 qiaod 走到该点立即 SIGKILL 自己；正式构建不带（`make build` 检查） | `cmd/qiaod/fault_lab.go`、`fault_off.go`；`Makefile` |
| 实验网脚本与工具 | `test/integration/m2b/interrupt_lab.sh`；`lib/udpflow.py`（UDP 序号流）、`lib/synwatch.py`（记 SYN 时刻）、`lib/modelapi.py client`；`test/tools/rogue --route` |

接口：本机接口 `GET /v1/status` 增加 `halt`，`Row` 增加 `notice_at`，事件种类增加 `halt`（`api/openapi/local-v1.yaml`）。设备接口与管理接口没有改动。参数登记在 [dev/10](../../dev/10-部署参数与默认值.md)（闸门的规则截止、墙上时钟跳变容许、高水位、没写进本机库的拒绝撤回与取消、启动时的写入探测）。没有新增依赖。`third_party/nebula/` 改了一个非受保护文件，只加检查（见下面第 4 条与 `CHANGES.md` 第 7、8 节）。

### 修掉的缺陷

1. **撤回写不进本机库时会重新放行**（违反规格 L279“持久写入失败时维持阻断并明确提示未完成”）。原来的处理是写库失败后“按库里的实际状态恢复”，库里还是批准，等于重开。现在阻断留在内存里、判定不放行、每秒重写；命令报“阻断已在本机生效，但没能写入本机库（原因）。重写成功前一直封住；若服务在此之前重启，请再操作一次”。这条提示只给本机操作者，不随回执上送网关。
2. **阻断通知要等下一次路径探测才发出**（规格 L277“在同一次阻断操作中立即触发推送”）。发送协程拿本机接口请求的上下文拨号，请求一返回就被取消，拨号立即失败（`operation was canceled`），通知等到下一次探测。修之前 5 轮实测“首次发出”晚 0.4～1 秒；探测周期取默认 5 秒时最长 5 秒。现在发送协程用主循环的上下文（`daemon.run`）。
3. **库写不进时，崩溃后重启 qiaod 直接退出**，没有进入“业务全部暂停”。启动时一条连接日志的记账（把上次运行留下的未结束记录标为未知）写库失败就返回错误。退出本身不放行（隧道不起），但操作者看不到原因、恢复可写后也不会自动起来。这一步挪到第一次记连接日志之前做，写不进只告警。
4. **上游的一处数据竞争**（`make race` 在 `internal/tunnel` 的 `TestSetCertRenewal` 里抓到，40 次里 2 次；同一测试在改动前的提交上 40 次没有出现，差别在统计上不显著，竞争本身在上游代码里）。`relay_manager.go`（受保护文件）的 `StartRelays` 不加锁读 `hostinfo.remotes.relays`，而每次探测更好路径都会经 `RemoteList.Rebuild` 原地重写它。在非受保护的 `remote_list.go` 加了一道检查：中继集合不变就不写，变了才换成新切片。之后同一测试 40 次全部通过；新增 `qiao_relays_test.go`，改动前必报竞争。集合真变了时剩下的一次切片头替换要在受保护文件里加锁才能消除，留给负责人决定（`CHANGES.md` 第 8 节）。

### 测试方法上的一处更正

第 6 步（转发）起初用的 `rogue` 是上游代码去掉 qiao 策略层，但上游在**发送一侧**就会丢掉内层目的不在对端证书网络里的包（`firewall.go` 的 `Drop`，出站方向）：调试时实测 A 的 `rogue0` 上进了 233 个包，A 的物理口只出去 4 个 UDP 帧，包根本没到 B，测不到 B 一侧。失陷的 A 可以改自己的程序去掉这道检查，所以实验网现在构建 `rogue` 时用 `go build -overlay` 换一份去掉出站检查的 `firewall.go`（只在实验网的构建目录里，`third_party` 不动，qiaod 不受影响）。更正后包确实加密送到了 B，见下面第 6 步。

## 2. 已运行验证（netns）

### 2.1 实验网

`test/integration/m2b/interrupt_lab.sh`（新增），输出 [`lab/interrupt_lab.txt`](lab/interrupt_lab.txt)，`ROUNDS=100`，43 项全部通过。

A→B 的业务流每轮一对端口：TCP 长连接（`flow.py`）与 UDP 序号流（`udpflow.py`，带明文标记），持续在跑。qiaod 用 `-tags qiaofault` 构建，重启时不带故障点。

1. **放宽途中中断**（`approve-written`、`approve-applied`、`approve-receipt`）：B 批准途中崩溃，崩溃期间 A 没有出现“已允许”，业务不通；B 重启后按已落盘的批准补完，A 收到回执才显示已允许，业务通。
2. **收紧途中中断**：
   - `deny-blocked`（已封住、决定没落盘）：崩溃后不再交付；撤回命令报失败；B 重启后按库里的批准恢复放行（规格 L279 的“不确认撤回已持久保存”，操作者须再撤回），再撤回一次后停。
   - `deny-written`、`deny-applied`（决定已落盘）：崩溃后不再交付；B 重启后仍阻断；留在待发队列里的通知在重启后送达，A 显示已撤回，B 显示“本机已阻断 · 通知已送达”。
3. **通知已被 A 收下、B 还没出队时崩溃**（`notice-sent`）：B 重启后重送同一份通知，A 收到重复件不改变任何东西（A 采用决定的日志只有 1 条），仍不放行。
4. **来源端取消途中崩溃**（`cancel-written`）：A 重启后仍是已取消，业务不通，并把取消送到 B。
5. **物理口上没有明文**：第 1～4 步全程（含每次崩溃与重启）在 A、B 的物理口上抓包，A、B 物理口上分别抓到 2225、2457 个 UDP 帧，UDP 业务的明文标记出现 0 次（[`lab/interrupt-sniff-a-eth0.json`](lab/interrupt-sniff-a-eth0.json)、[`lab/interrupt-sniff-b-eth0.json`](lab/interrupt-sniff-b-eth0.json)）。
6. **B 开启转发**（CL-04）：B 的 `ip_forward=1`，B 经物理口能直接到第三方（C 的物理地址）。A 上起不带 qiao 策略层、也去掉了上游出站检查的隧道节点（A 自己的身份），把内层目的为第三方的包经隧道交给 B。A 发出 233 个包，B 的物理口收到隧道 UDP 帧 245 个（含 B 与 G、C 之间的常规流量），第三方收到 0 个；B 的 `qiao0` 与物理口上都没有出现这些包的明文标记（[`lab/interrupt-forward-b-eth0.json`](lab/interrupt-forward-b-eth0.json)、[`lab/interrupt-forward-b-qiao0.json`](lab/interrupt-forward-b-qiao0.json)）。
7. **撤回写库失败**（规格 L279）：B 的状态目录换成 24 MB 的 tmpfs。
   - 写满后撤回 TCP 那条：阻断照样生效，TCP 没有交付，没撤回的 UDP 那条照常交付；撤回命令报未完成；B 显示“本机已阻断 · 未写入本机库（未完成）”（库里仍是批准）。
   - 腾出空间后自动写入，随后通知送达 A，A 显示已撤回。
   - (a) 写满时 B 崩溃（SIGKILL，库的 `-wal`、`-shm` 留在盘上）再启动：库能打开、写不进，业务全部暂停，已批准的 UDP 那条也不通；`qiaoctl peers` 显示“业务访问 全部暂停：…”（[`lab/interrupt-halt-peers-b.txt`](lab/interrupt-halt-peers-b.txt)）；腾出空间后自动恢复。
   - (b) 正常停下（`-shm` 已删）再写满启动：SQLite 建不出 `-shm`，库打不开（`disk I/O error (4874)`），qiaod 拒绝启动，不带任何规则起隧道；腾出空间、再启动后恢复。
8. **T06**：G 整机断开（控制服务、发现、中继全部不可达），A→B:22 真实 SSH（OpenSSH）与 B→C:8443 模型 API（HTTPS）各 100 轮。每轮先确认业务在跑，再由目的端撤回、再批准恢复。四个时点都从撤回命令开始计：
   - 执行完成：撤回命令返回；
   - 最后交付：目的端最后一次收到业务数据（SSH 为会话输出、模型 API 为访问日志），负数表示最后一次交付早于命令开始；
   - 首次发出：目的端 `qiao0` 上第一个发往来源端控制端口（4243）的 SYN；
   - 对端验签更新：来源端 qiaod 日志“已采用对端送来的对象…kind=拒绝或撤回”。

   每轮明细见 [`lab/interrupt-t06.csv`](lab/interrupt-t06.csv)。

      | 业务 | 执行完成 | 最后交付 | 首次发出 | 对端验签更新 |
   |---|---|---|---|---|
   | SSH A→B:22（100 轮） | 16 / 21 / 28 | −5 / 8 / 13 | 13 / 17 / 24 | 18 / 24 / 28 |
   | 模型 API B→C:8443（100 轮） | 15 / 19 / 27 | −4 / 8 / 17 | 12 / 15 / 24 | 16 / 21 / 29 |

   单位毫秒，P50 / P95 / 最大。NFR-03 要求本机执行 P95 ≤ 1 秒，两种业务都满足。修掉“通知要等下一次探测”之前，同一脚本 5 轮的“首次发出”中位数约 400 毫秒、模型 API 最长约 1 秒（实验网探测周期 1 秒）。

9. **秘密**：证据目录里没有 API 令牌与解锁材料；B 的 qiaod 日志里没有秘密。B 的 qiaod 完整日志 8103 行不入库（行数与 SHA-256 记在 `interrupt_lab.txt`）；[`lab/interrupt-b.qiaod.log`](lab/interrupt-b.qiaod.log) 是去掉上游每次换规则都刷的三类 INFO 行（逐条防火墙规则、防火墙已换、证书已重读）的副本。

### 2.2 单元测试

`make all`、`make race` 通过。新增或改动：

- `internal/grants`：`TestRefuseHeldUntilWritten`、`TestRefuseHeldMemoryOnlyAndClearedByApprove`、`TestRefuseRevisionCheck`、`TestCancelHeldUntilWritten`、`TestNoticeDelivered`、`TestWallHigh`（写失败用 SQLite 触发器模拟“磁盘已满”）。
- `internal/tunnel`：`TestGateDeadlineAndControlPort`；`TestSetRulesOrderAndBlock` 增加截止与续期。
- `cmd/qiaod`：`TestClockWatch`（往回拨、往前跳、休眠不算跳变）。
- `third_party/nebula`：`TestQiaoRelaysNotRewrittenWhenUnchanged`（竞争检测下运行）。`make upstream-check` 通过；`make upstream-test` 除 `udp` 包两项需要 IPv6 的测试外全部通过（与 M0-D 记录相同）。
- 托盘：`test_halt`（“全部暂停”的托盘状态、底栏、事件行、通知等级，锁屏时不带原因）。

## 3. 已从源码核实

- 闸门按包取墙上时钟比对截止；截止为 0 即拒绝。只有截止变化时只换闸门、不重载上游配置（渲染上游配置时不看 `Until`）。续期后规则缓存键变化，闸门随之更新。
- 对端控制端口单独放行，不受截止约束：证明过期后仍能送达拒绝与撤回通知（规格 L387）。只放行控制端口，不放行业务端口。
- 没写进库的拒绝、撤回与取消只在内存：服务在重写成功前重启，库里仍是旧状态；若重启时库仍写不进，启动探测让业务全部暂停（第 7 步 (a)）；若库打不开，qiaod 拒绝启动（第 7 步 (b)）；若重启时库已可写，按库里的批准恢复——这就是命令里“若服务在此之前重启，请再操作一次”的情形。
- 时钟失信后，只有在检测到跳变之后才开始的同步取得的证明能解除；之前已经在路上的同步结果不算（`syncGen`）。
- 转发：B 解密后，内层目的不在 B 的证书网络里的包被上游防火墙丢弃（`firewall.go` 的 `ErrInvalidLocalIP`），到不了闸门；闸门对目的地址另有一道检查（`gate.allowIn` 的 `DropInDst`），由单元测试覆盖。
- `make build` 用 `go version -m` 确认 `bin/qiaod` 不带 `qiaofault` 标签；`make lint` 对带标签的构建也跑 `go vet`。

## 4. 尚待验证（真机）

- **时钟往回拨、往前跳**：容器里改墙上时钟会影响整台虚拟机，实验网不做，只有单元测试。
- **真实文件系统写满**：实验网用 tmpfs。ext4 的保留块、其他系统上 SQLite 的 `-shm` 行为可能不同；第 7 步 (b) 的“拒绝启动”在真机上也要看一次。
- **T06 的时点在真机上的数值**：不同 CPU、Wi-Fi 与真实 SSH、模型服务。
- **托盘上的“全部暂停”与“未完成”**：只在虚拟显示里跑了界面冒烟。
- 休眠唤醒后按截止拒绝：第 4 批在实验网用冻结进程做；真机休眠仍待验。

## 5. 本批涉及的用例

| 用例 | 结论（本批） | 说明 |
|---|---|---|
| T31 收紧途中中断 | 通过（netns） | 三处中断边界、收紧途中、通知出队前、来源端取消途中；写库失败与库写不进时重启 |
| T06 本地否决与主动通知 | 通过（netns，G 断开） | 四个时点齐全，执行与最后交付 P95 在 1 秒内；真机数值待验 |
| T07 撤销与断网（时钟部分） | 证据不足 | 只有单元测试；实验网未执行（原因见第 4 节） |
| CL-04 开启转发 | 通过（netns） | 失陷的 A 把内层目的为第三方的包送到 B，第三方收不到 |

## 6. 下一批输入

第 2 批：路径诊断与控制面失联（控制面离线与安全截止、签名器停机提示、UDP 全断的诊断），回切冷却与探测频率上限（补充与勘误第 2 节的澄清），网关会话空闲回收，控制通路 TLS 只用混合组（ADR 0023）。


# 第二批：路径诊断、控制面失联、回切冷却

关联：NET-01（规格 L383）、PRIV-01（L326～328）、故障表（L385～391）、GW-02（空闲超时）、CRY-03；T26、T32、T23；NFR-04、NFR-06。负责人已定的两条（2026-12-09）在本批落地：控制通路 TLS 只用混合组（[ADR 0023](../../adr/0023-控制通路只用混合后量子密钥交换.md)），回切按“冷却后一次经认证的应答即切回”（[补充与勘误](../../spec/补充与勘误.md) C8）。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 回切冷却与探测频率上限：直连会话被判失效、或被经中继的会话顶替之后 30 秒内不向对端候选地址发测试包；之后 5 秒起翻倍、上限 20 秒；回到直连即清零。只在“发测试包”前加检查 | `third_party/nebula/qiao_promote.go`（新）；`interface.go`、`hostmap.go`、`connection_manager.go`（非受保护文件，只加检查与记账）；`internal/tunnel/config.go` 渲染 `qiao.promote_*`；`qiaod --promote-cooldown`、`--promote-interval-max` |
| 两条路径都不通时退避重试：qiaod 对每个不通的对端从探测周期起翻倍，上限 8 秒 | `cmd/qiaod/loop.go`（`retryPeer`、`backoff`、`tick`）；`qiaod --retry-interval-max` |
| 每对设备的失败原因与重试状态 | `cmd/qiaod/loop.go`（`whyNone`）；`ipc.Peer.Reason`、`Retry` |
| 控制面离线与安全截止、签名器可能停机、中继健康、没有可用数据路径 | `cmd/qiaod/local.go`（`health`）；`ipc.Status` 的 `control`、`signer`、`proof_issued_at`、`relay`、`no_data_path`；共用文字在 `internal/ipc/health.go` |
| 网关在同步应答里报告是否开启中继（不签名，只作显示） | `control.SyncResponse.RelayOff`；`gateway/sync.Service.SetRelay`；`cmd/qiao-gateway/main.go` |
| 显示：`qiaoctl peers`（终端与非终端）、卡片的数据路径、`doctor` 的数据路径与状态证明两项、托盘（图标状态、悬停、底栏、设备页） | `cmd/qiaoctl/render.go`、`main.go`、`grants.go`；`internal/doctor/doctor.go`；`desktop/qiao_tray/model.py`、`window.py` |
| 网关会话空闲回收：10 分钟没有经认证的包即回收，连同记下的候选地址 | `internal/tunnel/config.go`（网关渲染 `tunnels.drop_inactive`）；`gateway/conf.TunnelIdle` |
| 控制通路 TLS 只用 X25519MLKEM768，客户端与控制服务两边显式设定；`doctor` 显示实际协商结果 | `control.TLSGroups`、`ServerTLS`、`NewClient`；`cmd/qiao-gateway/main.go`；ADR 0023 |
| 实验网脚本与工具 | `test/integration/m2b/failover_lab.sh`（新）；`lib/probewatch.py`（在物理口上按 Nebula 头分类记包） |

接口：本机接口 `GET /v1/status` 增加 `relay`、`control`、`proof_issued_at`、`signer`、`no_data_path`，`Peer` 增加 `reason`、`retry`（`api/openapi/local-v1.yaml`）。设备接口的同步应答增加 `relay_off`（`api/openapi/v1.yaml`）。参数登记在 [dev/10](../../dev/10-部署参数与默认值.md)（回切冷却、经中继时的直连探测间隔、不通对端的重试间隔上限、网关会话空闲回收、控制通路 TLS 密钥交换组）。没有新增依赖。`third_party/nebula/` 改了三个非受保护文件、新增两个 `qiao_*.go`，登记在 `CHANGES.md` 第 3、7、8 节；`make upstream-check` 通过。

### 修掉的缺陷

1. **`tunnel.Tuning` 从没真正传入**：qiaod 与网关构造隧道时没有给 `Tuning`，配置渲染总用默认值；不足 1 秒或不是整秒的值被静默截断。现在由 qiaod 与网关传入，越界即拒绝（`check`），qiaod 的四个相关参数不足 1 秒拒绝启动。
2. **经中继时每 16 个包就向直连地址探测一轮**，没有冷却：业务流量大时每秒几十轮，直连时断时续时路径来回切换（NET-01“设回切冷却时间以避免路径反复切换”、PRIV-01“限制探测频率”）。见第 2.1 节第 1、2、8 步。
3. **两条路径都不通时没有退避**：qiaod 对需要连通的对端每个探测周期（默认 5 秒）都重试，不论多久没通（规格 L328“退避重试”）。

### 回归测试的一处调整

M1-B 的 `paths_lab.sh` 第 3、6 步原来在恢复直连后只发约 30 秒业务流、等 40 秒。有了回切冷却，从直连失效算起 30 秒内不探测直连，而上游只在发包时探测，第 6 步因此没赶上（业务流先停了）。改为业务流持续到切回为止、最多等 60 秒，判定不变。改后全部通过（第 3 步 20.6 秒、第 6 步 27.9 秒切回）。

## 2. 已运行验证（netns）

### 2.1 实验网

`test/integration/m2b/failover_lab.sh`（新增），输出 [`lab/failover_lab.txt`](lab/failover_lab.txt)，`ROUNDS=20`、`R6=10`，57 项全部通过。证明寿命用 2 分钟（签名器每 30 秒续签），以便第 4、5 步等到期。

业务全程在跑：A→B:22 真实 SSH（OpenSSH，会话里每 20 毫秒一行），B→C:8443 模型 API（HTTPS，每 50 毫秒一次），A→B、A→C 的 TCP 长连接。“断直连”是在接收一侧的入口丢弃，发出的包在物理口上仍看得见（第 8 步要数）。执行顺序 1、8、2、7、3、6、5、4。

1. **直连 → 中继 → 冷却后回切，20 轮**（A↔B、B↔C 同时在入口丢弃对方的隧道包，约 12 秒后放开）。每轮的时刻见 [`lab/failover-rounds.csv`](lab/failover-rounds.csv)；从断开算起：
   - 转入中继：P50 9915 / P95 10964 毫秒（上游存活检查 3 秒一次、判死再等 3 秒，再建经中继的会话）。
   - 回到直连：P50 39761 / P95 40982 毫秒，最小 37964。冷却从判定直连失效起算，判定本身约 10 秒，所以回切在断开后约 40 秒；20 轮里没有一轮在转入中继后不到 27 秒就回切（容差 3 秒，因为冷却起点略早于看到中继）。没有改任何配置，全程自动。
   - 业务最长中断：模型 API P50 9521 / P95 10576 毫秒，与转中继的时间一致；SSH P50 13290 / P95 13353 毫秒，长出约 3 秒，是 TCP 重传退避（路径恢复后要等到下一次重传）。同一个 SSH 会话经历 20 轮切换始终没有断开。
   - 第 1 轮在中继上由 B 撤回 A→B:7201：长连接不再交付，撤回通知经中继送达 A；重新申请、批准后在中继上恢复。中继时 `peers` 与卡片显示“经自有网关中继（本机观察）”（[`lab/failover-peers-relay.txt`](lab/failover-peers-relay.txt)）。
8. **探测频率**（A↔B 直连断开 100 秒，在 A 的物理口上按 Nebula 头分类记发往 B 底层地址的包，[`lab/failover-probes.txt`](lab/failover-probes.txt)）：94.5 秒内握手 2、业务 24、打洞 2、测试包 6。转入中继前有 1 个测试包（上游判定直连失效前的存活检查，不受冷却约束）；转入中继后 27 秒内 0 个；之后各轮在转入中继后 28.9、34.0、44.1、64.2、84.3 秒，间隔 5.1、10.1、20.1、20.1 秒。改动前经中继时每发 16 个业务包就探测一轮，没有冷却。
2. **直连抖动**（断 8 秒、通 4 秒，共 72 秒）：A 看 B 转入中继 1 次，切回直连 0 次（上限 3 次；不冷却时每个 4 秒的连通窗口都会切回）。SSH 会话仍在交付。
7. **T23 只走中继的显示**（A↔C 断直连）：`qiaoctl show` 卡片写“数据路径 经自有网关中继（本机观察，自 …）”（[`lab/failover-card-relay.txt`](lab/failover-card-relay.txt)）；托盘显示模型的卡片与设备页写同样的话和来源。
3. **只停中继**（G 的隧道端口不通，控制服务照常；A↔B 直连，A↔C 只靠中继）：
   - 只靠中继的 A↔C 在 9.4 秒后显示“没有可用数据路径”，长连接不再交付；已建直连 A↔B 的长连接与 SSH 照常。
   - A 分别显示：中继不通、控制面在线；到 C 的原因“直连没有建立；到网关隧道不通，无法中继”，每 2 秒自动重试（还在退避的起点）；到 B 仍是直连，不诊断为没有可用数据路径。
   - G 的隧道恢复后 1.6 秒 A↔C 经中继恢复。
   - 网关按配置不提供中继时，A 显示“网关没有开启中继”，到 C 的原因同此（[`lab/failover-peers-norelay.txt`](lab/failover-peers-norelay.txt)）；重新开启后恢复。
6. **只通 HTTPS**（A 的物理口丢弃全部 UDP）：
   - 8.0 秒后 A 诊断为没有可用数据路径；控制面显示在线；到 B 的原因同上，退避到每 8 秒重试。
   - `qiaoctl peers` 写明“首版不能只靠 HTTPS 组网”，没有一处写“已连接”（[`lab/failover-peers-https.txt`](lab/failover-peers-https.txt)）；`doctor` 控制通路通过、数据路径失败（[`lab/failover-doctor-https.json`](lab/failover-doctor-https.json)）；托盘为“连接受限”，图标、悬停与底栏都没有“已连接”。
   - 只通 HTTPS 时 A 本机撤回 B→A:7203 照常，通知在路径恢复后送达 B。
   - 放开 UDP 后 511 毫秒重连直连，诊断随之消失。再做 10 轮“只通 HTTPS 20～28 秒 → 放开”：每轮都自动重连，P50 994 / P95 1195 / 最大 1195 毫秒（[`lab/failover-reconnect.csv`](lab/failover-reconnect.csv)）。
5. **签名器停机**：
   - 停机 56 秒后 A 显示签名器可能停机（证明签发距今超过寿命的一半），`peers` 写明多久没续签、还剩多久业务全部暂停（[`lab/failover-peers-signer.txt`](lab/failover-peers-signer.txt)）；`doctor` 的状态证明一项失败并写明；托盘悬停写明。
   - 停机期间 B 撤回 A→B:7201，立即停止，A 收到通知。
   - 截止前 SSH 照常；到截止停流，最后一行比截止时刻早 11 毫秒；A 显示证明不可用、业务全部暂停。
   - 签名器恢复后自动取得新证明，SSH 恢复；已撤回的 A→B:7201 没有复活。
4. **G 整机断开并超过证明寿命**：
   - 断开 36 秒后 A 显示控制面离线（连续 3 次同步失败），`peers` 写明安全截止与剩余时间（[`lab/failover-peers-offline.txt`](lab/failover-peers-offline.txt)）；不对签名器下结论；托盘悬停写明。
   - 断开期间已建直连 A↔B 的 SSH 与长连接继续；B 直接把撤回通知发给 A；A 重新申请、B 批准，在直连上恢复（证明仍有效）。
   - 到安全截止停流：SSH 最后一行比截止时刻早 13 毫秒，长连接也停了。
   - G 恢复 2 秒后自动补取，控制面在线、证明有效，业务自动恢复。

最后核对证据目录里没有 API 令牌与解锁材料，qiaod 与网关日志里没有秘密，本机接口的状态不含对端真实地址。

### 2.2 单元测试

`make all`、`make race`、`make docs-check`、`make upstream-check`、`make tray-gui-test` 通过；`make upstream-test` 除 `udp` 包两项需要 IPv6 的测试外全部通过（与 M0-D 记录相同）。新增或改动：

- `third_party/nebula`：`TestQiaoPromote`（冷却、翻倍、上限、回到直连清零、各对端分开计、不配置时与上游相同、读配置键）。
- `internal/tunnel`：`TestRenderIsFixedAndMinimal` 增加 `qiao.promote_*` 只给端点、`tunnels.drop_inactive` 只给网关、越界值被拒。
- `internal/control`：`TestControlTLSHybridOnly`（本客户端对本服务协商 TLS 1.3 · X25519MLKEM768；只给经典组的客户端、只给经典组的服务都握手失败；Go 默认配置的客户端协商混合组；`GODEBUG=tlsmlkem=0` 降不了本客户端）。
- `internal/gateway/sync`：`TestSyncReportsRelayOff`。
- `cmd/qiaod`：`TestBackoff`、`TestHealth`（9 种状态组合）。
- `cmd/qiaoctl`：`TestPeersTTYHealth`；`internal/doctor`：`TestHealthDiagnoses`。
- 托盘：`test_health`（只通 HTTPS、控制面离线、签名器可能停机、中继关闭时的图标状态、悬停、底栏与设备页）。

### 2.3 回归

`test/integration/m1b/paths_lab.sh` 全部通过（输出在 scratchpad，未替换 M1-B 的证据；脚本的调整见第 1 节）。

## 3. 已从源码核实

- 冷却只约束本端发起的测试包。对端从直连地址送来一次经认证的包，本端就切回直连（`outside.go` 的漫游处理，受保护文件，未改）。两端都按同一规则冷却，所以冷却期内路径不会被拉回；“持续可达”按补充与勘误 C8 的读法。
- 测试包只在有业务包要发时才可能发出（上游在发包时调用 `TryPromoteBest`）。没有业务流量时不探测，也就不切回；下一次有流量时按冷却与间隔探测。
- 直连失效的记录有两个入口：存活检查判定直连会话失效（`connection_manager.go`），经中继的会话顶替直连会话（`hostmap.go`）。会话回到直连时清零（`hostmap.go` 的 `TryPromoteBest`）。记录按对端组网地址存放，条数不超过成员数。
- 业务流量触发的握手（上游每次 10 次、约 5.5 秒）不受 qiaod 退避约束；qiaod 的退避只管它自己发起的探测。
- “可经网关中继”是端点结合两件事给出的：网关在同步应答里说开着中继（不签名，只作显示，不参与任何判定），且本机到网关隧道是通的。中继与网关隧道是同一进程、同一端口，所以“只停中继”在实验网里等同网关隧道端口不通；“网关没有开启中继”另由配置给出。
- 控制面离线的判定是连续 3 次同步失败；离线时不对签名器下结论（`unknown`）。签名器可能停机的判定是控制面在线、证明签发距今超过寿命的一半（签名器默认在寿命的 1/3 续签；实验网寿命 2 分钟、每 30 秒续签）。
- “没有可用数据路径”的判定是：控制面在线、到网关隧道不通、没有任何直连对端。只要还有一条直连就不诊断为它（第 3 步）。
- 控制通路 TLS 的显式组列表绕过 `GODEBUG=tlsmlkem=0`（Go 只用这个开关改默认列表）。网站服务没有改，浏览器各自协商。

## 4. 尚待验证（真机）

- 真实 NAT 与 Wi-Fi 下的回切：实验网是同一网桥上的入口丢弃，没有 NAT 映射；冷却与探测间隔对 NAT 映射过期的影响放在第 4 批。
- 实验网 RTT 不到 1 毫秒；NFR-04 规定的是 50 毫秒 RTT 下的重连。第 4 批加 netem。
- 托盘上的新提示：只在虚拟显示里跑了界面冒烟，真实桌面的悬停与通知待验。
- 浏览器到网站的 TLS 协商：第 5 批。

## 5. 本批涉及的用例

| 用例 | 结论（本批） | 说明 |
|---|---|---|
| T26 网络和控制面故障 | 部分通过（netns） | 直连失效转中继、冷却后切回（20 轮 P95）、单独停中继、网关整机离线超过租约后停流、只通 HTTPS、签名器停机都已做，业务是真实 SSH 与模型 API；撤回在各阶段有效。Wi-Fi 换网与唤醒在第 4 批 |
| T32 自动选路、出站隐私与审计 | 部分通过（netns） | 同一份配置下直连 → 中继 → 直连，两条都断时显示不可达并退避重试、恢复后自动重连，撤回在切路后有效。实际出站、DNS、中继观察与流审计的记录在第 4、5 批 |
| T23 我的授权与身份可见性（仅有中继） | 通过（netns） | 只做了“仅有中继”这一种情况；服务停机、对端陈旧、策略被拒不在本批 |
| NFR-04 网络恢复后重连 P95 ≤ 10 秒 | 通过（netns，RTT 不到 1 毫秒） | 10 轮 P95 1195 毫秒；50 毫秒 RTT 下的数值在第 4 批 |
| NET-01 只通 HTTPS 时的诊断 | 通过（netns） | 不宣称已组网；本机撤回照常 |

## 6. 下一批输入

第 3 批：存储故障分类（网关存储故障不再报成凭据问题）、审计队列满的提示、中继按节点限速（补充与勘误第 2 节写中继配额的澄清）、网关总览的健康信息；`overload_lab.sh`。

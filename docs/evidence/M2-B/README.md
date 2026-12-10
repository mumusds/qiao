# M2-B 失联与长期保密业务：交接记录

任务卡见 [07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)。本卡范围大，分五批做；本记录按批次追加，尚未做的批次见任务卡里的分批表。

所有结果来自开发容器里的模拟环境（单元测试与 netns 实验网）。**没有任何一项是真机结果**。

负责人 2026-12-09 已定的三条约束（控制通路 TLS 只用混合组、中继配额的做法、回切的做法）见任务卡；分别在第 2、3 批落地。

- [第一批：收紧途中中断、截止与时钟](#第一批收紧途中中断截止与时钟)
- [第二批：路径诊断、控制面失联、回切冷却](#第二批路径诊断控制面失联回切冷却)
- [第三批：存储、审计与过载](#第三批存储审计与过载)
- [第四批：底层网络](#第四批底层网络)
- [第五批：长期保密核对与收尾](#第五批长期保密核对与收尾)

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


# 第三批：存储、审计与过载

关联：T12（存储与过载）；GW-02（中继按节点限速）、GW-06（网关健康）、AUD-04 与规格 L322（审计队列）、规格 L279（持久写入失败）；勘误 D3、ADR 0010。负责人已定的中继配额做法写成 [补充与勘误](../../spec/补充与勘误.md) C9。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 存储故障归类：SQLite 的 FULL、IOERR、READONLY、CANTOPEN 与系统调用的 ENOSPC、EDQUOT、EROFS、EIO 归为存储故障；库记下写入健康（有写不进的即故障，最近一次写不进满 1 分钟、又写进一次才算恢复） | `internal/store/health.go`（新）；`store.Update` 记账 |
| 网关的库写不进时，设备调用、签名器推送、入网与管理调用回 503 `storage_unavailable`，不再说成凭据无效或内部错误 | `gateway/sync`（`deviceAuth`、`internalErr`）、`gateway/enroll`（`toAPIError`）；`control.CodeStorage` |
| 端点显示存储故障：“网关存储故障”（控制面仍在线、不对签名器下结论、写安全截止）与“本机库写不进”（新的申请与批准暂停，拒绝、阻断与撤回照常）；事件 `storage` | `cmd/qiaod`（`storageState`、`health`）；`ipc.Status.Storage`；`qiaoctl peers`、`doctor`、托盘 |
| 签名器的库写不进：不签、写明原因（开始与恢复各一行）、进程不退出，恢复后接着签 | `admin.Signer.persisted`；`cmd/qiao-admin` 的签名循环 |
| 审计队列的三种情况与处置：本地已无法记账、中央积压、即将满；队列满时本机接口错误码 `conflict`（命令行退出码 6）；事件 `audit`；到提醒线先删网关已确认的最旧批次 | `ipc.AuditText`；`grants.AuditStatus.Backlog`、`AuditPrune`；`cmd/qiaod`（`auditFails`）；`qiaoctl peers`、`doctor`、托盘 |
| 中继按节点限速：每节点一个字节令牌桶（默认 100 Mbit/s，桶深 100 毫秒），超出即丢弃并按节点计数；网关日志每节点每分钟至多一行，网站总览列出最近 10 分钟受影响的设备 | `third_party/nebula/qiao_relaylimit.go`（新）、`interface.go`；`internal/tunnel`（`Tuning.RelayRate`、`RelayDrops`）；网关配置 `relay_rate_mbit`；`cmd/qiao-gateway/relay.go`（新） |
| 网关总览的健康信息：存储故障横幅（写明全部设备停止业务的时刻）、签名器停推、证明已到期、中继限速受影响的设备；网关日志记存储故障与恢复 | `gateway/web`（`overviewPage`）、`web/templates/overview.html`；`gateway/sync.Service.Storage`、`Freshness`；`cmd/qiao-gateway/main.go` |
| 实验网脚本与工具 | `test/integration/m2b/overload_lab.sh`（新）；`lib/bulk.py`（经隧道的 TCP 吞吐）；`lib/lab.sh` 收尾时连同子孙进程一起结束 |

接口：本机接口 `GET /v1/status` 增加 `storage`，`audit` 增加 `backlog`，事件种类增加 `storage`、`audit`（`api/openapi/local-v1.yaml`）。设备接口与管理接口的错误码增加 `storage_unavailable`（HTTP 503，`api/openapi/v1.yaml`）。参数登记在 [dev/10](../../dev/10-部署参数与默认值.md)（中继限速、审计上限的清理顺序、存储故障的恢复判定）。没有新增依赖。`third_party/nebula/` 改了一个非受保护文件（`interface.go`）、新增 `qiao_relaylimit.go` 与它的测试，登记在 `CHANGES.md` 第 7、8 节；`make upstream-check` 通过。

### 修掉的缺陷

1. **网关磁盘满时设备一律收到 401 `device_auth`**：写不进一次性随机数就当成凭据无效，设备显示凭据问题，误导排查。改为 503 `storage_unavailable`；伪造的凭据仍按凭据无效拒绝。
2. **签名器一次没落盘，之后永久停签**：签发时拿库里的状态与内存里的状态比对，落盘失败后两者不一致，下一轮被判成“库被别人改过”（`ErrSignerStale`），签名器置恢复模式退出。改为与最近一次读出或写入成功的状态比对，落盘失败只是这一轮不签，恢复后接着签，序号不回退。
3. **审计日志传上去以后队列仍是满的**：已确认的批次要等保留期过了才删，G 恢复、日志传上去以后新的申请仍被拒。改为用量到提醒线时从最旧的已确认批次删起；未确认的一批不删。
4. **库写不进时网站登录态失效**：会话校验和顺延空闲期在同一个写事务里，写不进就整体失败、跳登录页，存储故障横幅谁也看不到。改为写不进时只读核对同样的条件，仍有效的会话照常可用、不顺延空闲期（只会更早失效）；已失效的照样拒绝。新登录要写库，磁盘满时登录不了。
5. **存储故障显示来回跳**：磁盘将满时大的写入（审计上传、状态推送）写不进，小的（一次性随机数）照样写得进；“最近一次写入”的健康记录被小写入清掉，网关日志与横幅漏报（实验网第一遍第 3 步网关日志没有存储故障）。改为最近一次写不进满 1 分钟、又写进一次才算恢复。

### 实验方法上的四处更正

1. S 的故障原先打算用“文件系统改只读”，理由是“签名器的库很少写，SQLite 会重用日志已占的空间，写满后照样写得进”。实测不对：只读重挂载在有文件以写方式打开时被内核拒绝（mount point is busy）；而日志没写满一轮之前每次提交都要追加，写满磁盘后照样失败。改为与 G、B 一样写满 tmpfs。
2. 写满之后签名器照常续签，第一遍第 4 步因此判为未通过。原因是续签同一份状态写入的内容与库里一字不差，SQLite 不改写相同的内容，提交不写任何新页，不需要空间。这是对的：状态没变时签名器不需要落盘。只有状态变了（新策略、撤销、入网）而落不了盘时才必须停签。第 4 步改为分三段核对（见下）。
3. 实验网收尾原先只结束记下的进程号。后台的 `( ssh … | python3 … ) &` 只记下外层子 shell，杀掉它会留下孤儿：A 上的 ssh 与 B 上 sshd 的会话进程一直挂着，前几遍各留下一组。改为连同子孙进程一起结束（`lib/lab.sh` 的 `kill_tree`，各卡的实验网脚本都用它）；留下的进程已清掉，证据这一遍是在干净的环境里跑的。
4. 第 8 步原先在停签名器后马上记下 A 的证明截止。签名器停下前几秒刚续签过的话，A 要到下一次同步才取到那份证明，真正的截止晚约 30 秒；于是记下的截止过后仍有交付、A 仍显示证明有效，判为未通过（出现过一遍）。签名器不为续签记日志，按它的启动时刻与 30 秒的续签间隔推算：A 记下的截止 23:51:29 对应 23:49:29 签发的那一份，下一次续签在停下前约 2.4 秒；A 在截止过后 3 秒仍显示证明有效，也说明它已取到更新的一份。据此判断是脚本记早了，不是数据面放过了截止。改为等 A 的截止连续两次读到相同（间隔 4 秒，长于同步周期）再记。同一遍里第 7 步报“1 毫秒恢复”：原先拿停网关后收到的第一行算恢复，网关进程退出前已在路上的行也算了进去；改为按停网关前后最长的一段空档算中断，空档结束算恢复。另外，第 8 步看网站导航角标原先放在 S 断开期间，而实验网的“浏览器”就在 S 上，打不开网站，前几遍都是空结果；移到 S 恢复之后。

## 2. 已运行验证（netns）

### 2.1 实验网

`test/integration/m2b/overload_lab.sh`（新增），输出 [`lab/overload_lab.txt`](lab/overload_lab.txt)，72 项全部通过。证明寿命用 2 分钟（签名器每 30 秒续签）。G、S、B 的状态目录各放在一个 tmpfs 上（48、48、24 MB），写满即磁盘满。

业务全程在跑：A→B:22 真实 SSH（OpenSSH，会话里每 20 毫秒一行），B→C:8443 模型 API（HTTPS，每 50 毫秒一次），A→B、A→C 的 TCP 长连接。每步结束时核对这些业务仍在交付（第 8 步到截止停流的那一段除外）。

1. **中继限速**（网关 `relay_rate_mbit = 8`，A↔C、B↔C 在入口丢弃对方的隧道包，只能经中继）：
   - A→B 直连 1318.11 Mbit/s，不受中继限速约束。
   - A→C 单独经中继 3.59 Mbit/s；A→C 与 B→C 同时经中继 3.64 与 3.56 Mbit/s：按节点各自限速，互不挤占。都在限值以内，只到限值的一半左右，原因见第 3 节（桶深）。
   - 网关日志按节点记丢弃，2 行（每节点每分钟至多一行）；网站总览列出“中继限速：2 台设备”node-a、node-b（[`lab/overload-overview-relay.html`](lab/overload-overview-relay.html)）。
   - 限速期间 A↔B 直连的 SSH、长连接与 B→C 的模型 API 照常。
2. **CPU 受限**（cgroup v1 `cpu.cfs_quota_us` 压到 5%）：
   - G 受限：A→C 经中继 3.65 Mbit/s，只是变慢或持平，没有超出限值；A 的同步照常，直连业务照常。
   - B 受限：B 撤回 A→B:7204，命令 13 毫秒返回（返回前已在闸门上封住），长连接停止交付；没有授权的 A→B:7299 照样不通；其他已允许的 A→B:7201 继续。
3. **G 磁盘满**：
   - A 显示“网关存储故障”（同步时网关回 `storage_unavailable`），控制面仍为在线、不对签名器下结论；`qiaoctl peers` 写明网关存储故障与安全截止（[`lab/overload-peers-a-gwfull.txt`](lab/overload-peers-a-gwfull.txt)），`doctor` 写明（[`lab/overload-doctor-a-gwfull.txt`](lab/overload-doctor-a-gwfull.txt)），托盘悬停写明。
   - 网关日志写明库写不进与处置；已登录的管理员打开网站总览，横幅写明网关存储故障与全部设备停止业务的时刻（[`lab/overload-overview-gwfull.html`](lab/overload-overview-gwfull.html)）。
   - 已建连接照常；B 的本机撤回 A→B:7205 照常生效。
   - 腾出空间后 1869 毫秒 A 不再显示存储故障；网关日志在 60665 毫秒记“已恢复”（最近一次写不进满 1 分钟、又写进一次才算恢复）；网站横幅消失。
4. **S 磁盘满**，分三段：
   - 状态没变：签名器照常续签，A 的证明签发时刻继续前进，签名器日志没有错误。续签同一份状态写入的内容与库里相同，SQLite 不写新页。
   - 这时发布新策略被拒，写明“存储故障：database or disk is full”；设备仍是原来那一版策略，没有半截生效。
   - 状态变了而落不了盘：先腾出空间，暂停签名器进程，发布新策略，再写满、让签名器继续。签名器停签并写明“签名器的库写不进…”，每 2 秒重试、日志只记一行，进程不退出（[`lab/overload-signer.log`](lab/overload-signer.log)）。停签 56 秒后 A 显示签名器可能停机与剩余时间（[`lab/overload-peers-a-sfull.txt`](lab/overload-peers-a-sfull.txt)）；网站总览写明“状态签名器已 … 没有推来新状态：全部设备将于 … 停止业务”（[`lab/overload-overview-sfull.html`](lab/overload-overview-sfull.html)）；新策略没有签出，设备仍是原来那一版；证明截止之前业务照常。腾出空间后 2333 毫秒自动续签，签出新策略、A 已采用，签名器日志记“签名器的库已恢复：继续签发”。业务一直没断。
5. **B 磁盘满**：
   - B 显示“本机库写不进”，`peers` 写明处置（[`lab/overload-peers-b-bfull.txt`](lab/overload-peers-b-bfull.txt)），托盘底栏有“本机库 写不进”一行。
   - 新的申请被拒：“存储故障：database or disk is full”。
   - A 撤回 B→A:7203：A 一侧立即封住，B 已连不上；通知等 B 能写库后补记。已建连接照常。
   - 腾出空间后 62521 毫秒恢复（同样是满 1 分钟、又写进一次才清除），B 补记了这次撤回。
6. **审计队列耗尽**（A 的 qiaod 以 `--audit-max-bytes 4096` 重启，G 停机）：
   - 重启前先开一个 A 一侧每 2 秒发保活包的 SSH 会话：A 的 qiaod 重启后 934 毫秒续上。原有的 SSH 会话（B 单向持续输出、A 一侧不发包）停住：见第 3 节；后面各步改用重开的会话。
   - 第 4 个申请后显示“审计队列即将满”（[`lab/overload-peers-a-auditwarn.txt`](lab/overload-peers-a-auditwarn.txt)）；第 7 个申请被拒，写明“审计队列已满”，退出码 6（本机接口错误码 `conflict`）。
   - A 的状态 `audit.full=true`，`peers` 写明“本地已无法记账”与处置（[`lab/overload-peers-a-auditfull.txt`](lab/overload-peers-a-auditfull.txt)）；托盘为连接受限（悬停写首要原因：G 停机），底栏“审计日志 本地已无法记账：新的申请与批准暂停”。
   - 队列满时批准也被拒；撤回不受队列限制：A 撤回 B→A:7206，B 已连不上。
   - G 恢复后日志传上去，1657 毫秒后队列不再满（已用 3043 字节），新的申请恢复可用。
   - “中央积压”（同步正常而审计上传连续 3 轮没被收下）在实验网造不出来，只有单元测试。
7. **网关重启**（A↔C 只走中继，其上跑一个真实 SSH 会话）：中断 8531 毫秒，停网关后 8523 毫秒恢复交付（含网关重启与重建中继），会话没有断；A→C 直连长连接不受影响。
8. **无管理员审批端**（S 整机断开）：
   - 新设备 D 提交入网申请，停在待批（退出码 3）；无人批准，再领取仍是待批，D 没有身份。
   - 证明截止之前业务照常；到截止停流，SSH 与模型 API 都不再交付，A 显示状态证明不可用。
   - S 恢复后 1315 毫秒各设备取得新证明，业务自动恢复；管理员打开网站，导航角标显示待审批的入网申请 1；批准 D，D 领到身份。
9. **默认中继限速**（网关去掉 `relay_rate_mbit`，读回默认 100 Mbit/s；A↔C 只走中继）：单流 15 秒 91.60 Mbit/s，在限值以内、不低于 NFR-04 的中继 50 Mbit/s；4 流同时合计 92.97 Mbit/s。实验网 RTT 不到 1 毫秒，50 毫秒 RTT 下的数值在第 4 批。

另外单独量了一次实验网 RTT 下的中继吞吐（scratchpad 的小脚本，不进证据目录）：网关不限速时单流约 1010 Mbit/s、4 流合计约 993 Mbit/s；默认 100 Mbit/s 时单流两次 91.7、91.6，4 流合计两次 91.6、92.1。

最后核对证据目录里没有 API 令牌与解锁材料，保存的网页里的防伪令牌已抹去，日志里没有秘密。

### 2.2 单元测试

`make all`、`make race`、`make docs-check`、`make upstream-check`、`make tray-gui-test` 通过；`make upstream-test` 除 `udp` 包两项需要 IPv6 的测试外全部通过（与 M0-D 记录相同）。新增或改动：

- `internal/store`：`TestStorageClassifiedAndHealth`（写满归为存储故障；一直写不进时保留最早的起始时刻；小写入成功不清除；不满 1 分钟不清除；约束冲突不算存储故障）。
- `internal/gateway/sync`：`TestHTTPStorageUnavailable`（库写不进时同步与签名器推送回 503 `storage_unavailable`；伪造的凭据仍按凭据无效拒绝；恢复后照常；`Freshness`）。
- `internal/gateway/auth`：`TestSessionStorageReadOnly`（库写不进时仍有效的会话照常可用、空闲期不顺延；过了空闲期照样拒绝）。
- `internal/gateway/web`：`TestOverviewHealth`（存储故障横幅、签名器停推、证明已到期、中继限速受影响的设备）。
- `internal/admin`：`TestSignerStorageFailureResumes`（落盘失败两次都报存储故障、不报 `ErrSignerStale`；恢复后签出下一个序号）。
- `internal/grants`：`TestAuditPruneMakesRoomFromAcked`（到提醒线先删已确认的最旧批次，未确认的不删）。
- `third_party/nebula`：`TestQiaoRelayLimitBucket`（令牌桶、按节点分开、空闲清理、速率 0 不限）、`TestQiaoRelayLimitForwarding`（超额的中继包在排进发送批之前丢弃、记在发送方名下，额度内的原样转发）；`cmd/qiao-gateway`：`TestRelayWatch`。
- `cmd/qiaod`：`TestHealthStorageAndBacklog`（7 种组合）；`internal/doctor`：`TestHealthDiagnoses` 增加存储与审计；`cmd/qiaoctl`：`TestPeersTTYHealth` 增加网关存储故障、本机库写不进与中央积压。
- 托盘：`test_storage_and_audit`（图标状态、悬停、底栏、通知）。

## 3. 已从源码核实

- 中继限速在网关转发中继包的位置：发送方会话的密钥验过这个包、为目的方重新加密之后，排进发送批之前。所以限的是转发出去的带宽，不是网关花在这些包上的 CPU；建中继的请求在受保护的 `relay_manager.go` 里，不受限（补充与勘误 C9）。按发出这个包的节点计，节点由外层头里的中继索引查出，这个索引随包一起认证过。限速表按成员数有界，1 分钟没有中继流量的节点项清掉。
- 限速是丢弃不是排队。TCP 在限值附近按丢包退让；桶深小时线速成批发出的段整批被丢，吞吐只到限值的一半左右（第 1 步，8 Mbit/s 桶深 100 KB）；默认 100 Mbit/s 桶深 1.25 MB，单流接近限值（第 9 步）。
- 状态没变时签名器续签同一份状态：写入的内容与库里相同，SQLite 不写新页（实验网第 4 步第一段与独立的 SQLite 小实验都核对过）。签名器每 2 秒看一次登记簿，状态变了才需要落盘；落不了盘就停签，设备在最近一份证明的截止时间停止业务。
- 存储健康只影响显示与日志：网关日志、网站横幅、端点的“本机库”一行；业务放行只看授权、证明与证书的截止，不看它。
- 库写不进时网站的会话只读核对：账号未停用、未过最长寿命、完整会话未过空闲期、角色有效，与正常路径同一套条件（`loadSession`）。
- qiaod 重启后，上游防火墙的连接跟踪随进程清空。已建的 TCP 会话里若只有对端在发（SSH 会话里只有服务端在输出、本机一侧不发保活），对端的包要等本机再发一个包、重新记下这条连接后才被当作应答放行；本机一侧定期发包的会话在下一次发包后续上（第 6 步）。这是默认拒绝的结果，没有放宽；长时间单向输出的 SSH 会话建议开 `ServerAliveInterval`。在 scratchpad 里单独复现过：带 2 秒保活的会话 2.1 秒续上，不发包的会话 30 秒里收不到一行。
- 审计队列满时只拒新的申请与批准；拒绝、阻断、撤回不受队列上限限制，照常生效（规格 L322）。

## 4. 尚待验证（真机）

- 真实磁盘的“将满”与读写出错（实验网用 tmpfs 写满；只读与 I/O 错误只做了单元测试）。
- 网关在真实链路上的中继吞吐与 CPU：实验网 RTT 不到 1 毫秒，没有 NFR-04 规定的 50 毫秒 RTT（容器内核没有 netem，第 4 批自写延迟工具补测）。
- 托盘上的新提示：只在虚拟显示里跑了界面冒烟。

## 5. 本批涉及的用例

| 用例 | 结论（本批） | 说明 |
|---|---|---|
| T12 签名器或磁盘故障、过载 | 部分通过（netns） | G、S、B 磁盘满，审计队列满，CPU 受限，无管理员审批端，网关重启，中继限速都已做，业务是真实 SSH 与模型 API。真实磁盘的只读与读写出错只有单元测试；50 毫秒 RTT 下的中继吞吐在第 4 批 |
| GW-02 中继按节点限速 | 通过（netns） | 第 1、2、9 步；配额的做法按补充与勘误 C9 |
| GW-06 网关健康 | 通过（netns） | 存储故障横幅与日志、签名器停推、中继限速受影响的设备；证书到期与队列水位是已有项 |
| AUD-04、规格 L322 审计队列 | 部分通过（netns） | 本地已无法记账、即将满、上传后自动腾出空间已在实验网做；“中央积压”只有单元测试 |
| 规格 L279 持久写入失败 | 通过（netns） | B 的库写不进时 A 的撤回照常、B 补记；签名器落不了盘时不签、新策略不生效 |

## 6. 下一批输入

第 4 批：底层网络——双 NAT、映射过期、换网、休眠唤醒、低 MTU 与丢包、运行中网段冲突、T29 分流；50 毫秒 RTT 用自写的 NFQUEUE 延迟工具（容器内核没有 netem），补测 NFR-04 的重连 P95 与默认中继限速下的吞吐。

# 第四批：底层网络

关联：T26（底层网络变化与路径）、T29（分流）；NET-01、NFR-04（50 毫秒 RTT 下的重连与中继吞吐）、NFR-06（双 NAT、映射过期、换网、低 MTU 与丢包、休眠唤醒）、CL-02（切网检查）；规格 L220（入网、启动、唤醒和网络变化时检查组网网段冲突）、POL-05（唤醒后先检查截止）。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 运行中重查组网网段冲突：qiaod 每个周期读本机接口地址与路由，摘要变了就重查；冲突范围内的对端暂停组网通信（从业务规则里去掉，新批准的规则暂不签生效回执），发往它们的明文由出站保护挡住；冲突消失后自动恢复 | `cmd/qiaod`（`checkNets`、`noteNets`、`netsKey`、`dropConflicted`、`inConflict`）；`preflight.LocalNets`、`FindConflicts` |
| 冲突的显示：状态 `conflict` 写明接口与前缀，配一句后果与改法；事件 `conflict`；`qiaoctl status`、`peers`、`rules`、托盘（连接受限、底栏“组网网段”一行、通知）；`doctor` 的 `overlay-conflict` 一项是已有的 | `ipc.Status.Conflict`、`ipc.ConflictText`、`ConflictFix`；`grants.EvConflict`；`qiaoctl`；`desktop/qiao_tray/model.py` |
| 本机网络变了（换网、NAT 后地址变了）立即重新通告本机地址、让已有隧道重新打洞，不等下一轮 | `tunnel.Tunnel.Rebind`（上游 `Control.RebindUDPServer`） |
| 实验网的固定时延工具：从 NFQUEUE 取包，按到达时刻推迟固定时长后放行，只用原始 netlink；容器内核没有 netem | `test/tools/delayq`（新，只供实验网，不进发行包） |
| 实验网脚本与辅助 | `test/integration/m2b/underlay_lab.sh`（新）；`lib/udpprobe.py`（新：用户态 RTT、乱序、大包）；`lib/modelapi.py` 增加 `POST /v1/upload`（读完正文、回 SHA-256）；`lib/lab.sh` 可按节点指定隧道监听地址 |

接口：本机接口 `GET /v1/status` 增加 `conflict`，事件种类增加 `conflict`（`api/openapi/local-v1.yaml`）。没有新增参数与依赖（`delayq` 只用已有的 `golang.org/x/sys/unix`）。没有改 `third_party/nebula/`。

### 修掉的缺陷

1. **`qiaoctl events` 的输出不是终端时（管道、重定向），第三批新增的 `storage`、`audit` 两种事件种类是空的**：非终端输出另有一份种类对照表，第三批只加到了终端那份里。改为两处共用一份（`eventKindText`），本批的 `conflict` 也只加一处。

### 实验方法上的更正

1. **时延只能加在收包一侧**：起初在发包一侧（POSTROUTING）推迟本机发出的包，单条 TCP 只有 1.81 Mbit/s。包在队列里仍算发送套接字的，TCP 的小队列限制（TSQ）只许两三个包在下层排队。改为两端都在收包一侧（PREROUTING）推迟：A 收的全部、G、B、C 收的来自 A 的各 25 毫秒。ping 用网卡收包时打的时间戳，本机收包一侧的推迟算不进去，只显示一半（约 26 毫秒），RTT 改在用户态量。
2. **映射过期那一步原先过不了期**：起初只在 r1 的转发钩子丢 A 发出的 UDP。对端发来的包（SSH 下行、长连接回程）照样经过 r2、r1 的连接跟踪，每个包都刷新映射。改为在连接跟踪之前（prerouting −300）双向切断。
3. **运行中冲突一步的两处脚本错误**：冲突接口删掉后，接口上的抓包进程报 “Network is down” 退出，没写出结果，脚本中止。改为先让抓包收尾再删接口。`qiaoctl peers` 的输出不是终端时格式不同，原先按终端格式核对，没对上。
4. **计数比较有竞争**：第 5 步（冲突）与第 10 步（唤醒）原先在事件之前记下对端的收包计数，事件之后比较。事件之前已在路上的包会在稍后几毫秒落地，第二遍各多出一个，判为未通过。按落地时刻核对：冲突一步在冲突生效后再记计数，并给出最后一个包相对加冲突地址的落地时刻；唤醒一步按 B 最后一次收到的时刻与唤醒时刻比较。两处的抓包都没有明文标记，证明多出的那个包是事件之前经隧道送出的。
5. **长时间断网之后，SSH 要等 TCP 的下一次重传才续上**：第二遍第 2 步做完 10 轮“只通 HTTPS”之后，SSH 会话 5 分钟没有新行，隧道却每轮 1 秒内就重连了。B 端 sshd 的连接是 `rto:120000 backoff:10`：连续断网里重传按指数退避到上限 120 秒（Linux 的 TCP_RTO_MAX），上一次重传正好落在最后一轮断网里。在 B、A 两端的组网口上抓包，到下一次重传（隔 120 秒）时数据直接送达，会话原样续上，没有重连。唤醒一步（A 冻结约 2.5 分钟）也是同样情况。脚本改为最多等 140 秒，单独记 SSH 续上用的时间与当时 B 端的重传状态；隧道本身的恢复改看 A 一侧在发的长连接（A 每 20 毫秒发一次，退避短）。

## 2. 已运行验证（netns）

### 2.1 实验网

`test/integration/m2b/underlay_lab.sh`（新增），输出 [`lab/underlay_lab.txt`](lab/underlay_lab.txt)，37 项全部通过。证明寿命 2 分钟（签名器每 30 秒续签）。前三遍在 scratchpad 里跑：第一遍在第 5 步因抓包进程退出中止，第二遍 6 项未通过（都是第 1 节第 3～5 条的实验方法问题），第三遍全部通过；证据是第四遍。

业务全程在跑：A→B:22 真实 SSH（OpenSSH，会话里每 20 毫秒一行），B→C:8443 模型 API（HTTPS，每 50 毫秒一次），A→B、A→C 的 TCP 长连接，A→C 的 UDP 序号流（带明文标记，用来在物理口上找明文）。A、B 的隧道监听用产品默认的 `0.0.0.0:4242`，后面要搬到 NAT 后面。

1. **延迟工具本身**（A 收的全部、B 收的来自 A 的各推迟 25 毫秒）：
   - 用户态 RTT（min / avg / P95 / max）：不推迟 0.07 / 0.25 / 0.29 / 1.96 毫秒；推迟后 50.58 / 51.30 / 52.22 / 52.31 毫秒，没有丢包。ping 只显示 25.68 毫秒（见第 1 节第 1 条）。
   - 推迟后单条 TCP（底层，10 秒）411.26 Mbit/s；经队列不推迟 12397.89 Mbit/s（不经队列 14445.99）：工具本身不是瓶颈。
   - UDP 20 万个 1200 字节的包 1.371 秒发完，全部收到，0 乱序。
2. **50 毫秒 RTT**（A 收的全部、G、B、C 收的来自 A 的各推迟 25 毫秒；A→G 51.28、A→B 51.59 毫秒）：
   - 业务照常，三对设备都是直连。
   - 只通 HTTPS（A 的物理口丢弃全部 UDP）20～28 秒后放开，10 轮都自动重连直连：P50 958 / P95 1420 / 最大 1420 毫秒，NFR-04 要求 P95 ≤ 10 秒（[`lab/underlay-reconnect-50ms.csv`](lab/underlay-reconnect-50ms.csv)）。同一个 SSH 会话在最后一轮放开后 4030 毫秒续上，没有断；放开时 B 端 sshd 的连接是 `rto:120000 backoff:9`（见第 1 节第 5 条）。
   - 默认中继限速 100 Mbit/s、A↔C 只能经中继：单流 15 秒 89.12 Mbit/s，不低于 NFR-04 的中继 50 Mbit/s；4 流同时合计 91.30 Mbit/s。50 毫秒下仍接近限值，令牌桶深度（100 毫秒）与默认值都不用改。scratchpad 的几遍是 88.96、90.26 Mbit/s。
3. **T29 分流**：
   - C 上 qiaod 起来前后，路由（去掉组网口那几条）、IPv6 路由、DNS（`resolv.conf`）、代理相关的环境与配置的摘要相同；组网口只有一条 `10.77.0.0/24`。
   - `ip route get 192.0.2.1` 走 `eth0`，组网地址走 `qiao0`。
   - B 上 curl 与 Python 访问同一个已授权端口 C:8443 都是 200，不需要按应用登记。
4. **UDP 大包**：A→B 的 UDP（已授权）1272 字节送到，1273 字节送不到（见第 3 节）。
5. **运行中网段冲突**（A 上建一对 veth，`qc0` 加一个落在 C 的组网地址所在 /30 里的地址，这个 /30 不含 A、B 与网关）：
   - 309 毫秒后 A 暂停冲突范围的组网通信，状态写明“组网网段 10.77.0.0/24 与接口 qc0 上的接口地址 10.77.0.4/30 重叠”。
   - A→C 长连接停止交付；冲突范围外的 A→B 长连接与 SSH 照常。
   - `qiaoctl peers` 写明冲突、后果与改法（[`lab/underlay-peers-a-conflict.txt`](lab/underlay-peers-a-conflict.txt)）；`doctor` 的网段冲突一项失败（退出码 1）；事件“网段冲突”（仍在发生）；托盘连接受限，底栏“组网网段 冲突：冲突范围内的对端暂停组网通信”。
   - 发往 C 的包被出站保护挡住，计数 0 → 164；冲突期间 C 没收到带标记的 UDP，最后一个在加冲突地址前 25 毫秒落地。A 的物理口在冲突前后 25 秒里 6419 帧、没有明文标记；冲突接口上一帧都没有（出站保护在包离开协议栈之前就丢了）（[`lab/underlay-sniff-a-eth0.json`](lab/underlay-sniff-a-eth0.json)、[`lab/underlay-sniff-a-qc0.json`](lab/underlay-sniff-a-qc0.json)）。
   - 删掉接口后 968 毫秒自动恢复，A→C 长连接重新交付。
6. **NAT**（A 搬到两层 NAT 后：172.16.1.10 → r1 → 172.17.0.2 → r2 → 192.0.2.50；B 搬到一层 NAT 后：172.18.0.20 → r3 → 192.0.2.60；运行中换地址）：
   - A 的 qiaod 记下“本机网络变化：重新通告地址，重查组网网段冲突”。
   - A→B 长连接 7737 毫秒恢复交付；SSH 最长中断 13205 毫秒，同一个会话没有断；模型 API（B→C）最长 58 毫秒。
   - 最后的路径：A→B 中继，A→C 直连，B→C 直连（[`lab/underlay-peers-a-nat.txt`](lab/underlay-peers-a-nat.txt)）。A↔B 为什么走中继见第 3 节，两台 NAT 路由器的映射在 [`lab/underlay-nat-conntrack.txt`](lab/underlay-nat-conntrack.txt)。
7. **低 MTU 与丢包**（r1 外侧与 r2 内侧 MTU 1280，经 r1 转发的包双向随机丢 1%，这一段丢了 160 个）：
   - scp 8 MiB A→B（经中继）：SHA-256 一致，1179 毫秒，56.9 Mbit/s。
   - HTTPS POST 4 MiB A→C（直连）到模型 API 的上传接口：服务端算出的 SHA-256 一致，1076 毫秒，31.2 Mbit/s。
   - 路径 MTU 发现生效：A 的路由缓存里到 C（192.0.2.30）记下 `mtu 1280`。C 到 A 方向这一段没有大包（POST 是 A 上传，C 只回确认），没有记下。
   - 其间 SSH、模型 API、长连接照常。
8. **NAT 映射变化**（r1、r2 的 UDP 映射超时调到 5 秒；r2 的 UDP 出口地址换成 192.0.2.51；A 进出的 UDP 在 r1、r2 上、连接跟踪之前切断 12 秒）：
   - 放开后 A→B 长连接 8992 毫秒恢复交付，SSH 14586 毫秒收到第一行（从切断算起中断 26602 毫秒，含 12 秒切断与 TCP 重传退避），会话没有断。
   - 之后 A→B 仍走中继（scratchpad 第三遍这一步之后 A↔B 打洞成功、转为直连：两遍结果不同，都如实记下）。
9. **换网**（A 从 r1 搬到 r4：本机 172.16.4.10，出口 192.0.2.70）：
   - A→B 长连接 305 毫秒恢复交付；SSH 最长中断 658 毫秒，会话没有断。这一遍换网前 A↔B 已走中继；scratchpad 第三遍换网前是直连，SSH 最长中断 13211 毫秒。
   - A 的 qiaod 发现网络变化并重新通告地址。
10. **休眠唤醒**（A 的全部 6 个进程用 cgroup freezer 冻结、链路断开，过了证明截止 5 秒后接回链路、解冻；解冻前先挡住 A 到网关控制服务的连接）：
    - 解冻后 10 秒里 SSH 与 A→B 长连接都没有交付，B 最后一次收到是在解冻前 110947 毫秒。
    - A 显示“状态证明不可用：freshness: 证明或内容已过期”，没有误判成时钟跳变。
    - 放开同步后 1241 毫秒取得新证明，A→B 长连接 1561 毫秒恢复交付；同一个 SSH 会话在取得新证明后 90655 毫秒续上，没有断（B 端 sshd 当时 `rto:104448 backoff:9`，见第 1 节第 5 条）。
11. **收尾**：A、B 搬回网桥，3355 毫秒后业务都恢复。

最后核对证据目录里没有 API 令牌与解锁材料。

### 2.2 单元测试

`make all`、`make race`、`make docs-check`、`make upstream-check`、`make tray-gui-test` 通过。新增或改动：

- `cmd/qiaod`：`TestNetConflict`（顺序不同、内容相同不算变化；换网而不冲突；出现冲突时只去掉冲突范围内对端的规则、范围外照常，说明写明接口与前缀；冲突消失后恢复；覆盖整个组网段的路由（如 10.0.0.0/8 的 VPN）使全部对端都在冲突范围内）。状态与事件在实验网第 5 步核对。
- `cmd/qiaoctl`：`TestPeersTTYHealth` 增加网段冲突（“组网网段”一行写明冲突、后果与改法）。
- 托盘：`test_conflict`（图标为连接受限、悬停写明冲突、底栏“组网网段”一行、本机一栏写明冲突与改法、要紧的通知、事件为仍在发生）。

## 3. 已从源码核实

- 闸门丢弃所有 IPv4 分片（`internal/tunnel/gate.go` 的 `packetInfo`：MF 标志或非零片偏移），分片判定不了端口，按 POL-01 丢弃。隧道 MTU 默认 1300（`hostnet.DefaultMTU`），所以载荷超过 1272 字节的 UDP 数据报在本机被切成分片后送不到（第 4 步）。TCP 按 MSS 分段，不受影响。发大 UDP 数据报的应用（如大的 DNS 应答、隧道套隧道）要把单个数据报控制在 1272 字节以内。
- 上游的 `RebindUDPServer` 在 Linux 上不重绑套接字（`StdConn.Rebind` 什么也不做；端点默认监听 `0.0.0.0:4242`，地址变了也不必重绑），它做两件事：立即向网关通告本机的新地址，给所有隧道记一次“已换网”（`rebindEpoch`），让对端重新打洞。实验网 A、B 用默认的 `0.0.0.0:4242`；其他节点沿用以前各卡的写法监听实验网地址。
- 冲突时为什么挡得住明文：冲突接口上的前缀比组网段更具体，内核把发往冲突范围的包从冲突接口发出去；出站保护（`oifname != qiao0 ip daddr 组网段 drop`）把这些包全部丢掉并计数（第 5 步计数从 0 增加到一百多）。暂停组网通信（从业务规则里去掉）让冲突范围内收发一致：不暂停的话，对端经隧道进来的包照收，本机的回程却被内核送去冲突接口、由出站保护丢掉，连接只通一半。
- 唤醒后先按截止拒绝：闸门每个包都拿墙上时钟比对截止（出、入两个方向，`allowOut`、`allowIn`），截止取授权截止与证明截止的较小者（第一批）。冻结期间不跑的是 qiaod 的循环，不是判定本身：解冻后第一个包到闸门时就按过期拒绝，不需要先等循环发现。
- 双 NAT 下 A↔B 为什么走中继（第 6 步，[`lab/underlay-nat-conntrack.txt`](lab/underlay-nat-conntrack.txt)）：B 的打洞包先到 r2，在 r2 自己的地址上留下一条未应答的连接跟踪（192.0.2.60:4242 → 192.0.2.50:4242）。A 随后发往 B 时，r2 的地址伪装不能再用外部端口 4242（应答方向的五元组已被占用），改用了别的端口（这一遍是 12922）。A 的包于是从 192.0.2.50 的新端口到达 r3，r3 上没有对应的映射。两边一直按对方的旧端口打洞，这几条未应答的跟踪也一直刷新、不会过期。保持端口的 Linux NAT 在双方同时打洞时因此表现得像对称型 NAT，走中继是对的。第 8 步把 UDP 映射超时调到 5 秒并整体切断 12 秒之后，这些跟踪过期，A↔B 打洞成功、转为直连。真实的家用路由器多是 Linux，行为可能相同，也可能不同（端口分配策略不同）。

## 4. 尚待验证（真机）

- 真实的 NAT 设备与运营商级 NAT：打洞成败、映射超时、端口分配策略（实验网是 Linux 的 nftables 地址伪装）。
- 真实的换网（Wi-Fi 换热点、有线换无线）与真实的休眠唤醒：实验网用搬动网卡与冻结进程模拟，网卡驱动、DHCP、系统的休眠通知都没有经历。
- 真实链路上的路径 MTU 黑洞（中间设备不回 ICMP）：实验网的路由器照常回“需要分片”。
- 真实的 50 毫秒 RTT 链路：实验网用 NFQUEUE 推迟，抖动与丢包是另行加的。
- 其他平台（macOS、Windows）上的网段冲突检测与重新通告：本批只在 Linux 上做了。

## 5. 本批涉及的用例

| 用例 | 结论（本批） | 说明 |
|---|---|---|
| T26 网络和控制面故障 | 部分通过（netns） | 本批：真实 SSH 与模型 API 经历双 NAT、映射过期、换网、休眠唤醒、低 MTU 与 1% 丢包，都自动恢复，SSH 会话不断；记了断流与恢复、路径与证明截止。直连转中继与切回、只停中继、G 整机离线、只通 HTTPS、签名器停机在第二批。真实的换网、休眠与 NAT 设备待真机 |
| T29 自定义网段与分流 | 通过（netns） | 本批：入网后出现冲突网络（运行中冲突）、两种应用访问同一授权端口、普通目的走原路径、路由与 DNS 及代理不变、物理口无明文。默认段与自定义段、非法 CIDR、安装时冲突预检、已建网拒绝换网段见 M1-A；只填主机地址的提示由 `preflight` 的单元测试覆盖。其他平台待真机 |
| NFR-04 50 毫秒 RTT 下重连 P95 ≤ 10 秒、中继 ≥ 50 Mbit/s | 部分通过（netns） | 重连 P95 1420 毫秒，中继单流 89.12 Mbit/s；1% 丢包、路径切换、低 MTU 下的恢复也做了。直连目标 ≥ 100 Mbit/s 与 CPU 记录要真实链路，待真机 |
| NFR-06 受支持配置与处置提示 | 部分通过（netns） | 只导入组网路由、保留默认路由与 DNS 与代理，私网重叠的提示，双层 NAT 与单层 NAT 已做；只通 HTTPS 与中继为唯一路径在第二批，时钟故障在第一批。家庭 NAT 与移动热点待真机 |
| CL-02 切网检查、MTU 与路径诊断、冲突位置、冲突中的已登记业务不从物理接口误发 | 通过（netns） | 第 5、6、7、9 步 |
| 规格 L220 运行中重查网段冲突 | 通过（netns，Linux） | 第 5 步；其他平台待真机 |
| POL-05 唤醒后先检查截止 | 通过（netns） | 第 10 步 |

## 6. 下一批输入

第 5 批：长期保密核对与收尾。每条真实路径的数据端、应用加密终止点、实测协商与认证方式（SSH、模型 API 的 TLS、控制通路、网站、隧道、对端控制端口、邮件），`docs/dev/14-数据路径与长期保密.md`，X02 收口，T07 缺报，T03、T05、T18、T30 的归并与全量回归。

# 第五批：长期保密核对与收尾

关联：卡面工作“对每条真实路径标识数据端、应用加密终止点、实测协商、认证方式”与通过条件“对有长期保密要求的 SSH/HTTPS，验证实际 SSH 引擎或应用库的协商结果，未覆盖的端口逐项声明”；T03（路径等价）、T07（界面标注缺报）、X02（套件与密钥配置交集）；CRY-01～03、KEY-02、GW-04；T05、T18、T30 的归并。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 运维文档：每条路径的数据端、终止点、实测协商、认证、是否抗“现在保存，将来解密”；首版隧道是经典密码；怎样核对协商、怎样强制混合交换（sshd `KexAlgorithms`、OpenSSL `Groups`、Go `CurvePreferences`）；部署方逐项登记端口的表 | [`docs/dev/14-数据路径与长期保密.md`](../../dev/14-数据路径与长期保密.md)（新） |
| 控制通路被降级时的诊断：对端不接受 TLS 1.3 · X25519MLKEM768 时报“控制通路 TLS 协商失败……本机不退回经典组”，`doctor` 配处置（核对版本、找改写 TLS 的中间设备、不要改用经典组）；以前报成“网关不可达，检查网络” | `control.ErrNegotiate`、`handshakeErr`（握手放进 `DialTLSContext`）；`doctor.checkGateway` |
| 配置文件里本版本没有的设置（如 `tunnel.cipher`）一律拒绝，网关不启动；以前静默忽略 | `gateway/conf.Load`（`DisallowUnknownFields`，末尾多余内容也拒绝） |
| T07“界面标注缺报”：设备的策略回执带上已执行的撤销名单版本；网关记下每台设备确认到的版本；网站“设备”页的已撤销一栏写“撤销名单版本 N，各成员的执行情况：K 台未确认”，列出名字与最后同步时刻；`policy-status` 每行加“撤销名单 N：已确认 / 未确认” | `core.PolicyAck.RevocationVersion`（键 7）；`endpoint.SignAck`；`cmd/qiaod`（`makeAck`）；`gateway/sync`（迁移 10、`Device.RevocationConfirmed`）；`web/templates/devices.html`；`qiao-gateway policy-status` |
| 被撤销的设备仍来同步（据此得知自己已被撤销）时，它带来的策略回执不记，也不再每 3 秒报一行“设备的策略确认无效” | `gwsync.ErrAckRevoked` |
| 实验网：线路上读 SSH 的 KEXINIT 与 TLS 的 ClientHello / ServerHello，算出实际协商；G 上逐类统计隧道头与包长，查身份信息与明文标记出现在哪类包里；实验网节点可用本机自动解锁 | `test/integration/lib/wirekex.py`、`nebwatch.py`（新，只读算法标识与头部，不存载荷）；`lib/lab.sh`（`UNLOCKOF[节点]=local`）；`test/integration/m2b/secrecy_lab.sh`（新） |

接口：签名对象 `qiao.policy-ack.v1` 增加可选键 7（`api/schema/objects.cddl`、[11-签名对象与密钥](../../dev/11-签名对象与密钥.md)）；`POST /v1/sync` 的 `ack` 说明同步（`api/openapi/v1.yaml`）；`policy-status --json` 每行增加 `revocation`、`ack_revocation`；网关库迁移 10。没有新增参数与依赖，没有改 `third_party/nebula/`。

### 修掉的缺口

1. **降级时的诊断误导**（X02“降级协商失败并给出诊断”）：控制通路只提供 X25519MLKEM768（ADR 0023），对端只给经典组时握手失败是对的，但错误被当成连不上，`doctor` 报“网关不可达”、让人去查网络。改为区分：对端回了 TLS 告警（握手进行到一半被拒）归为协商失败；连不上、超时、对端直接断开仍按连不上报。
2. **配置文件里写未实现的组合被静默忽略**（X02“未实现组合在配置文件中被拒”）：`gateway.json` 用标准库解析，未知字段直接丢掉，写了 `tunnel.cipher` 的人会以为生效了。改为拒绝并停止启动。qiaod 没有配置文件，命令行未知选项本来就拒绝。
3. **撤销名单没有按设备的确认**（T07“界面标注缺报”）：网关只知道撤销名单送到了谁（“已送达”），不知道谁已按新名单执行。设备的回执原来只报策略版本；撤销 C 不改策略版本时，看不出离线的 A 仍按旧名单执行。
4. **被撤销设备的回执刷日志**：第 3 条的实验网复现时看到，被撤销的设备每次同步都让网关记一行警告。

### 实验方法上的更正

1. 证明与同步状态的字段在 `qiaoctl peers --json` 里，脚本起初从 `status --json` 读，第 0 步的等待一直等到超时。
2. qiaod 的同步复用已建的 HTTPS 长连接（空闲 30 秒才关），4 秒的抓包窗口里抓不到它的握手；降级一步加的 DNAT 也只改新连接，qiaod 照旧走旧连接、看不出失败。两处都改为重启 A 的 qiaod，让它新建连接。
3. nft 单行写法里链的右括号后要加分号（`}; }`）。
4. 统计取值时把“没有 ServerHello”写成了 `None`，期望值是“无”。
5. T07 一步：入网时已有一版空的撤销名单（版本 1），撤销 C 之前 B 就是“1 / 1 已确认”，等待条件当场满足，核对的是撤销之前的状态。改为先记下撤销前的版本，等版本变大且 B 确认后再核对。同一遍里“A 回来后两台都已确认”的核对紧跟在 A 同步之后，B 还没到下一次同步（3 秒一次），也随之改掉。那一遍的网关日志与库停在 A 重启后的一秒，起初被当成网关停止服务；对照脚本的结束时刻，是实验网在下一秒收尾、网关被停掉，不是故障。

## 2. 已运行验证（netns）

### 2.1 实验网

`test/integration/m2b/secrecy_lab.sh`（新增），输出 [`lab/secrecy_lab.txt`](lab/secrecy_lab.txt)，40 项通过、4 项记录，全部通过。A 用本机自动解锁，B、C 用解锁文件；B 上跑真实 sshd（OpenSSH 9.6p1），C 上跑模型 API（Python，OpenSSL 3.5.9）。

1. **X02**：
   - qiaod、qiao-install、qiao-gateway 的命令行没有套件、曲线、硬件密钥的选项；密钥保护只有解锁文件与本机自动解锁两种。
   - `qiaod --cipher chachapoly` 拒绝（退出码 2）；`gateway.json` 里写 `tunnel.cipher`，网关拒绝启动（“本版本没有的设置一律拒绝”）。
   - 两种保护方式的设备互通（A→B:7201）。
2. **A→B:22 真实 SSH**（线路上读 B 的隧道口，[`lab/secrecy-kx-ssh.json`](lab/secrecy-kx-ssh.json)）：
   - 默认配置协商 `sntrup761x25519-sha512@openssh.com`（混合：sntrup761 + X25519），主机密钥 ssh-ed25519 按 known_hosts 核对，加密 chacha20-poly1305。
   - 默认配置的 sshd 也接受只给经典交换（`curve25519-sha256`）的客户端：要长期保密的服务器须自己关掉经典交换。
   - sshd 只开混合交换后，默认客户端照常，只给经典交换的客户端被拒（“no matching key exchange method found”）。
   - 线路上算出的四次选择与客户端自报（[`lab/secrecy-ssh-client.txt`](lab/secrecy-ssh-client.txt)）、sshd 自己的日志一致。
3. **B→C:8443 模型 API**（线路上读 C 的隧道口，[`lab/secrecy-kx-api.json`](lab/secrecy-kx-api.json)）：
   - 同一个端口：curl（OpenSSL 3.0.13）协商 X25519，Python（OpenSSL 3.5.9）协商 X25519MLKEM768，都是 TLS 1.3、TLS_AES_256_GCM_SHA384。
   - 服务端用 OpenSSL 配置只收 X25519MLKEM768（`Groups = X25519MLKEM768`）后，Python 照常 200，curl 握手失败。
4. **控制通路 A→G:8443**（线路上读 A 的物理口，[`lab/secrecy-kx-ctl.json`](lab/secrecy-kx-ctl.json)）：
   - `doctor` 显示“TLS 1.3 · X25519MLKEM768”；`GODEBUG=tlsmlkem=0` 下照旧。
   - 3 条控制连接（doctor 两次、A 的 qiaod 重启后的同步）只提供、也只协商 X25519MLKEM768。
   - **降级**：A 到 G:8443 的新连接被 DNAT 到 A 上一个只给经典组的 TLS 服务（模拟旧网关或改写 TLS 的中间设备）。`doctor` 失败并报“控制通路 TLS 协商失败：对端不接受 TLS 1.3 · X25519MLKEM768，本机不退回经典组”，配处置；qiaod 的同步同样失败，状态里写明同一原因；线路上本机只提供 X25519MLKEM768，对端没有给出 ServerHello（2 条连接，[`lab/secrecy-kx-dg.json`](lab/secrecy-kx-dg.json)）。撤掉 DNAT 后自动恢复同步。
5. **网站 G:9443**（[`lab/secrecy-kx-web.json`](lab/secrecy-kx-web.json)）：curl 协商 X25519，Python 与无头 Chromium（Playwright 自带，6 条连接）协商 X25519MLKEM768。网站服务不限组（ADR 0023），协商结果取决于浏览器。
6. **邮件 G→S:2525**（STARTTLS，[`lab/secrecy-kx-smtp.json`](lab/secrecy-kx-smtp.json)）：网关的邮件客户端提供 Go 的默认组列表（X25519MLKEM768 在前），对实验网的收信桩（Go 写的）协商 X25519MLKEM768。
7. **T03 路径等价**（G 的物理口，[`lab/secrecy-t03-g.json`](lab/secrecy-t03-g.json)）：
   - 切断 A↔B 底层直连后约 8971 毫秒改经 G 中继，同一个 SSH 会话继续输出。
   - B 看到的对端身份（设备编号、身份指纹、证书指纹）不变，路径 direct → relay；两种路径下 A→B:7201 都通、有服务但没有规则的 A→B:7209 都不通，B 的规则列表不变。
   - G 上看到的：外层地址端口、包长、时刻与隧道头（类型、子类型、对端索引、计数器）；经中继的包里还能看到内层隧道头（“message/relay → message/none”），内层载荷是端到端加密的，带标记的明文一次也没出现。
   - 设备编号与组网地址只出现在中继的握手包里，而且只有**发起方**的：Noise IX 的第一条消息带发起方证书、不加密，第二条（响应方证书）加密。这一遍发起方是 A：G 上看得到 A 的设备编号与组网地址（中继的 IX 首包，计数器 1），看不到 B 的。开发时的几遍有的发起方是 A、有的是 B，看到的总是发起方那一台的。
8. **T07 缺报**（A 停机时撤销 C）：
   - `policy-status`：撤销名单 1 → 2，B 已签名确认，离线的 A 标“未确认”（[`lab/secrecy-policy-status-a-offline.txt`](lab/secrecy-policy-status-a-offline.txt)）。
   - 网站“设备”页的已撤销一栏写“撤销名单版本 2……1 台未确认”，列出 node-a 与它的最后同步时刻（截图 [`lab/pages/devices.png`](lab/pages/devices.png)，另有浅色与窄屏）。
   - A 回来同步后自动确认，网站改为“全部 2 台已确认”。
9. **路径表**（[`lab/secrecy-paths.txt`](lab/secrecy-paths.txt)）：10 行，与 dev/14 的表一致。未覆盖的端口：A→B:7201（明文测试服务）与端点控制端口 4243 只有经典隧道保护。

最后核对证据目录里没有 API 令牌、解锁秘密（含本机自动解锁的那份）、SMTP 口令与网站会话。

### 2.2 单元测试

- `internal/control`：`TestControlTLSHybridOnly` 第 3 种情况改为：只给经典组的服务、只到 TLS 1.2 的服务都报 `ErrNegotiate`，不报“无法连接”；对照：关着的端口不是协商失败，换了证书的是 `ErrPin`。
- `internal/doctor`：`TestGatewayDowngradeDiagnosis`（失败、写明 TLS 协商失败与组名、不说“不可达”、处置提到改写 TLS 的设备）。
- `internal/gateway/conf`：`TestLoadRejectsUnknownSettings`（往返；`tunnel.cipher`、`web.tls_groups`、末尾多余的 `{}` 都拒绝）。
- `internal/endpoint`：`TestSignAck` 的“撤销名单版本（T07）”（已应用带版本、未应用为 0、为 0 时编码与旧结构逐字节相同）；`TestAcceptWithProof` 核对载入的撤销名单版本。
- `internal/gateway/sync`：`TestGatewayAbsorbsRevocation` 增加按设备的确认、`policy-status` 两列、被撤销设备的回执返回 `ErrAckRevoked`。
- `internal/gateway/web`：`TestGrantsAndDeviceEvents` 的 T07 一段（未确认的台数与名单、从未同步的写“从未同步”、全部确认）。

## 3. 已从源码核实

- **中继那一段只认证、不加密**：网关转发时 `prepareSendVia`（`inside.go`，受保护文件）用 `EncryptDanger(out, out, nil, …)`，外层只加认证标签，内层是端到端加密的原包（第 7 步在 G 上看到内层隧道头即此）。
- **只有发起方的身份明文可见**：IX 握手第一条消息带发起方证书、不加密，第二条加密（上游 `handshake` 包，受保护）。见 dev/14“网关看得到什么”。
- **控制通路的组不受 `GODEBUG=tlsmlkem=0` 影响**：客户端与控制服务都显式设了 `CurvePreferences`，只在不设时才看这个开关（ADR 0023；第 4 步实测）。
- **Python 3.13 的 ssl 模块没有查询协商组的接口**：模型 API 的协商只能在线路上读，`wirekex.py` 只读 ServerHello 的 key_share，不存载荷。
- **新旧版本混用**：旧网关解码回执时拒绝未知字段，新设备带键 7 的回执会被它当作无效、不记（同步本身不受影响，`policy-status` 显示“已送达，未确认”）；旧设备的回执没有键 7，新网关照收。升级时先升网关。
- **撤销名单的“确认”只说明设备已按它执行**：回执只在“已应用”时带撤销名单版本，未应用时为 0；网关不能替设备声称已执行（GW-03 同理）。

## 4. 尚待验证（真机）

- 部署里实际的 OpenSSH 版本与配置：参考稿说 9.9 加入 `mlkem768x25519-sha256`、10.0 起为默认，本项目没有核实（容器只有 9.6p1）。
- 部署里实际的浏览器（Chrome、Firefox、Safari、Edge 的具体版本）与网站的协商；实验网只有 Playwright 自带的 Chromium。
- 真实邮件服务器的 STARTTLS 协商（实验网的收信桩是 Go 写的）。
- 部署里实际的模型 API 服务与客户端用的 TLS 库。
- 网关前面有做 TLS 检查的代理或防火墙时，降级诊断是否如实（实验网用 DNAT 模拟）。
- T03 的密码状态机评审属于外部独立评审，未执行。

## 5. 本批涉及的用例

| 用例 | 结论（本批） | 说明 |
|---|---|---|
| X02 套件与密钥配置交集 | 通过（netns） | 一种套件、两种密钥保护互通；命令行与配置文件里的未实现组合都被拒；控制通路被降级时协商失败并给出诊断 |
| T03 路径等价 | 部分通过（netns） | 同一 SSH 会话直连转中继，身份与 ACL 一致，G 只见外层信息与握手首包里发起方的证书；密码状态机评审未执行 |
| T07 撤销与断网（界面标注缺报） | 通过（netns） | 网站与 `policy-status` 标出未确认的设备及最后同步时刻，回来后自动确认 |
| 卡面“实测协商、未覆盖端口逐项声明” | 通过（netns） | SSH、模型 API（两种客户端）、控制通路、网站、邮件都在线路上读出；隧道与控制端口单列；部署方的登记方法见 dev/14 |

## 6. 归并与全卡结论

全卡（M2-B 第一～五批，加上以前各卡的证据）的用例结论。“netns”指开发容器里的实验网；真机项一律待内网验收。

| 用例 | 结论 | 依据 |
|---|---|---|
| T03 路径等价 | 部分通过（netns） | 本批第 7 步；M0-A `relay_ciphertext`（G 上无明文）；M1-B 直连与中继切换。密码状态机的外部评审未执行 |
| T05 端口与方向 | 通过（netns） | M2-A 第六批 `business_lab` 第 1 步：只有 A→B:22、B→C:8443 生效，反向、其他端口、C 的管理页都不通，SSH 与模型 API 各自完成应用认证，三端各自只列与本机有关的规则；M1-C `grants_lab` 第 1 步。本批补了这两条路径的实测协商 |
| T06 本地否决与主动通知 | 通过（netns，G 断开） | 第一批 `interrupt_lab`：四个时点齐全，P95 在 1 秒内。真机数值待验 |
| T07 撤销与断网 | 部分通过 | 消息可达与网关持续给旧状态：M2-A `revoke_lab` 第 2、3 步（旧状态最多用到证明到期）；在线撤销见 M2-A 第六批 `business_lab` 第 4 步（撤销 A 送达后约 2 秒，A 经自起的节点也连不上 B:22）；界面标注缺报：本批第 8 步。时钟回退只有单元测试（第一批，实验网改墙上时钟会影响整台虚拟机），证据不足 |
| T12 失效与过载 | 部分通过（netns） | 第三批。真实磁盘的只读与读写出错只有单元测试 |
| T18 邮件故障与出口 | 通过（netns） | M2-A 第六批 `mail_lab`：退信、延迟、不可达、恢复，过期邮件不重投，SSH 长会话不受影响，G 主动外连只有 S:2525；M0-C 明文发送路径。本批补了 STARTTLS 的实测协商。真实邮件服务器待真机 |
| T23 我的授权与身份可见性 | 通过（netns，仅中继一种情况） | 第二批；其他情况见 M1-D、M1-E、M2-A |
| T26 网络和控制面故障 | 部分通过（netns） | 第二、四批。真实的换网、休眠与 NAT 设备待真机 |
| T29 自定义网段与分流 | 通过（netns） | 第四批与 M1-A；其他平台待真机 |
| T30 状态证明与授权世代 | 通过（单元测试与 netns） | M0-B `TestBundleCombinationsExhaustive`（32 种组合，3 种接受）与 `TestNewProofCannotActivateOldPolicy`；M1-C `grants_lab` 第 6 步（签名器停机时截止不延后、到截止停流、恢复后不复活）与第 7 步（删规则后重建，旧同意不复用；无关授权不受打扰）；第一批的截止与时钟 |
| T31 主机执行与中断 | 通过（netns） | 第一批 |
| T32 自动选路、出站隐私与审计 | 部分通过（netns） | 第二批（直连 → 中继 → 直连、两条都断时退避重试）；本批 G 的中继观察；M2-A `mail_lab` 记了 G 的实际外连。端点一侧的实际出站记录留给 M3-A 的出站报告 |
| X02 套件与密钥配置交集 | 通过（netns） | 本批第 1、4 步；M0-B、M1-B 的固定套件与 `TestCipherMismatchFails` |

卡面通过条件：

- “一端到所有数据路径均无可用 UDP 时有明确诊断”：第二批第 6 步（只通 HTTPS，诊断为“没有可用数据路径”，控制面在线、本地撤回可用）。通过（netns）。第四批在 50 毫秒 RTT 下只核对了放开后的重连，没有再核对诊断文字。
- “对有长期保密要求的 SSH/HTTPS，验证实际 SSH 引擎或应用库的协商结果，未覆盖的端口逐项声明”：本批。通过（netns）；各部署按 dev/14 登记自己的端口并在真机上核对。

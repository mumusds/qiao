# M2-B 失联与长期保密业务：交接记录

任务卡见 [07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)。本卡范围大，分五批做；本记录按批次追加，尚未做的批次见任务卡里的分批表。

所有结果来自开发容器里的模拟环境（单元测试与 netns 实验网）。**没有任何一项是真机结果**。

负责人 2026-12-09 已定的三条约束（控制通路 TLS 只用混合组、中继配额的做法、回切的做法）见任务卡；分别在第 2、3 批落地。

- [第一批：收紧途中中断、截止与时钟](#第一批收紧途中中断截止与时钟)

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

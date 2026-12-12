# M2-A 多机和生命周期：交接记录

任务卡见 [07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)。M2-A 范围大，分批做；本记录按批次追加，尚未做的批次见任务卡里的清单。

所有结果来自开发容器里的模拟环境（单元测试与 netns 实验网）。**没有任何一项是真机结果**。

- [第一批：撤销与换机](#第一批撤销与换机)
- [第二批：续证与改名](#第二批续证与改名)
- [第三批：加密备份、恢复与独立检查点](#第三批加密备份恢复与独立检查点)
- [第四批：网页账号恢复](#第四批网页账号恢复)
- [第五批：换机与信任世代轮换](#第五批换机与信任世代轮换)

# 第一批：撤销与换机

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 网关按签名器交来的撤销名单处理被撤销的设备：不再被发现、不进别人的对端与目录、设备接口只剩同步 | `internal/gateway/sync/sync.go`（`Refresh`、`deviceAuth`、`Sync`、`PushState`） |
| 网站“设备”页单列“已撤销的设备”一节（只读；没有时不出现） | `internal/gateway/sync/views.go`（`RevokedDevices`）、`internal/gateway/web/pages.go`、`web/templates/devices.html` |
| 撤销与换机的实验网脚本 | `test/integration/m2a/revoke_lab.sh` |

没有新增依赖，没有新增接口，`third_party/nebula/` 没有改动。

### 修掉的缺口

盘点时发现：网关自己的入网登记没有“已撤销”状态，成员视图只按“已签发”计算，从不读撤销名单。撤销之后——

- 被撤销的设备仍能通过网关的设备鉴权，继续调用同步与审计上传；
- 在默认规则（`* → *`，ADR 0016）下，它仍在“全部成员”里，网关仍允许它与成员互相发现，仍把成员的绑定列给它。

各成员自己会按撤销名单拒绝它（这部分 M1-B 已有），所以业务数据并没有因此放行；但网关这一侧等于没有执行撤销。现在网关每次重算视图都重新验证并读取撤销名单；名单验不过时视图留空（谁也不算成员），不按“没有人被撤销”处理。

被撤销的设备仍可以同步，但只拿到签名器的那组对象（它据此显示“已被撤销”），没有对端、目录、名称与在线提示。

## 2. 已运行验证

### 2.1 实验网

`test/integration/m2a/revoke_lab.sh`（新增），输出 [`lab/revoke_lab.txt`](lab/revoke_lab.txt)，24 项全部通过：

1. **撤销前**：A→B、C→B、A→C 各有一条已批准的授权并连通。
2. **撤销消息到不了**（签名器停着，网关一直给旧状态）：各端按上一份状态继续执行，最多到证明到期（实验里证明寿命设为 20 秒，撤销后约 15 秒 C→B 不通）；证明失效期间成员之间也一律拒绝，不沿用旧状态。
3. **撤销送达**：成员之间恢复；C 进出都不通；A、B 的设备列表里不再有 C；B 上原先给 C 的授权不再生效；C 自己显示“本机不在成员名单里或已被撤销”，拿不到任何对端（[`lab/revoked-status.txt`](lab/revoked-status.txt)）。
4. **网关重启**：撤销仍然有效。
5. **换机**（在 C 那台机器上重新入网）：它是新的编号与地址，不继承旧设备的授权，重新申请、B 重新批准后才连通。第一批时新设备不能用旧名字；第二批起撤销送达网关后名字回收，本步改为新设备沿用旧名字入网，`lab/revoke_lab.txt` 是第二批重跑的结果（原先的 `replace-same-name.txt` 已删）。
6. **旧设备拿着原来的身份回来**：仍然不通。

回归（输出写到临时目录，未改写原证据）：`m1c/grants_lab.sh`、`m1e/audit_lab.sh`、`m1f/open_lab.sh`、`m1d/site_lab.sh` 全部通过。其余实验脚本本批没有重跑。

### 2.2 单元测试

`make all`、`make race` 通过。新增 `TestGatewayAbsorbsRevocation`（默认规则下撤销后的发现过滤、对端与目录、被撤销设备的同步结果、审计上传被拒、网站列表、重算视图后不变）；`TestGrantsAndDeviceEvents` 增加“已撤销的设备”一节的显示与转义。

## 3. 已从源码核实

- 授权一律按设备编号绑定，不按名字或地址：策略规则（`core.Rule`）、端点授权库的 `peer` 列、回执都是设备编号；闸门规则每轮由设备编号重新算出。新设备的编号不同，所以不继承。
- 网关给被撤销设备的同步应答只含签名器的四份对象，不写“已送达”记录（`Sync` 里 `who.revoked` 分支）。
- 撤销名单来自签名器的那组对象，入库时随证明验过，重算视图时再验一次；提交序号不回退（`PushState`）。

## 4. 尚待验证

- **内网真机**：真实网络下撤销送达各端的时间；真实桌面上被撤销设备的提示。
- **时钟回退**（T07 的一种情形）：只有带假时钟的单元测试，实验网没有做。
- **T08 的“端点失陷”部分**（A 的本机管理员拿不到、改不了 B、C 的东西）：本批没有做。（2026-12-10 注：同卡第六批已做，现行结论见[用例总账](../用例总账.md)。）

## 5. 已知限度

- **撤销送达有上限但不是即时**：送不到时，旧状态最多用到证明到期（默认 15 分钟，`--lifetime` 可调短）。
- **隧道层没有阻断名单**：被撤销设备的证书在上游层面有效到过期；拦截靠各成员按撤销名单不再把它当对端（ADR 0011 的“局限”）。中继的建立也不按规则限制（勘误 D3）。
- ~~旧名字、旧地址不回收~~：第二批已定，名字回收、地址不回收（ADR 0019）。
- ~~没有“换机”命令~~：第五批已加 `qiao-admin replace`，批准新机、撤销旧机在一个事务里完成（ADR 0022）。
- 被撤销的设备不能再上传审计日志；撤销前没传完的授权事件留在它本机。

# 第二批：续证与改名

决定与理由见 [ADR 0019](../../adr/0019-续证改名与名称回收.md)。负责人已定：续证由管理员在签发端批量做（签署角色不合并）；换钥即换机（授权不继承）。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 续证规则（签发端、网关、端点共用） | `internal/identity/registry.go`（`CheckRenewal`） |
| 签发端续证、改名、到期列表、历史 | `internal/admin/renew.go`（表 `device_history`）；`qiao-admin renew --device/--due`、`rename`、`devices --history`，`approve`/`renew --cert-lifetime`（`cmd/qiao-admin/devices.go`） |
| 网关保存续证与改名结果，按成员快照下发对应一版；撤销送达后名称回收 | `internal/gateway/enroll/service.go`（`Renew`、`Rename`、`MarkRevoked`、迁移 `MigrationRenew`）、`internal/gateway/sync/sync.go`（`Refresh`、`Sync`、`PushState`） |
| 新管理接口与同步字段 | `internal/control/control.go`；`api/openapi/v1.yaml`、`api/openapi/local-v1.yaml` |
| 端点复核并落盘本机新绑定（续证日志） | `internal/endpoint/renew.go`、`sync.go`、`endpoint.go` |
| 热换本机证书；对端重叠窗口 | `internal/tunnel/tunnel.go`（`SetCert`、`SetPeerCerts`）；`cmd/qiaod/loop.go`（`renewCert`、`recompute`），`qiaod --cert-overlap` |
| 改名后待审批卡片重新展示（卡片摘要） | `cmd/qiaod/local.go`（`cardDigest`） |
| 到期提醒 | 网站 `web/templates/devices.html`、`overview.html`、`internal/gateway/web/pages.go`，网关配置 `devices.cert_warn_before`；`qiaoctl doctor --cert-warn-before`（`internal/doctor`）；`qiaod --cert-warn-before` → 托盘状态行（`desktop/qiao_tray/model.py`） |
| 续证与改名进网站操作记录 | `cmd/qiao-gateway/web.go`、`internal/gateway/enroll/http.go` |
| 实验网脚本 | `test/integration/m2a/renew_lab.sh`；`test/integration/lib/lab.sh` 新增 `APPROVE_ARGS` 与 `enroll 节点 名称` |

没有新增依赖；`third_party/nebula/` 没有改动（热换走上游已有的配置重载）。

### 修掉的缺口

- **签名器会永久停签**（本批实验网首轮发现，此前就存在）：签名器只读登记簿里最新的一版，而提交要求新版本的父摘要指向已提交的那一版。两轮之间出了不止一个新版本（实验里是批量续证两台设备，3 毫秒内各出一版；接连批准两台设备也一样），它就每轮报“新版本没有接在已提交版本之后”，再也签不出证明。现在按版本顺序逐个提交中间版本，每一步仍核对父摘要（`admin.Signer.catchUp`）；中间缺一版照样拒绝。
- **短有效期的证书签出来就已过期**：签发起点向前留 1 分钟，有效期却从起点算。`--cert-lifetime` 现在不得短于 2 分钟（签发端与命令行都检查）。
- **网关把“证书不合规或不在有效期内”当内部错误**：现在回 400 并给出原因。
- **网关启动时不校验配置文件**：`qiao-gateway` 载入配置后先 `Validate`，`devices.cert_warn_before` 越界时拒绝启动并指出参数。
- **qiaod 本机名取自入网时的 `state.json`**：改名后不变。现在取签名的名称对象。

## 2. 已运行验证

### 2.1 实验网

`test/integration/m2a/renew_lab.sh`（新增），输出 [`lab/renew_lab.txt`](lab/renew_lab.txt)，40 项全部通过。证书寿命缩短到分钟级：A、B 6 分钟，C 2 分钟（让它先过期）；提醒阈值 7 分钟；续证后的新证书 30 分钟；对端重叠窗口 40 秒。

1. **续证前**：A 的本机状态、`qiaoctl doctor`（[`lab/renew-doctor-before.txt`](lab/renew-doctor-before.txt)）、网站设备页与总览页都提示将到期并给出续证命令；`qiao-admin devices` 列出到期时间。A→B 开一条真实 SSH 长会话，B→A 开一条 TCP 长连接（每 50 毫秒往返一次，单次超时 0.5 秒即算断开重连）。
2. **批量续证**：`qiao-admin renew --due 7m --yes` 先列出三台，A、B 续上；已过期的 C 被拒（“过期的身份须重新入网”），命令以非零退出（[`lab/renew-due.txt`](lab/renew-due.txt)）。
3. **换证**：续证后 5 秒内 A、B 都换上新证书；对端看到新的证书指纹；身份指纹、设备编号、组网地址不变；A 的到期提示消失；签发端历史记下续证前的一版；网站设备页与总览页的提醒随之消失；网站操作记录有两条续证。A 的日志里依次有“已领到续证后的新证书”“隧道证书已换成续证后的新证书”（[`lab/renew-qiaod-a.log`](lab/renew-qiaod-a.log)）。
4. **连接不中断**：TCP 长连接从未重连（1262 次往返）；SSH 长会话输出最长间隔 111 毫秒。等对端的重叠窗口结束（此后只认新证书，出示旧证书的会话会被拆）后，两条长连接照常，说明会话已换到新证书上；新建 SSH 也成功。
5. **撤销与名称回收**：被撤销的 C 不能续证（[`lab/renew-revoked.txt`](lab/renew-revoked.txt)）；签名器推送撤销后网关把 C 的登记标为 `revoked`；新设备 D 用名字 node-c 入网成功，编号与地址都是新的（地址不回收）。
6. **改名**：A 向 B 申请一个端口，B 的待批准卡片显示来自 node-a；改成别人在用的 node-b 被拒；改成“研发-笔记本”后 A 本机与 B 都显示新名，卡片重新展示为来自新名，按旧卡片给出的 `--expect` 批准被拒，按新卡片重新确认后批准生效；`devices --history` 记下旧名（[`lab/rename-history-a.txt`](lab/rename-history-a.txt)），网站操作记录有“node-a → 研发-笔记本”。
7. **秘密**：服务日志与输出里没有解锁秘密，也没有私钥。

`m2a/revoke_lab.sh` 第 5 步按名称回收改写后重跑，24 项全部通过（见第一批 2.1）。

每个脚本先输出到临时目录跑一遍，再写进证据目录跑一遍，两遍都全部通过。

回归（输出写到临时目录，未改写原证据）：在本批提交 `18a5a8a` 的独立工作树里重跑 M0、M1 各实验脚本。

| 脚本 | 结果 |
| --- | --- |
| m1a/install_lab、m1b/paths_lab、m1c/grants_lab | 全部通过 |
| m1d/local_lab、m1d/site_lab | 全部通过 |
| m1d/web_lab | 第一遍 1 项未通过，单独重跑全部通过（见下） |
| m1e/audit_lab、m1e/links_lab、m1f/open_lab | 全部通过 |
| m0c/tun_leak | 通过 |
| m0a/relay_ciphertext | 实验网已启动时通过；从未启动的实验网开始跑时退出码 1 |

- web_lab 未通过的一项是“只读审计员登录，页面标明角色”：登录跳转正确（303 到总览），随后取总览页没有匹配到“只读审计员”字样。单独重跑该脚本时这一项通过。原因未查明，按偶发记录，不当作已排除。（第三批查明是脚本写法问题并已修正，见第三批 2.1。）
- m0a 的退出码 1 来自 `scripts/lab/up.sh`：在本容器里新起实验网时最后一步返回 1，但实验网可用；脚本开了 `set -e`，于是提前退出。先起好实验网再跑即通过。这是容器环境的老问题，与本批改动无关。

### 2.2 单元测试

- 签发端：`TestRenewKeepsIdentity`、`TestRenewRefused`（含有效期下限）、`TestDue`、`TestRename`；签名器追赶：`TestSignerCatchesUpSeveralVersions`（中间版本按序提交、端点接受；删掉一版后拒绝）。
- 网关：`TestRenewFollowsMembership`（新快照到之前给旧绑定、到之后给新绑定，本机也一样）、`TestGatewayRenewRefused`、`TestGatewayRenameAndRecycle`、`TestMigrationV7KeepsEnrollments`。
- 端到端（控制接口）：`TestRenewOverControlAPI`、`TestSelfBindingMustBeRenewalAndListed`、`TestRenewJournalRecovers`、`TestRenameOverControlAPI`。
- 隧道：`TestSetCertRenewal`（同钥同址的新证书热换后，对端看到的会话证书换成新的，流量一直通；换了公钥或地址的证书不能热换）。
- 网站：`TestCertExpiryNotices`；托盘：`test_model.py` 的证书提醒一行。

## 3. 已从源码核实

- 上游在本机证书变化后重新握手：`third_party/nebula/connection_manager.go` 第 192 行在会话有入站流量时调用 `tryRehandshake`，后者比较会话所用证书与本机当前证书的签名（第 554 行），不同就重新握手。`SetCert` 经上游的配置重载（`pki.go` 的 `reloadCerts`），上游拒绝改变证书里的网段。
- 网关的地址唯一索引仍包含已撤销的登记（只排除已拒绝），名称唯一索引排除已拒绝与已撤销（`MigrationRenew`）。
- 端点只在本轮证明通过时处理 `self_binding`，并要求它是续证、且成员快照登记了它的摘要（`acceptSelf`）；先写续证日志再替换两个文件，`loadPair` 优先采用日志里的一对。

## 4. 尚待验证

- **内网真机**：真实网络下的热换与重叠窗口；按默认 30 天证书、10 天提醒的实际提醒；真实桌面上托盘状态行的显示。
- **对端同步间隔明显不同**时换证瞬间的短暂中断（ADR 0019“后果”）：实验网各端同步间隔相同，没有做。后续（M3-A 第十九批）：已在实验网做（3 秒对 20 秒）。有状态提示时两端几乎同时得知，新建连接与长连接都没有观察到中断；让对端落后时，起初也没有中断，原因是指纹不符的会话拆了又连、照常交付；这一点同一批里已修（不符的对端在闸门上扣住），修正之后本端只出示新证书时会断到对端同步为止（实验里约 10 秒）。见 [../M3-A/gaps-b19/](../M3-A/gaps-b19/README.md) 第 2.4、第 4 节。真实网络下的时长仍待内网真机验证。
- **qiaod 在领到新证书后、热换之前重启**：重启后直接用新证书，不再等 2 轮；对端若尚未得知新指纹会短暂断开。只从源码分析，没有实测。后续（M3-A 第十九批）：已实测。重启后确实直接用新证书；对端跟得上时，中断与平常的一次重启同一量级（约 1.1 秒，对照 0.4～0.9 秒）；对端尚未得知新指纹时断到它同步为止（修正之后，见上一条）。见 [../M3-A/gaps-b19/](../M3-A/gaps-b19/README.md) 第 2.4 节。
- **网关隧道证书将到期 / 无效的横幅**：只有单元测试。

## 5. 已知限度

- 证书已过期的设备网关验不过，不再列在网站与成员目录里；签发端 `qiao-admin devices` 仍列出它和到期时间。它只能撤销后重新入网。
- 地址不回收：被撤销设备的地址一直占着。
- `renew --due` 会把已过期的设备也列出并逐台报“已过期”，命令以非零退出，提醒管理员处理。
- 改名不动申请的修订号（修订号来自申请方签名，本机改不了）；卡片重新展示靠卡片摘要的变化（ADR 0019 第 5 条的偏差说明）。
- 网关自身的隧道证书仍须 `qiao-admin gateway-cert` 手工换发并重启网关。

# 第三批：加密备份、恢复与独立检查点

决定与理由见 [ADR 0020](../../adr/0020-加密备份恢复模式与独立检查点.md)。本批没有需要负责人决定的事项：备份格式不新增算法，恢复与核对只收紧（缺最新确认记录时保持恢复模式，不放宽）。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 加密备份格式（分块 AES-256-GCM，头部参与认证） | `internal/keystore/backup.go` |
| 网关备份、恢复、检查点核对 | `cmd/qiao-gateway/backup.go`（`backup`、`restore`、`checkpoint-check`）；`internal/gateway/sync/checkpoint.go`（`ExportState`、`CheckCheckpoint`） |
| 恢复模式（网关与签发端） | `internal/recovery`；网关 `internal/gateway/sync/sync.go`（`Sync`、`PushState`）、`internal/gateway/enroll/service.go`（`notRecovering`）；网站横幅 `web/templates/overview.html`、`internal/gateway/web/pages.go` |
| 网关高水位（回退、分叉都拒收） | `internal/gateway/sync/sync.go`（`PushState`） |
| 独立检查点与最新提交记录 | `internal/checkpoint`；`qiao-admin signer --checkpoint-dir/--checkpoint-every/--checkpoint-keep`（`cmd/qiao-admin/main.go`） |
| 端点补传审计；见到恢复标志不改动本机 | `internal/grants/audit.go`（`AuditReconcile`）、`cmd/qiaod/loop.go`；`internal/endpoint/sync.go`（`ErrGatewayRecovering`、无证明一路查高水位） |
| 签发端备份、恢复、核对、补交 | `internal/admin/backup.go`、`reconcile.go`、`state.go`（`Halt`、`ErrSignerStale`、`Devices`）；`cmd/qiao-admin/backup.go`（`backup`、`restore`、`reconcile`、`redeliver`） |
| 端点导出（核对证据） | `internal/endpoint/export.go`；`qiaoctl export-state` |
| 只按设备编号与公钥核对证书（不看有效期，核对用） | `internal/tunnel/nebcert/nebcert.go`（`InspectDevice`） |
| 新管理接口与同步字段 | `internal/control/control.go`；`api/openapi/v1.yaml` |
| 实验网脚本 | `test/integration/m2a/restore_lab.sh` |
| 文档 | ADR 0020；dev/02、03、06、10、11 |

没有新增依赖；`third_party/nebula/` 没有改动。删掉了只有一个 `doc.go` 的占位包 `internal/gateway/auditrx`：审计接收一直在 `internal/gateway/sync`（ADR 0017 已说明），dev/02、03、06 的指向随之更正。

### 修掉的缺口

- **签发端库回退后签名器序号冲突**（任务卡已知问题）：恢复后进入恢复模式，一切签署拒绝；`reconcile` 按证据重建后在最高版本之上跳过余量重签。
- **网关不拒同序号不同内容的状态包**：现在回 409 `fork`；更低的序号回 409 `rollback`。
- **端点没有证明的同步一路不查高水位**（M1-C 遗留）：现在一样拒绝回退与分叉。
- 本批设计中发现并堵上的：
  - 核对之后，仍在运行的旧签名器会带着内存里的旧序号接着签：登记簿里的签名器状态与内存不一致时停签（`ErrSignerStale`）。
  - 一份过时的签发端副本可能覆盖真实的最新提交记录：写之前核对，记录更新或同序号不同内容时置恢复模式并停签。
  - 只凭撤销之前的检查点重建会让撤销复活：缺最新确认记录时保持恢复模式（T10）。
  - 网关恢复后不知道备份之后入网的设备：`qiao-admin redeliver` 补交。
  - 网关恢复模式期间若给出与端点相同的状态包、空的对端表，端点会接受并断开已有业务，直到签名器下次推送：改为只给“恢复中”标志，端点什么都不改（`TestAcceptIgnoresRecoveringGateway`）。

## 2. 已运行验证

### 2.1 实验网

`test/integration/m2a/restore_lab.sh`（新增），输出 [`lab/restore_lab.txt`](lab/restore_lab.txt)，58 项全部通过。签名器每 3 秒续签、每 4 秒写一份检查点；检查点目录在管理端目录之外（代表另一块盘）。

1. **备份**：网关与签发端在运行中各写一份备份（0600）。两份备份里都找不到解锁秘密、SMTP 口令、私钥、明文数据库头与账号邮箱。错误的秘密打不开两种备份；改动头部或正文末块的一个字节都被拒绝；失败的恢复不留目录、不留临时目录。
2. **备份之后**：撤销 C；D 入网，D→B 授权；新授权 B→A；B 在本机拒绝 A→B tcp/9300（B 上有服务在听，仍不通）；审计传完；签名器写下新的检查点与 `latest.json`。
3. **网关恢复到空目录**（[`lab/restore-gw.txt`](lab/restore-gw.txt)）：作废网页会话、登录挑战与独立恢复凭据，进入恢复模式。恢复出来的库缺 3 条审计链的新批次，也没有 D 的登记。旧网页会话失效，重新登录后总览页有恢复模式横幅；新设备入网被拒（`recovering`）。A 的状态序号与策略版本都没变，本机记下网关处于恢复模式；A→B、B→A 的业务照常。
4. **解除、补交、补传、核对**：签名器推送后网关解除恢复模式；备份里还是“已签发”的 C 按撤销名单标为 `revoked`，横幅消失。补交前 D 的同步被拒（网关不认识它）；`qiao-admin redeliver` 补登 D（[`lab/restore-redeliver.txt`](lab/restore-redeliver.txt)），再跑一次报告一致；D 同步恢复，D→B 连通。各端按网关告知的链头补传，丢失的 3 条链头都回到网关；`qiao-gateway checkpoint-check` 对照丢失之前的最新检查点全部一致（[`lab/restore-checkpoint-check.txt`](lab/restore-checkpoint-check.txt)）。
5. **签发端用撤销 C 之前的备份恢复**（[`lab/restore-adm.txt`](lab/restore-adm.txt)）：签名器拒绝签发并退出；撤销被拒。只给撤销之前的检查点时保持恢复模式，提示缺少最新确认记录（[`lab/restore-reconcile-old.txt`](lab/restore-reconcile-old.txt)，T10）。给出网关当前状态、`latest.json` 与 A 的导出（[`lab/restore-export-a.txt`](lab/restore-export-a.txt)）后核对通过（[`lab/restore-reconcile.txt`](lab/restore-reconcile.txt)）：C 为已撤销，D 补登，策略 5 → 105、提交序号 3 → 103。重启签名器后 A、B、D 接受新的一版，没有报告分叉或隔离，签名器照常运行；C 没有复活；A→B、B→A、D→B 的授权照常（授权世代沿用）；B 的本机拒绝仍在。
6. **并发与回退（T13）**：两个 `qiao-admin approve` 同时批准同一申请，只产生一个设备编号：证据这一遍一方成功，另一方以退出码 1 报“网关上没有编号为…的待批申请”（它查网关时申请已被对方批完）；开发中的几遍里也出现过两方都成功、拿到同一编号的情形（签发端按授权公钥幂等）；E 在登记簿与网关各一条，地址只分配一次（[`lab/restore-concurrent-approve.txt`](lab/restore-concurrent-approve.txt)）。两个 `qiao-admin policy --file` 同时发布，两份都成功、按顺序各占一版，各端收敛到最终一版且没有分叉或隔离；已有授权照常，本机拒绝仍在（[`lab/restore-concurrent-publish.txt`](lab/restore-concurrent-publish.txt)）。把撤销之前的老状态包重放到 `/v1/state`，网关回 409 `rollback`，各端版本不变，C 仍为已撤销。
7. **秘密**：服务日志、命令输出与端点导出里没有解锁秘密、SMTP 口令与私钥。

每个脚本先输出到临时目录跑一遍，再写进证据目录跑一遍，两遍都全部通过。

回归（输出写到临时目录，未改写原证据）：在本批工作树里重跑 M1 与 M2-A 前两批的实验脚本。

| 脚本 | 结果 |
| --- | --- |
| m2a/revoke_lab、m2a/renew_lab | 全部通过 |
| m1a/install_lab、m1c/grants_lab | 全部通过 |
| m1d/local_lab、m1d/site_lab | 全部通过 |
| m1e/audit_lab、m1e/links_lab、m1f/open_lab | 全部通过 |
| m1d/web_lab | 第一遍 1 项未通过（脚本写法，见下）；修正后重跑全部通过（`site_lab` 同样改过后也重跑通过） |
| m1b/paths_lab | 5 项未通过（脚本时序，第二批代码同样复现，见下）；修正后重跑全部通过（中继送达 20/20，G 物理口上明文标记 0 次；有业务流量时 494ms 切回直连） |
| m0c/tun_leak | 通过 |
| m0a/relay_ciphertext | 第一遍退出码 1（`scripts/lab/up.sh`，与第二批记的相同），再跑通过 |

- **web_lab**：未通过的仍是第二批记下的那一项“只读审计员登录，页面标明角色”，这次查明了原因。脚本开着 `pipefail`，写法是 `page … | grep -q 字样`：`grep -q` 一匹配就退出，`page` 还在往管道里写剩下的页面，收到 SIGPIPE 以非零退出，整条管道于是判为失败。页面越长、字样越靠前越容易出现，所以时有时无。改为先把页面存成文件再查（`lib/web.sh` 的 `has`），`web_lab.sh` 与 `site_lab.sh` 里同样写法的 8 处一并改掉。第二批 2.1 记的“原因未查明”即此。
- **paths_lab**：第 2、3 步的 5 项未通过：切到中继后 8080 不通，所以没有业务流量，也就不切回直连。原因在脚本：M1-F 起 `qiao-admin init` 默认 open，第一版策略里有一条“任意设备之间都可以申请”的规则；脚本发布新策略后只等“A 看得到 B 且两端证明有效”就申请，这在旧的默认规则下已经成立，于是申请与批准都绑在默认规则的编号上。几秒后新策略到达，规则编号变了，已批准的 8080 按规则编号失效，待批的 8081 按新规则重签，B 以“中央策略没有覆盖”拒收旧修订。这是按设计的行为（授权绑定规则编号与授权世代，ADR 0011；默认规则见 ADR 0016），不是缺陷。在第二批提交 `cb0bf23` 的工作树里跑同一脚本，同样 5 项未通过；第二批回归那一遍通过，是那次申请恰好晚于新策略到达。脚本改为 `init --default-policy closed`（与它“没有规则时默认拒绝”的前提一致），并等两端的 `policy_version` 都到了刚发布的版本再申请。
- 单元测试 `TestRedeliver` 偶发失败：补交清单按入网时间、再按设备编号排序，同一秒入网的两台设备顺序随编号随机；测试改为不依赖这个顺序。

### 2.2 单元测试

- 备份格式：`TestBackupRoundTrip`、`TestBackupRejectsTampering`（秘密不对、用途不符，头部或正文被改动、截断、调换、追加，都打不开，也不返回部分内容）、`TestBackupNames`。
- 网关：`TestRecoveryMode`（恢复时刻及之前签的凭据拒收；只给恢复标志；写入类操作拒绝；恢复时刻同一秒签的证明不解除）、`TestRecoveryVoidsWebSecrets`、`TestPushStateRejectsFork`、`TestAuditHeadsForCheckpoint`（重放同一份证明拿不到链头）、`TestCheckpointCheck`、`TestExportState`、`TestRedeliver`、`TestRecoveryNotice`（网站横幅）。
- 端点：`TestAcceptIgnoresRecoveringGateway`、`TestAcceptHighWaterPreventsRollback`（新增无证明一路）、`TestExportState`（导出里没有任何密钥文件的内容）；`TestAuditReconcile`。
- 签发端：`TestReconcileRebuildsFromEvidence`（只有中途检查点时 `ErrNotCurrent`）、`TestReconcileKeepsRecoveryWithoutEvidence`、`TestReconcileRejectsForkedEvidence`、`TestSignerHalt`、`TestSignerStaleWhenAnotherCommitted`、`TestConcurrentApproveSameRequest`（两个签发端实例、16 路同时批准同一申请：一个编号、一条登记；换地址再批被拒）；`TestLatestRecord`。

## 3. 已从源码核实

- 端点的验证器接受与高水位同序号、同内容的证明（`internal/freshness/verifier.go` 第 176～192 行只拒回退与分叉）。所以恢复模式期间若网关照给状态包而不给对端，与备份一样新的端点会清空对端；这就是改为只给标志的原因。实验网里各端都比备份新，这个情形没有在实验网复现，靠单元测试覆盖。
- 同步出错时 qiaod 不对照审计链头（`cmd/qiaod/loop.go` 的 `startSync` 只在 `Accept` 成功后调用 `AuditReconcile`），网关在恢复模式期间也不给链头，所以补传在网关解除恢复模式之后开始；实验网 A 的日志与此一致。
- 签发端 `Approve` 在同一事务里按授权公钥查已有登记，有则原样返回（`internal/admin/admin.go` 第 334 行）；SQLite 写事务串行，所以并发批准同一申请不会产生第二个编号。
- 网关恢复只写进空目录：先写临时目录、完整性检查、核对网络，全部成功才改名换上（`cmd/qiao-gateway/backup.go`）。

## 4. 尚待验证

- **内网真机**：大库的备份与恢复耗时（规格第 10 节 RTO 2 小时、RPO 24 小时）；检查点目录放在独立盘或另一台机器上的实际部署；真实 SMTP 下恢复后重新登录。
- **网关与签发端同时丢失**（ADR 0020 第 9 条的顺序）：只从源码与单元测试核对（`--no-gateway`），实验网没有走一遍。后续（M3-A 第十九批）：已在实验网按第 9 条的顺序走通（两边都用撤销之前的旧备份；撤销没有复活，端点不隔离，备份之后入网的设备补交）。见 [../M3-A/gaps-b19/](../M3-A/gaps-b19/README.md) 第 2.1 节。真机演练仍待内网验证。
- **端点留存期之外的审计**：超过 `qiaod --audit-keep` 的批次无法补回，检查点核对会报缺失；实验网没有构造这种情况。
- **恢复模式期间端点的证明到期**：恢复模式拖得比证明寿命长时，各端按截止时间停止业务；没有实测。后续（M3-A 第十九批）：已实测（证明寿命 30 秒）。各端到截止停止业务，签名器起来、网关解除恢复模式后约 3 秒自动恢复，不用重新批准。见 [../M3-A/gaps-b19/](../M3-A/gaps-b19/README.md) 第 2.2 节。

## 5. 已知限度

- 恢复模式期间不能入网、改名、续证、发布，要等签名器推送。签名器不在运行时，恢复模式一直持续。
- 网关恢复后，各账号须重新生成恢复码，管理员须重新生成独立恢复凭据。
- 签发端核对之后，端点看到的版本号一次跳 100（`--margin`）。
- 网关恢复之后、`redeliver` 之前，备份之后入网的设备同步被拒，补交后自动恢复。
- 检查点目录默认在管理端目录下；不改到独立盘，签发端目录丢失时就没有最新确认记录，只能建立新的信任世代（第 5 批）。

# 第四批：网页账号恢复

决定与理由见 [ADR 0021](../../adr/0021-网页账号恢复.md)。本批没有需要负责人决定的事项：各项都按 WEB-03 原文做，只收紧（单凭邮件码做不了任何一项；受限恢复会话只能换绑）。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 账号安全操作：按用途的邮件挑战、一次事务核对邮件码与当前动态码 | `internal/gateway/auth/recover.go`（`StartSecure`、`stepUp`）、`challenge.go`（新用途、给新地址发信） |
| 更换认证器（新种子待确认，确认前旧的有效） | `recover.go`（`BeginRebind`）、`session.go`（`ConfirmTOTP`）；网关库第 9 版迁移 `accounts.totp_pending` |
| 恢复码登录、受限恢复会话 | `recover.go`（`RecoverWithCode`、`RecoverSetup`、`StageRecover`）；`internal/gateway/web/login.go`（`/login/recover`、`/v1/auth/recover`） |
| 关闭动态码、重新生成恢复码、更换邮箱 | `recover.go`（`DisableTOTP`、`RenewCodes`、`ChangeEmail`）；`internal/gateway/web/account.go`（`/account/op/{op}`） |
| 控制台恢复（独立恢复凭据） | `recover.go`（`ConsoleRecover`）；`qiao-gateway account recover`（`cmd/qiao-gateway/web.go`） |
| 账号安全通知；登录要素变化后会话轮换 | `recover.go`（`notify`、`rotate`） |
| 页面 | `web/templates/account.html`（账号安全页、`secure_op`、配对页与恢复码页）、`login.html`（动态码页的恢复入口、`recover`） |
| 网关恢复时清掉待确认种子 | `internal/recovery/recovery.go`（`Void`） |
| 实验网脚本 | `test/integration/m2a/account_lab.sh`；`test/integration/lib/mailcode.py` 取码时跳过不含码的通知 |
| 文档 | ADR 0021；dev/06、07、10、12；`api/openapi/v1.yaml` |

没有新增依赖；`third_party/nebula/` 没有改动；设备接口与本机接口没有改动。

### 修掉的缺口

- 账号安全页写着“关闭或更换认证器……在后续版本提供”；恢复码生成了却没有使用入口；独立恢复凭据只能生成不能用。现在都有了。
- 开启动态码后当前会话的令牌不变：改为一律轮换。
- 网关从备份恢复后恢复码全部作废（ADR 0020），但没有办法重新生成：新增“重新生成恢复码”。

## 2. 已运行验证

### 2.1 实验网

`test/integration/m2a/account_lab.sh`（新增），输出 [`lab/account_lab.txt`](lab/account_lab.txt)，64 项全部通过。只用网关 G 与节点 S（收信桩与 curl “浏览器”、无头浏览器）。

1. **开启动态码**：显示 10 个恢复码，给本人发通知；账号安全页显示恢复码余量与三项操作入口（[`lab/account-page.html`](lab/account-page.html)，防伪令牌已隐去）。
2. **更换认证器**：确认邮件写明用途；只有邮件码、动态码错误都不给新的配对资料；确认之前其他会话照常、旧认证器仍能登录；新认证器首码确认后换发当前会话，其他浏览器退出，旧种子与旧恢复码不再被接受，通知本人。
3. **用恢复码**：动态码页有入口；同一枚恢复码两个浏览器同时提交只成功一次；受限恢复会话进不了任何管理页面，也发起不了别的操作；换绑完成前原有会话照常，完成后全部退出；用过的与换绑前没用过的恢复码、丢失的那个认证器都不再被接受；“用了一枚恢复码”“用恢复码更换了认证器”两封通知。
4. **重新生成恢复码、关闭动态码**：只有邮件码关不掉，恢复码不能代替当前动态码；邮件码加当前动态码才关闭，控制台 `account list` 显示未开启。
5. **更换邮箱**：新旧地址各一封确认邮件；只有原地址的码不改；两个码都对才改，角色不变；通知原地址（新地址打了掩码）；之后原地址收不到登录码，页面应答不变。
6. **两者都丢**：只有邮箱访问权时停在动态码页；错误的凭据被拒；`qiao-gateway account recover --credential-file … --new-email …` 清除动态码、改邮箱、退出全部会话，原地址与新地址都收到通知（[`lab/account-mail-notice.txt`](lab/account-mail-notice.txt)）；同一份凭据不能用第二次；用掉后可以重新生成。
7. **留痕与秘密**：操作记录页有各项操作的中文名，重新生成独立恢复凭据也留痕；10 封通知里没有任何验证码或恢复码；网关目录（库及其日志文件）、网关日志与证据目录里查了 74 项秘密（种子、恢复码、恢复凭据、验证码），都没有。
8. **页面**：账号安全页、四个操作页、动态码页与恢复码页由无头浏览器打开（深色、浅色、400px 窄窗各一张，[`lab/pages/`](lab/pages/)）：只请求本站、没有脚本、窄窗不横向溢出；与 M1-D 页面的版式一致。

实验网里发现并修正了一处缺陷：`qiao-gateway account recover` 在控制台用的是一个拒绝发信的替身，写通知失败使整个恢复事务回滚，命令退出码 1。单元测试用的是假邮件队列，没有覆盖到。改为把通知在同一事务里放进库里的加密发信队列，由运行中的网关每秒取出投递（ADR 0021 第 8 节已写明）。脚本本身也修了一处：受限恢复会话里试图发起其他操作的那一步改写了保存配对页的文件，下一步取不到防伪令牌。

脚本先输出到临时目录跑到全部通过，再写进证据目录跑一遍，全部通过。

回归（输出写到临时目录）：`m1d/web_lab`、`m1d/site_lab`、`m2a/restore_lab` 全部通过。第一遍三个都在 A 与别的节点之间不通：第三批回归跑过的 `m0c/tun_leak.sh` 在第 4 节起的隧道持有者没有被收掉，一直占着 A 上的 `qiao0`。原因是那一节在 `{ … } | tee` 的子 shell 里起持有者，退出清理看不到它的进程号。脚本改为把进程号写进文件，清理时按文件收掉；重跑 `tun_leak` 后 A 上不再留下接口，三个脚本重跑通过。第三批回归表里 `m0c/tun_leak` 的“通过”指它自身的结论，那一遍留下的持有者是这里查到的。

### 2.2 单元测试

- `internal/gateway/auth`：
  - `TestRebind`：只有邮件码、动态码错都不行；换绑的码不能拿去关闭；确认前旧认证器能登录；确认后旧种子、旧恢复码、旧会话作废；通知。
  - `TestDisableNeedsTOTP`：只有邮件码、恢复码代替动态码都关不掉。
  - `TestRecoveryCodeLogin`：管理会话不能用恢复码；受限恢复会话不能发起其他操作；换绑后旧种子、用过与没用过的旧恢复码都作废；通知里没有恢复码。
  - `TestRecoveryCodeConcurrent`：8 个受限凭据同时提交同一枚码，只成功一次。
  - `TestRecoveryCodeAttempts`：恢复码与动态码共用试错次数。
  - `TestRenewCodes`、`TestChangeEmail`（缺任何一个码、两码对调、换目标地址都不行；新地址已被占用时不发信）、`TestConsoleRecover`（错误凭据、没有的账号、用第二次都拒绝；用掉后可以重新生成）。
  - `TestTOTPEnrollAndStepUp` 改为期待开启后会话轮换。
- `internal/gateway/web`：`TestAccountRecoveryPages`（各页面经 HTTP 走一遍；受限恢复会话访问管理页面都跳回 `/login/recover`；各操作都有中文名）。
- `make all`、`make race` 通过；`go test -race -count=3 ./internal/gateway/auth/` 通过。

## 3. 已从源码核实

- 恢复码的消费是 `update recovery_codes set used_at = ? where account_id = ? and code_mac = ? and used_at = 0`，以影响行数判定；SQLite 写事务串行，所以同一枚码不会被两次成功消费（`internal/gateway/auth/recover.go`）。
- 受限恢复会话不是 `StageFull`：网站的 `authed` 对它一律跳回恢复页，`base` 不给它导航；鉴别服务里除 `RecoverSetup` 与 `ConfirmTOTP` 外的操作都要求 `StageFull`。
- 账号安全操作的挑战以会话的防伪令牌为“浏览器标识”；`rotate` 删除本账号的全部挑战，所以会话一换，未用完的挑战即作废。
- 通知邮件的正文只由站点名、掩码后的邮箱、固定的变更文字与时间拼成（`notify`），不经手任何码。

## 4. 尚待验证

- 真实认证器 App（手机）扫码、手机与网关的时钟偏差：待内网真机验证。
- 真实邮件客户端里通知邮件的显示：待内网真机验证。
- 实验网只在 G、S 两个节点之间验证；网站经真实浏览器操作的体验（不是 curl 与无头浏览器）：待内网真机验证。

## 5. 已知限度

- 独立恢复凭据用掉以后、重新生成之前，“两者都丢”没有出路；控制台输出会提示马上重新生成。
- 发信配额记在网关内存里，重启即清零（M1-D 起如此，dev/10 已写明）。

# 第五批：换机与信任世代轮换

决定与理由见 [ADR 0022](../../adr/0022-换机与信任世代轮换.md)，运维步骤见 [dev/13](../../dev/13-信任世代轮换.md)。

负责人已定两项：

- 换钥即换机，授权不继承；
- 信任根轮换做带外重新引导的最小工具。

其余按“只收紧”定：

- 新世代拒绝沿用旧密钥；
- 网关与 qiaod 运行时拒绝轮换；
- 控制通路 TLS 一并更换。

本批对应任务卡分批表第 5 行：

- **设备密钥与日志签名密钥**：按“换钥即换机”，用 `qiao-admin replace`。
- **管理端三把角色密钥**：随信任世代整体轮换。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 换机：签发端一个事务里批准新机、撤销旧机、记替换关系 | `internal/admin/replace.go`（`Replace`、登记簿第 7 版 `replaces`）；`admin.go` 拆出 `approveTx`、`revokeTx` |
| 换机命令：并排核对、确认、交给网关、撤销送达后改回旧名 | `qiao-admin replace`（`cmd/qiao-admin/devices.go`）；`devices` 第 7 列“替换自” |
| 新信任世代（管理端） | `admin.InitNext`；`qiao-admin init --next-generation --from` |
| 新信任世代（网关）：核对、归档、新库迁入网页账号 | `cmd/qiao-install/rotate.go`（`rotateGateway`）；`qiao-install gateway --rotate`；网站操作记录 `gateway.rotate` |
| 新信任世代（端点）：核对、归档、全新密钥入网、名称沿用 | `rotate.go`（`rejoinClient`）；`qiao-install client --rejoin`；`endpoint.CurrentName` |
| 实验网脚本 | `test/integration/m2a/rotate_lab.sh` |
| 文档 | ADR 0022；dev/13（新增）；dev/06、07、10；`docs/README.md` |

- 没有新增依赖；`third_party/nebula/` 没有改动。
- 设备接口、管理接口、本机接口都没有改动，`api/openapi/v1.yaml` 不用改。
- `internal/cli` 的本机解锁文件名改为导出的 `LocalUnlockFile`（安装器归档时要跳过它）。

### 修掉的缺口

- 此前没有换机命令：“先撤销、再在新机上入网”两步之间有空档，登记簿里也看不出新旧两台的关系。
- 信任世代在 `init` 里固定为 1，没有任何途径改它。现在有了管理端、网关、端点三处的轮换命令。
- 第一批“已知限度”里的“没有换机命令”已划掉。

## 2. 已运行验证

### 2.1 实验网

`test/integration/m2a/rotate_lab.sh`（新增），输出 [`lab/rotate_lab.txt`](lab/rotate_lab.txt)，53 项全部通过（另有 3 条记录）。用到 S、G、A、B、C 五个节点：B 上跑真实 sshd；A2、C2 是在 A、C 两台机器上换上的新机。

1. **换机前**：A→B tcp/22 已批准，A 经 SSH 登录 B，一条长会话持续输出。
2. **核对**：
   - 新机以 node-a-new 提交申请（旧 A 仍占着 node-a）。
   - `qiao-admin replace` 执行前并排显示新旧两台的名称、地址、编号与完整指纹，并写明授权不继承（[`lab/replace-preview.txt`](lab/replace-preview.txt)）。
   - 非交互运行不加 `--yes`：拒绝。指纹差一位：拒绝。
   - 两次拒绝后旧 A 仍是活跃，SSH 长会话照常。
3. **执行换机**（[`lab/replace-run.txt`](lab/replace-run.txt)、[`lab/replace-devices.txt`](lab/replace-devices.txt)）：
   - 命令在等待内把新机改回 node-a。
   - 新机是新编号、新地址；登记簿里旧 A 已撤销，新机第 7 列为“替换自 node-a（旧编号）”。
   - 旧 A 的 SSH 长会话在几秒内断开，之后不能再连。
4. **授权不继承**：
   - 新机本机显示 node-a；A2→B tcp/22 不通；B 上给旧 A 的授权不再生效。
   - A2 重新申请、B 重新批准后 SSH 成功。
   - B 看到的新机指纹与新机屏幕上的一致，与旧 A 不同（[`lab/replace-fingerprints.txt`](lab/replace-fingerprints.txt)）。
5. **签名器停着时换机**：
   - `--wait 4s` 等不到网关释放 node-c，命令仍成功，并提示用 `qiao-admin redeliver` 补交（[`lab/replace-wait.txt`](lab/replace-wait.txt)）。
   - 签名器恢复后 `redeliver` 把新名称交给网关；再跑一次显示一致；C2 显示 node-c。
6. **轮换到第 2 世代**：
   - 停旧签名器后约 21 秒（证明寿命 20 秒）各端停止业务。
   - `init --next-generation` 给出同一网络第 2 世代的新指纹（[`lab/rotate-init.txt`](lab/rotate-init.txt)）。
   - 网关运行时 `--rotate` 拒绝，且没有改动；不加 `--rotate` 时提示加上。
   - 停网关后 `--rotate` 成功（[`lab/rotate-gateway.txt`](lab/rotate-gateway.txt)）。旧库、信任根、引导文件、控制通路 TLS、隧道密钥都进了归档；`web.key`、`smtp.cred`、`gateway.json` 留下（[`lab/rotate-archive.txt`](lab/rotate-archive.txt)）。
   - 第 2 世代管理端签网关证书后装上；新引导文件是第 2 世代，网关 TLS 指纹已更换。
   - 网页账号迁入；轮换前登录的网页会话失效；同一账号用邮件验证码重新登录成功；操作记录页有“信任世代轮换 第 1 世代 → 第 2 世代”。
7. **各端重新入网**：
   - 不加 `--rejoin` 时提示加上；qiaod 运行时 `--rejoin` 拒绝，且没有改动。
   - B 第一次 `--rejoin` 用了无效邀请：已归档，入网失败（[`lab/rejoin-b-bad-invite.txt`](lab/rejoin-b-bad-invite.txt)）。换一份邀请重跑时不再归档（[`lab/rejoin-b.txt`](lab/rejoin-b.txt)）。
   - B、A2 用新密钥重新入网，名称沿用 node-b（取自归档）、node-a（换机后改回的名字）。
   - 第 2 世代里 A2→B tcp/22 先不通，重新申请、批准后 SSH 成功（[`lab/rotate-devices.txt`](lab/rotate-devices.txt)）。
8. **旧世代的材料一律不认**：
   - 没轮换的 C2 证明过期，第 2 世代的 B、A2 看不到它，它也连不到 B；它与网关的隧道握手一直超时（[`lab/rotate-old-device-doctor.txt`](lab/rotate-old-device-doctor.txt)）。
   - 拿第 1 世代的引导文件装新设备：网关 TLS 指纹不符，装不上。第 1 世代引导文件配第 2 世代指纹：拒绝。
   - 第 1 世代签发端签的状态包推给新网关：`bad_request`（状态对象未通过验证）。第 1 世代签发端的管理请求：`admin_auth`。
   - 之后第 2 世代业务照常。
9. **秘密**：服务日志与证据里没有解锁秘密、SMTP 口令、独立恢复凭据、邀请码。

实验网里查到并修正的问题：

- **安装器**：`--rejoin` 归档之后，入网没走完（邀请无效），换邀请重跑时名称退回主机名。这一步已认得自己是在同一世代上重跑，就不会再归档，名称却没处取。现改为取本机现有的名称，没有就取最近一份归档里的。补了单元测试，实验网加了这一步。
- **换机命令的提示**：`--wait` 等不到时把网关的“可改用 node-c 2”原样打出来，容易误导。现改为说明撤销还没送达网关。
- **脚本自身**：
  - 待批时 `qiaoctl status` 退出码为 3，没有兜住；
  - 引导文件里的字段名写错；
  - `qiao-gateway invite --out` 不覆盖已有文件，旧邀请被重用；
  - sshd 就绪检查在组网地址上连自己会被出站保护卡住，改为看监听；
  - 摘录命令输出时用 `cut -c` 按字节截断，中文被截出半个字，改为按字符截断。

脚本先输出到临时目录跑到全部通过，再写进证据目录跑一遍，全部通过。

回归（输出写到临时目录，未改写原证据）：在本批工作树里重跑，全部通过。

| 脚本 | 通过 | 未通过 |
|---|---|---|
| `m2a/revoke_lab` | 24 | 0 |
| `m2a/renew_lab` | 40 | 0 |
| `m2a/restore_lab` | 58 | 0 |
| `m2a/account_lab` | 64 | 0 |
| `m1a/install_lab` | 45 | 0 |
| `m1c/grants_lab` | 70 | 0 |

### 2.2 单元测试

- `internal/admin/replace_test.go`：
  - `TestReplace`：新设备批准、旧设备撤销在同一版成员与撤销状态里；替换关系；原样重试不出新版本。
  - `TestReplaceRefused`：以下情况拒绝，且状态与登记簿不变——用旧设备自己的密钥、旧设备不存在、新申请已替换了别的设备；旧设备已撤销时仍可换。
  - `TestInitNext`：同网络同网段世代加一，三把密钥与根证书全换；默认策略带过去；旧目录不变；新登记簿为空；可重入；以下情况拒绝——同一目录、在已是第 2 世代的目录里建第 4 世代、目录里是旧世代的密钥文件（拒绝后不写信任根）。
- `cmd/qiao-install/rotate_test.go`：
  - `TestRotateGateway`：以下情况在动文件之前拒绝——指纹不符、别的网络、网关在运行；同一世代重跑什么都不做。轮换后：归档清单正确；`web.key` 等留下；账号、恢复码、恢复凭据原样迁入；会话与登记不迁；操作记录一条；往回轮换拒绝。
  - `TestRejoinClient`：以下情况拒绝，且不动本机密钥——指纹不符、别的网络、引导文件与指纹对不上、qiaod 在运行、没入过网。轮换后：除解锁文件外全部归档，旧名沿用；入网没走完时重跑不再归档，名称取自归档。
- `make all`、`make race`、`make docs-check`、`make upstream-check` 通过。

## 3. 已从源码核实

- 信任根指纹覆盖世代（`core.TrustBundle.Fingerprint`）。所以第 1 世代的引导文件或带外指纹，与第 2 世代互不相认，端点在落盘前就拒绝（`endpoint.Enroll` 第 1 步）。
- 第 2 世代的三把角色公钥与第 1 世代不同。新鲜度证明、策略、成员、撤销、名称、绑定、管理请求的验签都只认信任根里的密钥（`core.TrustBundle.Resolver`），旧世代签的对象验不过。
- 新签名器遇到旧世代的最新提交记录（`latest.json`）时验不过、当作没有（`checkpoint.CheckLatest`），不会因此停签。运维手册建议换一个检查点目录。
- 换机事务里，批准沿用 `approve` 的全部检查（同地址唯一活跃、密钥从未用过、按授权公钥幂等）。撤销与批准在同一次 `signState` 里出新版本。

## 4. 尚待验证

- 真机上的完整轮换演练：含 systemd 服务的停起、多台真实设备重新入网的耗时、真实浏览器重新登录。待内网真机验证。
- 管理端主机真的失陷时，在另一台干净主机上建新世代（`--from` 只拷 `trust.json` 与 `default-policy`）：手册写了，实验网没有单独做。后续（M3-A 第十九批）：已在实验网做（另一个节点、另一份解锁秘密、只有这两个文件的 `--from` 目录），轮换到第 3 世代后业务恢复；失陷主机手里的旧密钥与它自己另建的世代，新网关与设备都不认。见 [../M3-A/gaps-b19/](../M3-A/gaps-b19/README.md) 第 2.3 节。
- 时钟回退、长时间断网的设备在轮换后回来：实验网只做了“一直没轮换的 C2”。

## 5. 已知限度

- 轮换期间全网业务中断，直到各端重新入网、重新批准；中断时长取决于设备数与审批速度。
- 旧世代审计中没传完的部分只留在各端归档里，新世代网关不收。
- 安装器判断 qiaod 是否在运行，只看 qiaod 不带 `--socket` 时的位置；改过套接字位置的部署要操作者自己先停 qiaod（手册已写）。
- `qiao-admin reconcile` 重建登记簿时不恢复“替换自”这一列；它只是记录，不参与任何判定。

# 第六批：三机业务、邮件故障、首次使用、桌面故障、端点失陷

本批对应任务卡分批表第 6 行：三机业务（T05）、邮件延时（T18）、用户实操的脚本化部分（T25）。计划里的桌面故障（T21）、端点失陷的网络层（T08）、申请防重复与频率限制（UX-03）也放在这一批。

几项由我按“只收紧”定，写在文档里，没有另立 ADR：

- 同一对端之间待处理申请的上限默认 10 条（规格 UX-03 要求频率限制但没给数；dev/10）。
- SMTP 一次投递的时限默认 15 秒（规格没给数；dev/10）。
- 规格没有定义“C 的管理页”。实验里取 C 的 9443，从不授权。
- 安装器在默认安装位置建读取组与操作组，`--operator` 把人加进操作组；只加不减（ADR 0012 原文就写了“安装器负责建组”，此前代码没做）。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 防重复：同一对端同一端口已有有效授权时不另建，提示原来那条的编号 | `grants.Book.CheckNotAllowed`；`cmd/qiaod/local.go`（request、draft）；本机接口返回 409（`ipc.AsError`） |
| 频率限制：两台设备之间待处理的申请有上限；源端超出留作草稿，目的端超出拒收、对方排队重发 | `grants.Book.SetPendingLimit`、`tooManyPending`；`qiaod --max-pending-per-peer` |
| 同一端口两条授权时撤回或取消一条不连累另一条；撤回后读回仍放行时指出另一条 | `cmd/qiaod/local.go`（`block`、`otherApproved`） |
| SMTP 投递时限可配置；验证码页的邮件故障提示 | `mail.Config.Timeout`、`qiao-gateway smtp-set --timeout`；`web/login.go`（`MailOK`）、`web/templates/login.html` |
| 安装器建组、加人 | `qiao-install client --operator / --read-group / --operator-group`；`internal/hostnet/groups_linux.go`（`EnsureGroups`、`AddToGroup`） |
| 终端批准卡片与托盘卡片写出服务名（“SSH · tcp/22”），与管道输出的卡片一致 | `cmd/qiaoctl/render.go`（`cardTTY`）；`desktop/qiao_tray/model.py`（`card`） |
| 托盘：服务重启后自动重连的界面冒烟 | `desktop/qiao_tray/tests/gui_smoke.py`（整个应用一段） |
| 实验工具 | `test/tools/rogue`（失陷节点：用 A 自己的证书与密钥直接起上游节点，不带 qiao 策略层；与 `tunneld` 一样只在实验网用、不进发行包）；`test/integration/lib/modelapi.py`（假模型 API）；`smtpsink --delay`；`tray_ops.py` 加“申请”“搜索” |
| 实验网脚本 | `test/integration/m2a/business_lab.sh`、`mail_lab.sh`、`firstuse_lab.sh`；`lib/lab.sh` 支持每个节点各自的解锁文件 |
| 文档 | ADR 0012（安装器建组）；dev/06、07、10；`api/openapi/local-v1.yaml`；`docs/README.md` |

- 没有新增依赖；`third_party/nebula/` 没有改动。
- 设备接口与管理接口没有改动。本机接口 `POST /v1/ops` 的 request、draft 新增两种 409。

### 修掉的缺口

- **qiaod 的数据面阻断**：撤回、拒绝、取消先直接在数据面封住，之后重算规则。同一端口有两条已批准的授权时，撤回一条之后规则摘要与上次相同，qiaod 认为没有变化、不再下发，另一条也就一直被挡着。三机实验第 3 步发现。现在每次直接封住之后都强制重算。
- UX-03 防重复：此前同一端口已有有效授权时仍可再建一条。
- UX-03 频率限制：此前没有待处理申请的数量限制。
- SMTP 投递时限写死 15 秒；验证码页没有邮件故障提示（只有登录页有）。
- 安装器不建组，与 ADR 0012 不符。
- 终端里的批准卡片和托盘卡片只写“tcp/22”，看不出是什么服务（首次使用实验发现）。
- 收信桩重启后从 1 重新编号，覆盖先前收到的邮件（邮件实验发现）。

## 2. 已运行验证

### 2.1 实验网

**三机业务与端点失陷** `m2a/business_lab.sh`（新增），输出 [`lab/business_lab.txt`](lab/business_lab.txt)，62 项全部通过（另有 4 条记录）。中央策略只有 A→B tcp/22 与 B→C tcp/8443 两条。A、B、C 各用自己的解锁文件。B 上跑真实 sshd，C 上跑假模型 API（HTTPS，合成令牌认证，8443）和一个从不授权的“管理页”（9443）。

1. **两跳业务（T05）**：
   - A 以 B 上的低权限账户 `qiaolab-agent`（不在 qiao 组）经真实 SSH 登录 B，在会话里调 C 的 API：令牌对时 200，不对时 401。网络层放行不等于应用放行。
   - 不通的：A 直连 C:8443 与 9443；B→C:9443；C→B:22；B→A:22；A→B 的 5432、8080、9000（都有服务在监听）。B 申请 C:9443、A 申请 C:8443：本机就拒绝。
   - 三端的规则各自只列与本机有关的（[`lab/business-rules-a.txt`](lab/business-rules-a.txt)、[`-b`](lab/business-rules-b.txt)、[`-c`](lab/business-rules-c.txt)）。
   - C 上 API 的访问记录只有 B 的地址；C 的连接日志只有与 B 的隧道（[`lab/business-connections-c.txt`](lab/business-connections-c.txt)）；C 的入口记录有 B 的 8443 申请与批准（[`lab/business-inbound-c.txt`](lab/business-inbound-c.txt)）。第二跳在网络层只能归到 B；分清是谁用了 B，要靠 B 上的账户与 C 上应用的令牌和访问记录（按勘误 D1、D2）。
2. **C 本机撤回 B→C**：SSH 长会话里每 0.2 秒调一次 API（[`lab/business-session.txt`](lab/business-session.txt)）。撤回后第二跳立即失败，SSH 会话照常输出。之后以下情况都仍拒绝：重新同步（发布新一版策略）、C 换一份构建（版本号不同）重启、再重启、把撤回之前的旧回执重放给 B。B 重新申请时，C 那边是一条新的待处理申请。
3. **防重复与频率（UX-03）**：
   - A→B:22 已有有效授权时再申请：不另建，提示原来那条的编号。
   - 7001 上两条已允许的授权：A 取消一条，另一条照常放行。7002 上两条：B 撤回一条时提示另一条仍在放行；再撤回另一条后不通。
   - A 对 B 已有 10 条待处理时，第 11 条留作草稿。A 改大自己的上限照发，B 拒收，待处理仍是 10 条；A 显示“已申请 · 待送达对端”，B 的服务日志写明原因。B 拒绝两条后，积压的两条自动送达。
   - B 上的 `qiaolab-agent` 执行 `qiaoctl approve`、`withdraw`：被拒（退出码 5），状态不变，本机事件记下越权尝试。
4. **端点失陷（T08），假设攻击者有 A 的 root**：
   - B 的状态目录拷到 A，用 A 的解锁材料打不开 B 的隧道密钥。
   - A 申请 B:5432：中央策略没有，本机就拒绝。
   - 停掉 A 的 qiaod、删掉出站保护，用 A 自己的证书与密钥起一个不带 qiao 策略层、防火墙全开的节点（`rogue`）：
     - 已批准的 A→B:22 仍可用（失陷设备保有已得到的授权，风险单列，靠撤销处置）；
     - B 的 12 个、C 的 6 个未授权端口逐个探测，全不通（含有服务在监听的端口和 C 的控制端口）；
     - 冒用 B 的地址访问 C:8443（此刻 B→C:8443 有效）：C 不放行；B 自己照常调用；
     - 改了一个字节的 A 的申请送给 B：不被采用，B 的记录不变；C 签给 B 的旧回执从 A 转送给 B：不被采用；A 连 C 的控制端口都到不了。
   - 管理端撤销 A：约 4 秒后（2026-12-10 注：证据输出 [`lab/business_lab.txt`](lab/business_lab.txt) 记的是约 2 秒，以输出为准）A 经自起的节点也连不上 B:22，再过 3 秒仍不通。B→C 不受影响（在 B 本机以 Agent 账户调 C 的 API 仍是 200）。
5. **秘密**：日志、证据与进程参数里没有 API 令牌和三台端点的解锁秘密。

**邮件故障与出口** `m2a/mail_lab.sh`（新增），输出 [`lab/mail_lab.txt`](lab/mail_lab.txt)，23 项全部通过（另有 1 条记录）。为省时间，验证码有效期取下限 1 分钟，投递时限取 3 秒。

1. 退信（服务器 550）：归为退信，不留在队列里重试；之后一封正常投递后状态恢复正常。
2. 服务器 1 秒后才应答（时限 3 秒）：送达，能用来登录。
3. 服务器 5 秒后才应答：按连不上归类，留在队列里重试（[`lab/mail-status-timeout.txt`](lab/mail-status-timeout.txt)）。验证码页提示故障，可以稍后重新发送或联系管理员（[`lab/mail-code-page.html`](lab/mail-code-page.html)，已抹去 CSRF 令牌）。已登录的后台照常可用。服务器恢复后几秒内补发到，仍在有效期内，能登录。恢复后验证码页不再提示。
4. G 到 S:2525 不通超过 1 分钟：队列里那封过期后清掉，状态记为“排队超过有效期，未投递”。恢复连通后没有补发；重新申请的验证码几百毫秒内送达，能登录。
5. 整个故障期间，A→B 的 SSH 长会话每 0.2 秒往返一次，最长间隔 407 毫秒；管理员的后台会话全程可用。
6. 整个实验期间，G 主动发起的 TCP 连接只有 S:2525，没有主动发起的 UDP（[`lab/mail-egress.txt`](lab/mail-egress.txt)，nft 动态集合记录）。
7. 网关日志、配置与证据里没有 SMTP 口令、解锁秘密、验证码。

**首次使用与桌面故障** `m2a/firstuse_lab.sh`（新增），输出 [`lab/firstuse_lab.txt`](lab/firstuse_lab.txt)，27 项全部通过（另有 3 条记录）。两台设备各由一个普通账户操作（A：`qiaolab-ua`，B：`qiaolab-ub`）。

1. **安装注册**：
   - 同一条安装命令跑两次：第一次提交申请，屏幕上给出本机指纹；管理员核对后批准；第二次领取身份。
   - `--operator` 建了读取组与操作组，并把账户加进操作组；再跑不重复加。组成员关系当场生效，不用重新登录。
2. **命令行**：
   - A 按名字申请 node-b 的 22。B 用 `qiaoctl in` 看到来源 node-a 和它的地址（[`lab/firstuse-cli-in.txt`](lab/firstuse-cli-in.txt)）。
   - B 在终端里交互批准：卡片写明来源名称、地址、服务（SSH · tcp/22）与完整指纹，输入 yes（[`lab/firstuse-cli-approve.txt`](lab/firstuse-cli-approve.txt)）。
   - A 经 SSH 登录 B。“仅允许”：A→B:80、B→A:22（都有服务）都不通，A 申请 B:80 被中央策略拒绝。
   - B 在“已允许”里找到这条并撤回，A 随即连不上。
3. **桌面**：用托盘自己的接口客户端与显示逻辑（`tray_ops.py`，代替点击）走同样三步：
   - A 在“申请访问”里按名字选 node-b；B 打开卡片（[`lab/firstuse-tray-card.txt`](lab/firstuse-tray-card.txt)），点批准。
   - A 在两栏里搜 node-b，找到这条，按钮有“不再需要”；点了之后 A 连不上，B 那边记为源端取消。
4. **桌面故障（T21）**：真实托盘进程在 `qiaolab-ua` 的图形会话（虚拟显示加会话总线）里运行，连着 A 的本机服务。另有一条以 root 运行的 SSH 长会话。
   - 托盘被强行杀掉：长会话照常，授权仍生效，`qiaoctl` 照样能查。
   - “注销”（该账户的全部进程被结束，含图形会话）：组网照常，长会话不受影响。
   - A 的 qiaod 重启：托盘约 3 秒后自己重连上，不用重开；授权仍生效；长会话没断。
5. **耗时**（[`lab/firstuse-timing.txt`](lab/firstuse-timing.txt)）：按 NFR-01 分预备、审批、投递、操作四类逐步记录。两台设备的安装注册、发布策略、两条路径各三步合计约 7 秒（证据这一遍 7187 毫秒）。“审批”是脚本代替真人，只是命令本身的耗时。
6. 真人观察（误点、重试、能否说出客户端、IP 与服务、真人耗时）未执行，记录为未执行。

实验网里查到并修正的脚本问题：

- tcp.py 的 `send` 要求服务回显。C 的 8443、9443 和 B 的 sshd 都不回显，A 上 22 原先没有服务，因此几条“不通”的检查无论如何都成立，反过来撤销 A 之后检查 B→C 一直失败。改为“TCP 连得上就算通”，并在 A:22 起了服务。
- B→C 的最后一项原先经 A→B 的 SSH 调用，A 被撤销后这条路本来就没有。改为在 B 本机以 Agent 账户调。
- A 取消 7001 那条之后没等 B 收到就停了 A 的 qiaod，导致 B:7001 仍开着。改为等 B 记为已取消再往下走。
- 邮件实验：退出时的清理遇到不存在的表就中止，进程留下；`mail-status` 不收 `--unlock-file`；nft 单行写法有误。
- 首次使用实验：按命令行找托盘进程时先找到了外层的 `dbus-run-session`；“连接关闭”一步计时的其实是探测自己的超时，已不计入。

脚本先输出到临时目录跑到全部通过，再写进证据目录跑一遍，全部通过。

回归（输出写到临时目录，未改写原证据）：在本批工作树里把 M0～M2-A 其余的实验脚本各跑一遍。

| 脚本 | 通过 | 未通过 |
|---|---|---|
| `m0a/relay_ciphertext` | 结论：通过（第二遍，见下） | — |
| `m0c/smtp_lab` | 结论：通过 | — |
| `m0c/tun_leak` | 结论：通过 | — |
| `m1a/install_lab` | 45 | 0 |
| `m1b/paths_lab` | 48 | 0 |
| `m1c/grants_lab` | 70 | 0 |
| `m1d/local_lab` | 60 | 0 |
| `m1d/site_lab` | 56 | 0 |
| `m1d/tray_lab` | 34 | 0（第二遍，见下） |
| `m1d/web_lab` | 62 | 0 |
| `m1e/audit_lab` | 27 | 0 |
| `m1e/links_lab` | 18 | 0 |
| `m1f/open_lab` | 39 | 0 |
| `m2a/revoke_lab` | 24 | 0 |
| `m2a/renew_lab` | 40 | 0 |
| `m2a/restore_lab` | 58 | 0 |
| `m2a/account_lab` | 64 | 0 |
| `m2a/rotate_lab` | 53 | 0 |

- `m1d/tray_lab` 第一遍 33 项通过、1 项未通过：本批把托盘卡片的范围改成了“SSH · tcp/22”，脚本原来期望“tcp/22”。改了期望值后重跑，34 项全部通过。M1-D 的证据没有改写。
- `m0a/relay_ciphertext` 第一遍退出码 1。它开头调用 `scripts/lab/up.sh`，其中的两两 ping 检查有一项没通；输出被脚本丢弃，看不到是哪一对。单独执行 `up.sh` 全通，随后重跑 m0a 通过。又在 tray_lab 之后立即做了两次连通检查，没有复现。原因未查明。

### 2.2 单元测试

- `internal/grants`：`TestPendingLimit`。上限 2 时第 3 条提交被拒，与别的设备无关。B 在 A 调大上限后仍拒收，处理掉一条后收下。换绑时上限为 1，照样重签全部 4 行。
- `internal/ipc`：`TestAsError` 加上防重复与上限两种错误归为 409。
- `internal/gateway/mail`：`TestConfigTimeout`。时限的合法范围、默认 15 秒；服务器 1.5 秒后应答、时限 5 秒时送达；时限 1 秒时归为连不上、可重试，只投一封。
- `internal/gateway/web`：`TestMailFaultBanner`（验证码页的故障横幅）。
- `internal/hostnet`：`TestAccountNamesRejected`（形似选项的名字一律拒绝）；`TestGroupsAsRoot`（真实建组、加人，重复执行不重复做）。
- `cmd/qiaoctl`：`TestCardTTYShowsFullFingerprints` 加上服务名。托盘 `test_model.py` 的卡片测试同样加上。
- `test/tools/smtpsink/sink`：`TestSeqContinuesAfterRestart`。
- `make tray-gui-test TRAY_PY=/usr/bin/python3.12`：整个应用一段加上“服务重启后托盘自动重连，窗口与图标恢复”，全部通过。
- `make all`、`make race`、`make docs-check`、`make upstream-check` 通过。

## 3. 已从源码核实

- **冒用别的设备的地址进不来。**
  - 上游收包路径对每个入站包都先过 `firewall.Drop`（`third_party/nebula/outside.go:491`）。
  - `Drop` 先核对源地址是否在对方证书的网段里，不在就丢（`firewall.go` 的 `ErrInvalidRemoteIP`）。
  - 这一步在任何规则匹配之前，与 qiao 的闸门无关，A 一方改不了。上游测试 `firewall_test.go` 第 1050 行起覆盖了冒用别的节点地址。
- **B 的隧道密钥离开 B 也用不了。**
  - 密钥文件用 B 自己的解锁秘密加密（`internal/keystore`）；拷到 A，用 A 的解锁材料解密失败。
  - 实验网里各节点共用一个文件系统，“A 的 root 读不到 B 的文件”这一层没有可比对象。
- **托盘重连。** 托盘的轮询线程在本机服务不可用时每 3 秒重试一次（`desktop/qiao_tray/app.py` 的 `_poll`）。连上后用新的状态与事件刷新窗口和图标，不需要重开。
- **安装器建组不受注入。**
  - 账户名与组名只接受常见的 Linux 写法，以字母或下划线开头，所以不会被当作 `groupadd`、`usermod` 的选项。
  - 命令以参数列表执行，不经 shell。

## 4. 尚待验证

- **T25 真人观察**：首次使用者的误点、重试、能否说出客户端、IP 与服务、真人耗时。待内网真机。
- **NFR-01 的真实耗时**：实验网的数字是一台机器上的网络命名空间，没有人工阅读与网络往返。
- **T21 的真实桌面**：托盘宿主、气泡、锁屏、随登录自动启动、真实注销（logind 结束会话）。待内网真机。
- **T08 的文件层隔离**：A 的 root 读不到 B 机器上的文件。实验网做不到，待内网真机。
- **真实 SMTP 服务器**：慢应答、灰名单（4xx）、证书轮换。实验里用的是收信桩。
- **真实的模型服务与 Agent**：实验用的是假 API 与合成令牌。

## 5. 已知限度

- 失陷设备保有它已经得到的授权，直到撤销送达（规格 T08 要求“原已授权服务的风险单列”）。
- 第二跳在网络层只能归到设备 B。区分 B 上是哪个账户或哪个 Agent 在用，要靠 B 的账户与应用自己的令牌和记录。
- 防重复只针对“已允许”的同一范围；待处理中的同一范围仍可重复申请（现有流程与测试依赖这一点，规格只要求已有有效授权时定位原行）。
- “定位原行”只在提示里给出原来那条的编号，托盘不会自动跳到那一行。
- 目的端拒收超出上限的申请后，源端每个探测周期重发一次，直到对方处理掉一些。
- 安装器只加不减组成员；收回权限用系统工具。
- 出口记录只看 G 所在网络命名空间里主动发起的新连接；真实主机上别的进程不在其内。
- 规格 L224 的交互安装向导（OPS-01）没有做，登记在任务卡“遗留”。

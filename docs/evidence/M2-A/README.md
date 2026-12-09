# M2-A 多机和生命周期：交接记录

任务卡见 [07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)。M2-A 范围大，分批做；本记录按批次追加，尚未做的批次见任务卡里的清单。

所有结果来自开发容器里的模拟环境（单元测试与 netns 实验网）。**没有任何一项是真机结果**。

- [第一批：撤销与换机](#第一批撤销与换机)
- [第二批：续证与改名](#第二批续证与改名)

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
- **T08 的“端点失陷”部分**（A 的本机管理员拿不到、改不了 B、C 的东西）：本批没有做。

## 5. 已知限度

- **撤销送达有上限但不是即时**：送不到时，旧状态最多用到证明到期（默认 15 分钟，`--lifetime` 可调短）。
- **隧道层没有阻断名单**：被撤销设备的证书在上游层面有效到过期；拦截靠各成员按撤销名单不再把它当对端（ADR 0011 的“局限”）。中继的建立也不按规则限制（勘误 D3）。
- ~~旧名字、旧地址不回收~~：第二批已定，名字回收、地址不回收（ADR 0019）。
- **没有“换机”命令**：现在是“先撤销，再在新机上重新入网”两步。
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

- web_lab 未通过的一项是“只读审计员登录，页面标明角色”：登录跳转正确（303 到总览），随后取总览页没有匹配到“只读审计员”字样。单独重跑该脚本时这一项通过。原因未查明，按偶发记录，不当作已排除。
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
- **对端同步间隔明显不同**时换证瞬间的短暂中断（ADR 0019“后果”）：实验网各端同步间隔相同，没有做。
- **qiaod 在领到新证书后、热换之前重启**：重启后直接用新证书，不再等 2 轮；对端若尚未得知新指纹会短暂断开。只从源码分析，没有实测。
- **网关隧道证书将到期 / 无效的横幅**：只有单元测试。

## 5. 已知限度

- 证书已过期的设备网关验不过，不再列在网站与成员目录里；签发端 `qiao-admin devices` 仍列出它和到期时间。它只能撤销后重新入网。
- 地址不回收：被撤销设备的地址一直占着。
- `renew --due` 会把已过期的设备也列出并逐台报“已过期”，命令以非零退出，提醒管理员处理。
- 改名不动申请的修订号（修订号来自申请方签名，本机改不了）；卡片重新展示靠卡片摘要的变化（ADR 0019 第 5 条的偏差说明）。
- 网关自身的隧道证书仍须 `qiao-admin gateway-cert` 手工换发并重启网关。

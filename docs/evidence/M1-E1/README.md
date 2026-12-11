# M1-E1 授权日志上传：交接记录

任务卡见 [07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)；决定与取舍见 [ADR 0017](../../adr/0017-授权日志由端点签名上传.md)。

所有结果来自开发容器里的模拟环境（单元测试与 netns 实验网）。**没有任何一项是真机结果**；真机项单列在第 4 节。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 审计批次对象 `qiao.audit-batch.v1` 与事件种类 | `internal/core/audit.go`、`purpose.go`、`api/schema/objects.cddl` |
| 端点：事件与状态变化同事务落盘；封批、签名、待传、确认、清理、用量与上限 | `internal/grants/audit.go`；挂点在 `internal/grants/book.go`（Submit、Cancel、Approve、MarkApplied、Refuse、handleRequest、handleDecision、handleReceipt、Delivered、Sweep） |
| `qiaod` 加载日志签名密钥，每次同步成功后封批上传；`--audit-max-bytes`、`--audit-keep` | `cmd/qiaod/main.go`、`loop.go`（`startAudit`） |
| 上传接口 `POST /v1/audit/batches`；设备凭据校验抽成共用函数 | `internal/control/control.go`、`internal/gateway/sync/sync.go`（`deviceAuth`） |
| 网关：验签、去重、验链、拒收留诊断、缺口、保留期、合并出授权视图 | `internal/gateway/sync/audit.go`；配置 `audit.keep`（`internal/gateway/conf`） |
| 网站：新增“授权”页；审计页列出授权事件、缺口与拒收 | `internal/gateway/web/pages.go`、`web/templates/grants.html`、`audit.html` |
| 本机状态报告审计队列；`qiaoctl rules` 在队列到 80% 或已满时提示 | `internal/ipc/types.go`、`cmd/qiaod/local.go`、`cmd/qiaoctl/grants.go` |
| 接口描述 | `api/openapi/v1.yaml`、`api/openapi/local-v1.yaml` |
| 项目规范新增“工作方式”一节（负责人要求） | `CLAUDE.md` |

没有新增依赖。没有改动 `third_party/nebula/`。授权判定（POL-01）的代码路径没有改动：审计只在状态已经变化的同一事务里追加一行。唯一影响授权可用性的地方是“队列已满时拒绝新建申请与批准”（AUD-04）。

## 2. 已运行验证

### 2.1 实验网（netns，五节点）

| 脚本 | 输出 | 通过项 |
|---|---|---|
| `test/integration/m1e/audit_lab.sh`（新增） | [`lab/audit_lab.txt`](lab/audit_lab.txt) | 27 |
| `m1a/install_lab.sh`、`m1b/paths_lab.sh`、`m1c/grants_lab.sh` | 回归，未改写原证据 | 45 / 48 / 70 |
| `m1d/local_lab.sh`、`site_lab.sh`、`web_lab.sh`、`tray_lab.sh` | 回归 | 60 / 56 / 62 / 34 |
| `m1f/open_lab.sh` | 回归 | 39 |

`audit_lab.sh` 逐项核对的内容：

1. **申请、批准、生效**：A 申请 B 的 tcp/9000 后，授权页出现“等待批准”；B 批准后变为“生效中”，期限“直到撤回”；两端都上报且一致时不显示差异说明（[`lab/grants-active.html`](lab/grants-active.html)）。审计页列出两端的六条经过，标“设备上报”，写明没有连接记录（[`lab/audit-1.html`](lab/audit-1.html)）。
2. **撤回**：B 撤回后授权页变为“已撤回”，A→B 不通。
3. **网关不可达**：停掉网关后 A 仍能向 B 申请（直连）；A 的本机队列有未传批次；网关恢复后这条申请出现在授权页，未传批数回到 0，没有缺口提示。
4. **网关丢一批**：停网关，从网关库里删掉 A 的第 1 批，重启：审计页显示“缺少日志，第 1 批没有收到”，授权页提示有设备的日志不完整（[`lab/audit-gap.html`](lab/audit-gap.html)）。
5. **只读**：只读审计员能看授权页；页面没有任何提交入口并写明网站不能批准、修改或撤回；未登录被带到登录页；页面不含脚本；没有设备凭据的上传得到 401。
6. **内容**：服务日志与页面里没有解锁秘密；页面不含设备真实地址；网关保存的事件只有授权元数据。

### 2.2 单元测试

`make all`、`make race` 通过。新增用例：

| 用例 | 覆盖 |
|---|---|
| `TestAuditTrail`（`internal/grants`） | 每次状态变化一条事件；授权密钥不能封批；批次验签、序号与摘要成链；重连重送不重复记“已送达”；确认、保留期清理后新批次仍接得上 |
| `TestAuditExpiryAndCancel` | 到期由整理记录且不重复；取消在两端各记一条 |
| `TestAuditFullBlocksOnlyNewGrants` | 队列满时拒绝提交与批准；拒绝、撤回、取消照常；已生效的授权不受影响；有空间后恢复 |
| `TestAuditUpload`（`internal/gateway/sync`） | 同步凭据不能用于上传；凭据重放被拒；重传幂等；跳批照收并报缺口；九种拒收（别的设备的日志密钥、原文被改、同序号不同内容、摘要不符、事件序号不衔接、与下一批接不上、别的世代、签发时间在将来、不认识的种类）都留诊断；补传后缺口消失；换队列被标出 |
| `TestAuditGrantsViewAndRetention` | 两端上报合并；两端说法不同时都保留；新修订使旧说法作废；超过保留期清理且不算缺口，已清理的旧批次重传不再收 |
| `TestGrantsAndDeviceEvents`（`internal/gateway/web`） | 授权页以目的端为准、差异与单端上报的说明、到期、全部端口、设备编号经编码；审计页的缺口与拒收 |

### 2.3 回归中发现并修复的问题

- `m1d/site_lab.sh` 有两项在本轮回归里未通过：脚本用 `page … | grep -q`，`grep -q` 提前退出时上游 `curl` 收到 SIGPIPE，在 `pipefail` 下整条管道算失败。页面多了一个导航项后恰好触发。这是脚本自身的毛病，不是页面问题；已在 `lib/web.sh` 加 `has`（先整页存下再查），并把两个脚本里同类写法都换掉。

## 3. 已从源码核实

- 网关没有任何设备的日志私钥：`audit.key` 只在端点的状态目录里，由 `internal/keystore` 加载（`cmd/qiaod/main.go`）；网关只从入网绑定里取 `AuditPublicKey`（`internal/gateway/sync/sync.go`）。
- `core.Sign` 按密钥用途选消息类型：`MsgAuditBatch` 只登记给 `PurposeDeviceAudit`（`internal/core/purpose.go`），所以授权密钥、隧道密钥签不出能通过验证的批次。
- 上传凭据与同步凭据靠 `Action` 字段区分，共用一张一次性随机数表（`deviceAuth`）。

## 4. 尚待验证（内网真机）

- 真实时钟偏差下的表现：事件时间取设备自己的时钟；设备时钟超前网关 2 分钟以上时批次会被以“签发时间在将来”拒收并留在本机队列重试。实验网里各节点共用一个时钟。
- 设备较多、授权变化频繁时网关库的增长与授权页的查询耗时（页面每次读取保留期内最近 20000 条事件）。
- 网关长时间不可达后的大量补传（每次请求至多 8 批、每轮同步至多 16 次请求）。
- 网站两个新页面在真实浏览器里的显示（此处只有 HTML 输出，未截图）。

## 5. 已知限度与未做的事

- **网关丢掉一台设备最后的若干批，中央看不出来**：缺口要等后续批次到达才显现。页面文字因此不写“完整”。
- **公网网关现在持有授权关系的历史**（ADR 0017“取舍”）。
- 被网关拒收的批次留在本机队列里每轮重试并写日志，没有界面提示。
- 托盘没有显示审计队列的状态；只有 `qiaoctl rules` 与本机接口的 `audit` 字段。
- 本机没有查看全部审计事件的命令（X04 的这一部分未做）；已封批的事件只以签名原文保存在 `grants.db`。
- 时钟质量字段、独立检查点、签名导出、连接事件：未做，属 M1-E2，范围待负责人决定。
  - 后续（M3-A 第十七批核对）：负责人已定范围（勘误 D1、D2）。连接事件改为本机隧道记录，不记时钟质量，见 [M1-E2](../M1-E2/README.md)；独立检查点见 [M2-A 第三批](../M2-A/README.md#第三批加密备份恢复与独立检查点)；签名导出见 M3-A 第二批（X04 本机审计）。

## 6. 与计划的出入

- 没有另立 `internal/audit` 与 `internal/gateway/auditrx` 两个包，代码放在 `internal/grants/audit.go` 与 `internal/gateway/sync/audit.go`（理由见 ADR 0017）。
- 设备页没有加“可访问 / 被访问”摘要：与“授权”页是同一份数据，负责人同意不做。
- 留作证据的页面抹去了会话的防伪令牌（`name="csrf"` 的值）。
- 授权页与审计页对三种后台角色可见（与原有审计页一致），不是“仅管理员”。

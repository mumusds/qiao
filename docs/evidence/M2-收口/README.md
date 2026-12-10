# M2 收口：交接记录

M3-A 的前提是“M2 有完整证据”。M2-A、M2-B 两张卡做完后，对照规格与任务卡还缺几项规格明文要求的功能与证据，在这里分批补上。总计划见 [07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)；本记录按批次追加。

所有结果来自开发容器里的模拟环境（单元测试与 netns 实验网）。**没有任何一项是真机结果**。

- [第一批：缩短、申请说明、身份不符提醒、小项](#第一批缩短申请说明身份不符提醒小项)
- [第二批：本机授权日志、签名导出、诊断包、网关拒收提示](#第二批本机授权日志签名导出诊断包网关拒收提示)

# 第一批：缩短、申请说明、身份不符提醒、小项

关联：规格 L210、L243、L366（缩短）、UX-02（申请说明）、OPS-04（身份/指纹异常）、UX-03（直接定位原行）、UX-06（待批期限）、L154 与 L355（网站操作记录的角色）；T22、T25、T27、T28、T21。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 目的端缩短已批准的时长：新截止 = 现在 + 1、8 或 24 小时，须早于现在的截止；起点不变 | `internal/grants/book.go`（`Shorten`、`shorten`、`Cut`、`cutRow`、`RetryHeld`）；本机接口操作 `shorten`；`qiaoctl shorten --id --for [--expect]`；托盘行操作“缩短”（`ShortenWindow`） |
| 缩短的顺序与撤回相同（POL-04 L279）：先在判定里按新截止执行（内存里的 `cuts`），再同一事务写库、签新回执（序号加一、起点相同、截止更早）、排进待发队列；写不进库时保持较早截止并每秒重写同一个绝对截止 | 同上；`cmd/qiaod/local.go`（`OpShorten`：写库、读回数据面截止） |
| 来源端只采用起点相同、截止非零且不晚于现值的更高序号回执；已过期的也采用（那是收紧）。旧的、较长的回执与重放都不能恢复 | `grants.Book.handleReceipt` |
| 审计事件 `grant.shortened`（两个方向） | `internal/core/audit.go`；`api/schema/objects.cddl`；[ADR 0017](../../adr/0017-授权日志由端点签名上传.md) 的种类表 |
| 申请说明：可选，最长 200 字；NFC 规范化，过滤控制符、双向控制符与零宽字符（与名称同一套字符规则，但不做兼容分解，保留全角标点）；随申请签名（申请对象可选键 15，空时编码与旧对象逐字节相同）；收到未规范化的整份拒收 | `internal/identity/name.go`（`NormalizeNote`）、`internal/core/grant.go`、`grants.Book.SetNote`（库第 6 版 `note`）；`qiaoctl request --note`、`out --edit --note`；托盘申请窗“说明（可选）” |
| 申请说明只在卡片上显示，并注明“对方填写，只供参考”；不进审计事件、不上传网关、不在网站显示 | `cmd/qiaoctl/render.go`（`noteSource`）、托盘 `CardWindow` |
| 身份不符提醒：已知设备的会话出示的证书不符合签发约束、或不是登记的那张时，拆除会话并记本机事件 `identity_mismatch`；同一设备同一原因只一条，该设备以登记的证书连着、且 `--alert-after`（默认 1 分钟）内不再出现不符时标记已恢复；说明里有组网地址，没有底层地址与证书指纹 | `internal/tunnel/tunnel.go`（`PathInfo.Mismatch`）；`cmd/qiaod/loop.go`（`noteIdentity`）、`local.go`（`conditions`）；`internal/grants/events.go` |
| 托盘气泡与收件箱、`qiaoctl events` 显示“身份不符”；锁屏时只说“有待处理的组网事件” | `desktop/qiao_tray/model.py`（`ONGOING`、`notification`、`inbox`）；`cmd/qiaoctl/render.go` |
| 重复申请时托盘直接定位原行：按本机状态先查，同一对端、协议与端口已有“已允许”的出口记录就不发出，切到“全部”、高亮原来那条并把焦点移过去；本机状态没刷新时按 qiaod 的 409 定位 | `desktop/qiao_tray/model.py`（`duplicate_of`、`duplicate_id`）、`window.py`（`Column.locate`、`MainWindow.locate`）、`app.py`、`style.css` |
| 网站登录记录带上角色（邮件验证码、动态码、恢复码各步） | `internal/gateway/auth/session.go`（`LoginResult.Role`）、`web/login.go` |
| 待批申请的期限做成配置 | `qiaod --request-ttl`（默认 24 小时，1～168 小时，越界拒绝启动）；`grants.Book.SetPendingTTL` |

接口：本机接口 `POST /v1/ops` 新增操作 `shorten`，请求体与记录增加 `note`，事件种类增加 `identity_mismatch`（`api/openapi/local-v1.yaml`）。签名对象 `qiao.access-request.v1` 增加可选键 15，审计事件种类增加 `grant.shortened`（`api/schema/objects.cddl`）。本机库迁移 6。新增参数 `qiaod --request-ttl`（[dev/10](../../dev/10-部署参数与默认值.md)）。没有新增依赖。设备接口与管理接口没有改动。

## 2. 与计划不同的地方

1. **只有目的端能缩短**。计划里写过“出口一侧的缩短只收紧本机闸门，并照样通知对端”。逐字读规格：L210 那一行“已允许，要缩短或关闭 → 可缩短时长”的生效结果写的是“决定端立即封住……主动通知对端”，缩短是决定端（目的端）的操作；来源端要关闭用“取消”（已有）。来源端缩短还需要一种新的签名对象（回执由目的端签），属于改协议，规格没有要求，不做。
2. **申请说明不在网站显示，也不进审计事件**。计划写“卡片详情显示（CLI、托盘、网站授权页）”。网站看到的授权数据来自审计事件；说明是自由文本，可能写进业务细节，上送网关不符合 PRIV-01“只收必要的元数据”。所以只在两端本机的卡片上显示。
3. **申请说明要两端都是本版本**。旧版本的解码器拒收未知键（`ExtraDecErrorUnknownField`），带说明的申请送到旧版本会被拒；不带说明时编码与旧对象相同，旧版本照常收。M3-A 的升级顺序（先网关后端点）不受影响，混用版本期间不填说明即可。写进运维手册。
4. **规范化用 NFC，不用名称的 NFKC**。NFKC 会把全角逗号“，”变成“,”，改掉用户写的中文标点；说明不用于比较身份，不需要兼容等价。字符过滤规则与名称相同。
5. **实验网不等到点停流**。可选的最短缩短是 1 小时，实验网不等这一小时；到点停止由单元测试 `TestShortenAppliedGrant` 核对（与第 5 步到期即停同一机制：闸门按包比对绝对截止）。

## 3. 已运行验证（netns）

第一、二批的改动交织在同一批文件里（`cmd/qiaod/local.go`、`internal/ipc`、`cmd/qiaoctl/render.go`、托盘 `model.py` 等），拆成两次提交得到的中间版本从没单独构建和测试过，所以两批合在一次提交里；实验网与单元测试都是在两批合起来的最终代码上跑的。证据在 [lab/](lab/)。

| 脚本 | 结果 | 与本批有关的步骤 |
|---|---|---|
| `m1c/grants_lab.sh` | 77 项全部通过（[grants_lab.txt](lab/grants/grants_lab.txt)） | 第 5a 步：B 把永久的批准缩短为 1 小时，起点不变；A 收到序号更高的回执、显示同一截止；再选 8 小时被拒（只能缩短）；从 B 的地址向 A 重放缩短前的永久回执被拒，截止不变；B 重启后仍是缩短后的截止。第 5b 步：申请说明随申请签名送到 B，卡片注明“对方填写，只供参考” |
| `m2a/renew_lab.sh` | 47 项全部通过（[renew_lab.txt](lab/renew/renew_lab.txt)） | 第 4a 步：续证与重叠窗口全程不误报；S 上的节点出示 A 续证前的证书连 B，B 拆除会话并记一条“身份不符”，事件里没有冒用者的底层地址与证书指纹；再试 6 次仍是一条；冒用者停下后 9 秒标记已恢复（实验网把 `--alert-after` 设为 10 秒），全程一条；之后 A→B 新建 SSH 成功 |
| `m1d/tray_lab.sh` | 107 项全部通过（[tray_lab.txt](lab/tray/tray_lab.txt)） | 缩短窗只列更早的选项、默认焦点在“取消”；重复申请不发出、切到“全部”并高亮原来那条；申请说明随申请发出，卡片注明只供参考 |
| `m1d/local_lab.sh`、`m1d/web_lab.sh` | 60 项、62 项全部通过 | 本批改动了本机接口与网站登录，原有的本机接口与网站流程没有退化。登录记录带角色由单元测试核对（`internal/gateway/web` 的登录用例），实验网不读操作记录 |

另跑：`make all`、`make race`、`make docs-check`、`make upstream-check`、`make tray-gui-test TRAY_PY=/usr/bin/python3.12`，全部通过。

### 实验网查出并修好的两处产品缺陷

1. **身份不符刚恢复又开新事件**（`renew_lab.sh` 第 4a 步第一次跑）：冒用者两次尝试之间真 A 每 5 秒重连一次，第一次重连就把事件标成已恢复，冒用者下一次尝试又开了一条，于是“同一设备同一原因只一条”不成立。修正：恢复要求以登记的证书连着、且 `--alert-after`（默认 1 分钟，与“持续没有数据路径”同一阈值，OPS-04）内不再出现不符；`TestNoteIdentity` 按时间核对。修正后复跑通过。
2. **“更长的缩短”被说成“已在本机生效、没写进库”**（`grants_lab.sh` 第 5a 步）：`grants.Unwritten` 把不在 `writeFinal` 名单里的错误一律当成“已在内存生效、等待重写”，而 `Shorten` 的参数错误（`ErrNotShorter`、`ErrDuration`）不在名单里。qiaod 于是回“新的截止已在本机生效，但没能写入本机库”，退出码 1。实际什么都没生效（检查在设置 `cuts` 之前返回），所以没有放宽，只是提示与退出码错了。修正：参数错误（`ErrBadRequest`、`ErrDuration`、`ErrNotShorter`）也算终态；`TestShortenChecks` 逐个核对这些错误不被当成“未写入”（去掉修正时这项测试失败）。修正后复跑通过：退出码 2，提示“只能缩短”。

### 实验方法问题

- 第一轮的 `grants_lab.sh` 2 秒就失败：实验网从工作区编译程序，当时工作区里有第三批写了一半的代码，编译不过。之后第三、四批的代码放在工作区之外，用 `go -overlay` 编译测试，实验网只编译已完成的批次。

## 4. 已从源码核实

- 缩短不会放宽：`Shorten` 只接受早于现在有效截止的新截止；判定在写库之前就按较早截止执行；来源端采用回执时核对起点相同、截止不晚于现值（去掉这道核对，`TestShortenReceiptCannotExtend` 失败；去掉判定里的 `cuts`，`TestShortenHeldUntilWritten` 失败）。
- 身份不符的会话在 `Tunnel.Path` 里拆除（M1-C 起就有，差距 G3），本批只把原因带出来记事件，不改判定。握手那一刻仍不核对（要改受保护的握手文件），局限照旧见 [ADR 0011](../../adr/0011-授权对象与对端控制通道.md)。

## 5. 尚待验证（真机）

- 托盘的气泡、高亮定位在真实桌面会话里的样子（虚拟显示里的截图见 `make tray-gui-test`）。
- 真实锁屏时身份不符的气泡只显示“有待处理的组网事件”（T21）。

# 第二批：本机授权日志、签名导出、诊断包、网关拒收提示

关联：CL-05、AUD-03、AUD-04、PRIV-01；X04，T09 的本机部分；M1-E1 遗留的“网关拒收没有界面提示”。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 本机授权日志：已签名的批次与还没封批的事件一起列出，按事件序号从旧到新；已签名的先用本机设备绑定里的日志公钥验签、核对与上一批首尾相接，核对不过的批次列出编号、其中的事件不列出（错只算在被改动的那一批上）；按时间、对端、种类筛选，只取最新若干条并给出总数；读库与验签不占 qiaod 主循环 | `internal/grants/audit_view.go`（`AuditList`）；本机接口 `GET /v1/audit`（read）；`qiaoctl audit` |
| 签名导出：先封批签名，再逐批写出（队列上限默认 256 MB，不整份读进内存）；文件 `qiao.audit-export.v1` 只含信任根、设备绑定原文与签名批次原文；`--out` 以 `O_EXCL` 新建（0600），写完自查，不完整或自查不过就删掉 | `grants.WriteAuditExport`、`AuditEach`；本机接口 `POST /v1/audit/export`（operate：封批会写库并用日志密钥签名）；`qiaoctl audit export --out` |
| 离线验证：不需要本机服务，也不需要入网；信任根指纹须经独立途径给出（`--trust-fingerprint`，或取自引导文件 `--bootstrap`），不能取自导出文件本身；核对绑定由签发密钥签署、每批由绑定里的日志公钥签署且属于这台设备与这一代组网、批次序号连续、上一批摘要与原文一致、事件序号首尾相接；导出前已过保留期删除的早期批次如实报告“无从核对” | `grants.VerifyAuditExport`（逐批读取）；`qiaoctl audit verify` |
| 诊断包：先预览（不写任何文件），再按 `--out` 写到已存在的目录下新建的 `qiao-diag-时间` 子目录（0700），文件 `O_EXCL`（0600）；非交互须加 `--yes`。内容：版本与系统、本机服务状态、最近 200 条本机事件、自检结果、接口地址与路由、出站保护规则（需 root）、qiaod 日志尾部（journalctl 或 `--log`）、清单 | `cmd/qiaoctl/diag.go`；`hostnet.ShowGuard` |
| 诊断包脱敏与扫描：JSON 与日志里名称像秘密的字段（token、invite、secret、password、unlock、totp、otp、recovery、private、cookie、session、code 等）抹去；整包再按 PEM 私钥、otpauth 链接、与解锁秘密同形（43 位 base64）、与邀请码或动态码种子同形（32 位 base32）的串，以及本机真实的 `unlock.local`、`invite.pending` 逐字扫描；命中任何一项整包不写，只指出文件与种类，不显示值 | `internal/diag` |
| 网关拒收提示：状态的 `audit.rejected`（“第 n 批：原因”，原因来自网关，只留可打印字符并限长），优先于“中央积压”显示；`qiaoctl peers`、`rules`，托盘本机卡片与底栏，本机事件“审计日志”写明原因与处置；之后有批次被收下即清除 | `cmd/qiaod/loop.go`（`rejectText`、`auditRejected`）、`local.go`；`ipc.AuditText`；托盘 `audit_text`、`footer` |

接口：本机接口新增 `GET /v1/audit`、`POST /v1/audit/export`，状态的 `audit` 增加 `rejected`（`api/openapi/local-v1.yaml`，[dev/06](../../dev/06-需求索引与追踪矩阵.md)）。没有新增依赖、参数与库迁移。设备接口与管理接口没有改动。

## 2. 与计划不同的地方

1. **导出经本机接口流式传出**，不让 qiaod 写用户指定的路径：qiaod 以 root 运行，替调用者写任意路径等于给了它一个写文件的口子。文件由调用 `qiaoctl` 的账户自己新建。
2. **导出要操作权限，查看只要查看权限**。导出前的封批会写本机库并用日志密钥签名，属于改动；查看只读。
3. **诊断包不含连接日志与授权日志**。连接日志按勘误 D1 不离开本机；授权日志另有带签名的导出。诊断包里的本机服务状态含对端名称、组网地址与指纹，网络部分含本机接口的真实地址：预览里写明，由用户决定是否发出。
4. **没有给“查看本机日志”再记一条本机事件**。规格只要求本机可查；记录查看本身没有对应的需求，不增加。

## 3. 已运行验证（netns）

`m2b/audit_local_lab.sh`（新）43 项全部通过（[audit_local_lab.txt](lab/audit_local/audit_local_lab.txt)）：

- 第 1、2 步：G 停机后在 A、B 产生发起、接受、拒绝、取消、撤回事件，两端 `qiaoctl audit` 都查得到、标为“待签”；A 重启 qiaod 后一条不少、序号不变（[audit-a-offline.txt](lab/audit_local/audit-a-offline.txt)）。
- 第 3 步：G 仍停机时导出（先封批签名再写出，文件 0600）；在 S 的命名空间里只用导出文件与带外指纹离线验证通过；改一个字节、拿错指纹、换批次顺序都被拒；导出不含连接日志与密钥（[audit-verify-s.txt](lab/audit_local/audit-verify-s.txt)）。
- 第 4 步：G 恢复后批次传上去，本机日志显示“网关已收”。
- 第 5 步：诊断包预览不写文件；写出时新建 0700 子目录、文件 0600；包里没有解锁秘密、私钥、邀请码；日志里混进私钥或本机解锁秘密时整包拒绝写出、什么都不留，提示里不出现秘密的值；非交互不加 `--yes` 不写（`diag-*.txt`）。
- 第 6 步：审计队列 80% 时“即将满”，100% 时“本地已无法记账”、新申请被拒；满时照样能查、能导出且验证通过；G 恢复后 0.1 秒内不再满。
- 第 7 步：伪造“同一序号内容不同”的批次，网关拒收；A 的状态、`qiaoctl rules`、本机事件与托盘写明“第 n 批：同一序号已有内容不同的批次”与处置；本机日志照常可查、本机的链没有断（[audit-rules-rejected.txt](lab/audit_local/audit-rules-rejected.txt)）。

### 实验网查出并修好的产品缺陷

- **网关拒收与中央积压从没进过状态**（第 7 步第一次跑，A 的 `audit.rejected` 为空，`rules` 与托盘都不提示，事件与 qiaod 日志却有）：`Status()` 先调用 `health()` 填 `Audit.Backlog`、`Audit.Rejected`，随后又用库里读出的审计概况整个覆盖了 `st.Audit`。`Backlog` 一项从 M2-B 第三批起就是这样：那时“中央积压”在实验网造不出来，只有单元测试，而单元测试只测了 `health()` 本身。修正：新增 `auditState()`，先读库再填这两项，状态与事件都只从它取；`health()` 不再碰审计一项。新增 `TestAuditState`。修正后复跑通过。M2-B 交接记录里“中央积压”的显示因此只算单元测试核对过，状态里的这一项现在才真正带出去。

### 实验方法问题

- 修正上一处之后，第 7 步的“事件里有拒收”紧跟状态检查只读一次，而事件由每秒一次的探测轮记下，比状态晚至多一轮。改成轮询 5 秒。

## 4. 已从源码核实

- 默认拒绝：验证缺指纹、指纹不符、字段不认识、批次在信任根之前、文件不完整、多出内容，一律拒绝（`TestAuditExportVerify` 的 15 种情形）。
- 扫描先于写出，且在 `diag.Write` 内部再做一遍：即使调用方跳过预览，命中时也不建目录（`TestScanFindsSecrets` 末段）。
- 与解锁秘密同形的判定要求大小写字母与数字都有，避免全小写路径之类误报；随机的 43 位串缺其中一种的概率小于千分之一，这部分只能靠逐字比对本机真实值兜底，而真实值只在用 `--unlock-local` 时读得到（用 `--unlock-file` 时那个文件不在状态目录，诊断包不去读）。

## 5. 尚待验证（真机）

- 真实系统上 `journalctl -u qiaod` 的输出（容器里没有 systemd，实验网用 `--log`）。
- 以非 root 的 qiao-operator 账户运行 `qiaoctl audit export`、`qiaoctl diag` 的体验（出站保护规则一项会写“需要 root”）。


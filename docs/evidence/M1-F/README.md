# M1-F 默认规则与全部端口：交接记录

任务卡见 [07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)；决定与取舍见 [ADR 0016](../../adr/0016-默认规则与通配写法.md)。

所有结果来自开发容器里的模拟环境（单元测试与 netns 实验网）。**没有任何一项是真机结果**；真机项单列在第 4 节。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 通配写法与规则匹配：任意设备、协议任意单个端口、全部；取最具体的一条 | `internal/core/objects.go`（`MatchRule`、`ValidRuleScope`、`ValidGrantScope`、`RulePort`）、`api/schema/objects.cddl` |
| 默认规则：从未签过策略的网络首次签状态时签入；`qiao-admin init --default-policy open\|closed` | `internal/admin/state.go`、`policy.go`（`DefaultRule`）、`admin.go`、`cmd/qiao-admin` |
| 策略文件与草稿：`src`/`dst` 可写 `"*"`，`port` 可写 `"*"`，`proto` 可写 `any`；漏写端口不合法 | `internal/admin/policy.go`、`internal/gateway/sync/drafts.go`、`internal/control/control.go` |
| 全部端口的授权：申请、判定、闸门、交给上游的规则、读回 | `internal/grants/book.go`、`internal/tunnel/gate.go`、`tunnel.go`、`config.go`、`cmd/qiaod/local.go` |
| 发现过滤与对端表按通配规则判断，不展开成 N×N | `internal/gateway/sync/sync.go`（`view.related`）、`internal/endpoint/world.go` |
| 没有申请或授权往来的对端不主动探测；路径显示“尚未连接”；`doctor` 不当作故障 | `cmd/qiaod/loop.go`、`internal/ipc/types.go`（`PathIdle`）、`internal/doctor` |
| 尚未批准的申请所依据的规则换了：按当前规则重新签发 | `grants.Rebind`、`cmd/qiaod/loop.go` |
| 三端显示：全部端口、任意设备、默认规则、尚未连接；申请窗口的“全部端口”勾选框与批准卡片的警示行 | `cmd/qiaoctl`、`desktop/qiao_tray`、`web/templates/policy.html`、`internal/gateway/sync/views.go` |
| 接口描述 | `api/openapi/v1.yaml`（草稿规则）、`api/openapi/local-v1.yaml`（`proto: any`、`path: idle`） |

没有新增依赖。没有改动 `third_party/nebula/` 的任何文件；Nebula 的握手、密钥派生、重放规则未动。签名对象的字段与编号未变。

顺带修正：`api/openapi/v1.yaml` 第 201 行原有一处未加引号的 `?`，整份文件此前不能被 YAML 解析器读入。

## 2. 已运行验证

### 2.1 实验网（netns，五节点）

| 脚本 | 输出 | 通过项 | 说明 |
|---|---|---|---|
| `test/integration/m1f/open_lab.sh`（新增） | [`lab/open_lab.txt`](lab/open_lab.txt) | 39 | 见下 |
| `m1a/install_lab.sh` | 回归，未改写原证据 | 45 | 默认规则下 `doctor` 仍全部通过 |
| `m1b/paths_lab.sh` | 回归 | 48 | |
| `m1c/grants_lab.sh` | 回归 | 70 | |
| `m1d/local_lab.sh` | 回归 | 60 | 首轮 3 项未通过，暴露了下面第 3 点，修复后全过 |
| `m1d/site_lab.sh` / `web_lab.sh` / `tray_lab.sh` | 回归 | 56 / 62 / 34 | |

`open_lab.sh` 逐项核对的内容：

1. **默认规则**：不发布任何策略，签名器签入一条“任意设备 → 任意设备”（[`lab/policy-default.txt`](lab/policy-default.txt)）；三台设备互相看得到并可申请；没有往来的对端路径为“尚未连接”，没有建隧道（[`lab/peers-a.txt`](lab/peers-a.txt)）；`doctor` 通过；没有目的端同意时 A→B 不通。
2. **默认规则下申请具体端口**：隧道在发出申请时按需建立；B 批准前不通、批准后通；未指定时长的批准是永久；同一设备的其他端口不通；A 与 C 没有往来，仍不探测。
3. **全部端口**：不写 `--port` 的申请被拒；`--port '*'` 发出 `any/0`；卡片写明后果（[`lab/card-all.txt`](lab/card-all.txt)）；批准后 9001、9002 都通；**ping 不通**（只含 TCP 与 UDP）；反向 B→A、第三方 C→B、A→C 都不通。
4. **并存与撤回**：同时有 tcp/9000 与全部端口两条授权时，撤回 tcp/9000 成功且不误报，9000 仍由全部端口放行；撤回全部端口后 9001、9000 立即不通，A 不再显示已允许。
5. **禁止全部端口**：把默认规则换成 `tcp/*`（上限 8 小时）与 `udp/*`：全部端口的申请在提交时被拒（没有规则覆盖）；具体端口照常；“永久”的批准被上限截到 8 小时。
6. **只写具体规则**：A 只与 B 有规则、C 与谁都没有；tcp/9002 失去规则覆盖后已有授权随即停止；C 的申请被拒；写明两端的规则照旧主动探测。
7. **规则文件**：漏写端口、`any` 配具体端口、`icmp` 都被拒绝。

另：服务日志与状态文件里没有解锁秘密与私钥；本机接口的状态不含对端真实地址。

### 2.2 单元测试

`make all`、`make race` 通过。新增与改写的用例：

| 用例 | 覆盖 |
|---|---|
| `internal/core/rule_test.go` | 匹配顺序；全部端口的申请只有 `any/0` 覆盖；授权对象不接受 `tcp/0`；端口缺省不等于任意端口 |
| `TestWildcardRulesAndAllPortsGrant`、`TestRebindPendingRequestWhenRuleChanges`（`internal/grants`） | 默认规则下的完整流程；目的端按自己的规则核对；更具体的规则优先并带来自己的上限；命中的规则换了旧授权失效；未批准的申请按当前规则重签，已批准的不自动重签 |
| `TestGateAllPorts`、`TestSetRulesOrderAndBlock`（`internal/tunnel`） | 全部端口放行 TCP 与 UDP、不放 ICMP 与分片、不放别的对端；回程不接受新建连接；交给上游的规则不含 `proto any`；并存时各自读回、各自封 |
| `TestWildcardRulesDiscovery`（`internal/gateway/sync`） | 发现过滤与对端表；非成员什么都查不到；收回通配规则后恢复原口径 |
| `TestLoadWorldWildcardRules`（`internal/endpoint`） | 对端推导与 `Wide` 标记；不合规的通配规则不带来对端 |
| `TestDefaultPolicyOnlyOnFirstSign`、`TestStateResignedOnApproveAndRevoke`、`TestSignPolicyRejectsInvalidRules`（`internal/admin`） | 默认规则只在从未签过策略时签入；`closed` 没有它；清空后不回来 |
| 托盘 `test_all_ports`、`test_idle_path`；界面冒烟新增 6 项（共 62 项） | 全部端口的申请、显示与卡片警示；“尚未连接”的显示 |

托盘界面截图（虚拟显示）：[申请窗口勾选全部端口](lab/tray/tray-request-all.png)、[全部端口的批准卡片](lab/tray/tray-card-all.png)。

### 2.3 回归中发现并修复的问题

1. **`doctor` 把“尚未连接”算成故障**（`install_lab.sh` 报出）。已改：这类对端单独计数，不计入“无可用路径”。
2. **规则切换瞬间发出的申请卡死**（`local_lab.sh` 报出）。A 仍在默认规则上时发出的申请写的是默认规则的编号；B 已换成具体规则，一直以“规则不符”拒收，A 一直显示排队。这在只有具体规则的年代也存在（规则删除后重建），通配规则让它更容易出现。已改：`qiaod` 每次重算规则前，把**尚未批准**、所依据规则已变的申请按当前规则重新签成新修订。已批准过的不自动重签。

## 3. 已从源码核实

- 上游把端口 0 当作任意端口：`third_party/nebula/firewall/packet.go` 的 `PortAny = 0`，`firewall.go` 的 `parsePortValue` 接受 `0`。交给上游的规则因此写 `port: 0`，不写字符串 `any`；`TestRenderIsFixedAndMinimal` 仍断言端点配置里不出现 `"any"`。
- 签名对象解码开启了未知字段拒绝（`internal/core/envelope.go`）。本卡没有增加字段，所以新旧版本之间不会出现“解不开”，只会出现“旧版本不认这种写法而拒绝”。
- 闸门只认 TCP 与 UDP（`internal/tunnel/gate.go` 的 `packetInfo`）：全部端口的键不会放行别的协议。

## 4. 尚待验证（内网真机）

- 真实多机、跨 NAT 环境下的按需建隧道：第一份申请发出到对方出现待处理的时间。实验网里是直连，1 秒内完成。
- 设备较多（几十台）时默认规则下的同步数据大小与灯塔查询量。实验网只有三台端点。
- 混合版本：旧版本端点与新版本网关、签名器并存时，界面对“对方版本不支持全部端口”的表现。目前旧目的端会拒收，来源端显示排队；专门的提示文字尚未做。
  - 后续（M3-A 第十七批核对）：不再需要。M1-F 之前的版本从未对外发布，首个发行版的部署里不会有不认全部端口的端点；发行版之间的新旧混跑由 M3-A 第七批 `upgrade_lab.sh` 覆盖（新版 A → 旧版 B 新建 SSH 成功）。提示文字不做。
- 托盘在真实桌面上的勾选框与警示行显示（此处只有虚拟显示的截图）。

## 5. 与计划的出入

- 计划写的是“连接检查接受可选端口”。实际做法是对全部端口的授权回答“不支持”，没有给本机接口加参数：它没有唯一的目标端口，用户可以直接连具体服务验证。
- 计划写的配置项名是 `default_policy`；实际是 `qiao-admin init --default-policy`，值记在管理端状态目录的 `default-policy` 文件里。

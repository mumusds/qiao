# M1-B 两条数据路径：交接记录

- 日期：2026-12-08
- 环境：开发容器（Ubuntu 24.04，Go 1.27.5，root，无 IPv6、无 systemd、无 TPM），单元测试、进程内测试、`scripts/lab` netns 五节点实验网。**没有真机结果。**
- 结论：任务卡的三条通过条件在模拟环境内满足。有一项与规格的差距没有补全（中继的建立，第 5 节），需要项目负责人决定；第 6 节的项目待内网真机验证。

## 1. 交付物

| 路径 | 内容 |
|---|---|
| `internal/tunnel/{tunnel,config,device,gate}.go` | 嵌入裁剪后的上游数据面：固定配置生成、自有隧道设备与出站闸门、网关用的丢弃型设备、路径判定、规则下发 |
| `third_party/nebula/lighthouse.go`、`qiao_lhfilter.go`、`qiao_probe.go` | 灯塔查询过滤；空闲会话存活核对入口。登记在 `third_party/nebula/CHANGES.md` 第 7 节 |
| `internal/admin/policy.go` | 网关隧道证书签发与登记；策略文件解析、签署、版本递增 |
| `internal/gateway/sync`、`internal/gateway/conf` | 策略保存（验签、不回退）、设备同步接口、查询过滤判定；网关配置文件 |
| `internal/endpoint/{sync,status}.go` | 拉取并逐项验签、策略高水位、本机允许清单、规则换算；状态文件 |
| `internal/control` | `PublishPolicy`、`Sync` 与报文 |
| `internal/core` | `DeviceRequest`（`qiao.device-request.v1`）、引导文件的 `gateway_tunnel` |
| `cmd/qiao-install gateway` | 生成网关隧道密钥、导出公钥、装入证书、`--no-relay`；**首次安装需要解锁秘密** |
| `cmd/qiao-admin` | `gateway-cert`、`policy [--file]` |
| `cmd/qiao-gateway serve` | 控制服务 + 灯塔与中继；没有隧道证书时只提供控制服务 |
| `cmd/qiaod` | 保护 → 接口 → 隧道 → 同步 → 规则 → 路径探测 → `status.json`；需要 `--unlock-file` |
| `cmd/qiaoctl` | `peers`、`allow`；`doctor` 增 `data-path` |
| `test/integration/m1b/` | `paths_lab.sh`、`tcp.py`、进程内流程测试 |
| 文档 | [ADR 0010](../../adr/0010-受控灯塔发现与中继.md)、`docs/upstream/README.md` 6.1、`docs/dev/03` `06` `10` `11`、`api/openapi/v1.yaml`、`api/schema/objects.cddl`、`deploy/systemd` |

没有新增依赖。

## 2. 已运行验证

### 2.1 实验网（`test/integration/m1b/paths_lab.sh`，输出在 [`lab/paths_lab.txt`](lab/paths_lab.txt)）

S 管理端、G 网关、A / B / C 端点，全部用编译出的命令操作。策略：A→B tcp/8080（B 本机同意）、A→B tcp/8081（B 未同意）；C 与谁都没有规则。测试取值：同步周期 3 秒、探测周期 1 秒（默认 15 秒 / 5 秒），其余为默认值。耗时取自三次完整运行。

| 步骤 | 结果 |
|---|---|
| 没有策略 | A 的对端表为空，访问不了 B |
| 中央策略允许、B 本机未同意 | 不通；B 上显示“待本机同意” |
| 1 直连 | 同意后连通；两侧都显示直连 |
| 2 切断 A↔B 底层直连 | 未改配置，5.2～8.6 秒内自动转为经 G 中继并恢复业务；G 物理口抓到 400 余个 UDP 帧，明文标记出现 0 次（对照：B 隧道口 40 次）（T03） |
| 3 恢复底层 | 有业务流量时 0.5～1.0 秒自动切回直连（T32） |
| 4 两条路径上的判定 | 完全相同：8080 通、8081 不通（策略允许但本机未同意）、8082 不通（无规则）、反向不通。B 在中继路径上撤回同意后新连接立即不通 |
| 5a 只停中继（`--no-relay`，控制服务与发现仍在） | 仅靠中继的 A↔B 中断，显示“无可用路径”，`doctor` 退出码 1 并指出没有可用数据路径，同时控制服务可达；恢复底层后直连重新建立，不依赖中继（T26） |
| 5b G 整机断开 | 已建直连持续可用（10/10）；约 10 秒内 A 发现到网关隧道的会话已断；`doctor` 报告网关控制与网关隧道不通、直连 1 条；沿用本机已验证的规则（T26） |
| 6 两条路径都断，再恢复 | 4～8 秒内显示“无可用路径”；只恢复 G 后约 1.3 秒经中继恢复；再恢复底层后自动切回直连（T32） |
| 7 未获准的目的地址（G1） | A 向 C 的组网地址与一个不存在的组网地址发包：闸门丢弃计数增加，A 物理口上发往 C 底层地址的包为 0，日志里没有对这些地址的握手 |
| 8 无规则的成员（G2） | C 的对端表与落盘的对端绑定为空 |
| 10 链接的上游包（X01） | `qiaod`、`qiao-gateway` 各 22 个，与 `docs/upstream/linked-packages.txt` 逐项一致；`qiaoctl`、`qiao-admin`、`qiao-install` 只链接证书包；没有上游的进程入口 |
| 11 空闲内存 | `qiaod` 19～21 MiB（门槛 80 MiB），`qiao-gateway` 22 MiB |
| 12 秘密 | 进程参数、日志、状态文件里没有解锁秘密与私钥；状态文件不含对端真实地址 |

M1-A 的实验网脚本按新参数更新后复测：45 项全部通过（`docs/evidence/M1-A/lab/`）。

### 2.2 进程内与单元测试

| 测试 | 覆盖 |
|---|---|
| `internal/tunnel` `TestEndpointsThroughGateway` | 回环上的网关与 A / B / C：无规则不握手；网关默认拒绝查询时建不了会话；放行端口送达；未放行端口、反方向、无规则的 C 不送达；**伪造内层源地址在发送端闸门被丢弃**；网关不向 C 透露 B 的地址；撤规则后会话拆除 |
| `TestGate`、`TestRenderIsFixedAndMinimal`、`TestStartRejectsWrongRole` | 闸门判定；配置只含用到的键、套件固定；角色与证书不符时拒绝启动 |
| `TestCipherMismatchFails`（X02） | 套件不一致的节点建不起会话；对照节点正常 |
| `third_party/nebula` `TestQiaoLighthouseQueryFilter` | 拒绝时不应答、不发打洞通知；未设置时与上游相同 |
| `internal/gateway/sync`、`internal/endpoint`、`internal/admin`、`test/integration/m1b/flow_test.go` | 见第 2.3 节 |

`make all`、`make race`、`make docs-check`、`make upstream-check` 通过。`make upstream-test`：除 `udp` 包两项需要 IPv6 的测试（`TestStdConnIPv4Only`、`TestWriteBatchNoAllocs/v6`，与 M0-D 记录相同，未改动的上游在本容器里同样失败）外全部通过。

### 2.3 控制面测试

均含 `-race`。

| 包 | 用例数 | 覆盖 |
|---|---|---|
| `internal/gateway/sync` | 14 | 发布：策略密钥签名才接受，错误签名 / 密钥 / 网络 / 世代拒绝，版本不回退，同版同内容幂等，同版不同内容拒绝；同步：只返回与请求者有规则的对端，重放、超时窗、未知设备、错误签名、错误动作拒绝；查询过滤默认拒绝；落盘策略被改坏时全部拒绝；并发 |
| `internal/endpoint` | 13 | 回退与分叉拒绝且不改本机状态；伪造的策略整体拒绝；伪造的对端绑定被丢弃、其规则不生效；落盘数据每次重新验证；出站 / 入站 / 待同意的换算与固定顺序；本机允许清单的属主与权限；状态文件读写；**本机策略文件损坏时拒绝更新** |
| `internal/admin` | 12 | 网关证书：同一公钥幂等、另一把公钥须 `--replace`、网关公钥不能再登记为设备；策略：按编号或名称解析、非法规则拒绝、版本递增、规则不变不出新版本 |
| `test/integration/m1b` | 4 | 经真实 TLS：管理端发布 → 网关 → 设备同步得到预期规则；无规则的设备没有对端；未认证或签名错误的发布被拒；设备拒绝被改动的同步数据 |

测试中发现并修正的一处：端点本机保存的策略文件若验证不过，原实现会当作“从未有过策略”，于是任何签名有效的旧版本都能被接受（回退保护被绕过，需要本机 root 权限才能触发）。现改为拒绝更新（`ErrPolicyCorrupt`），规则保持为空，等操作者处理。

已知但未改的一处：端点先写对端表再写策略，两次原子改名之间崩溃会留下“新对端表 + 旧策略”。规则需要两者同时成立，所以结果是偏紧，不会放宽。

## 3. 已从源码核实

- 中继信息只能经灯塔消息到达（`RemoteList.unlockedSetRelay` 的调用点），所以 M0-D 留的“端点能否不用灯塔”结论是不改上游做不到。
- 接收端对“内层源地址不在对端证书网络内”的包按 `ErrInvalidRemoteIP` 丢弃：上游 `firewall.go` 的检查原样保留，上游 `firewall_test.go` 的对应用例在 `make upstream-test` 中通过。qiao 签发的证书只含单个 /32 地址（`nebcert.Conforms` 在读取路径时再核对一次），因此成员无法以另一成员的地址为源。没有另造绕过闸门的“恶意节点”程序做端到端演示。
- 握手首条消息不加密（上游 IX 模式），套件不一致时响应方会短暂登记一条半开会话，随后由失效检测清除；双方没有可用密钥。
- 差距 G7：`hostdns.go` 已不在提取的源码里，`main.go` 不再创建主机 DNS 管理器。
- 上游不检查空闲会话的存活；`QiaoRequestLivenessCheck` 只调用上游已有的“有发出”标记。

## 4. 本卡的边界（按设计不做）

- 没有状态证明与租约：G 断开后已建直连会一直持续，策略也一直沿用。有效租约截止后停流、即时阻断（≤1 秒）、本地批准的正式对象属于 M1-C。现在的“本机允许清单”没有签名、没有时限。
- 策略变化到生效有同步周期的延迟（默认 15 秒）。
- 撤销名单没有接入数据面：`qiao-admin revoke` 之后，对端要等策略里去掉相关规则才断开。M1-C / M2-A。
- 设备证书（30 天）与网关隧道证书（90 天）到期前的续签还没有流程。到期后握手会失败。M2-A 之前需要补。
- 中继没有限速与配额（M2-B）。

## 5. 需要负责人决定

**中继的建立没有按许可关系限制（差距 G2 后半）。** 网关会为任何两个已入网成员建立中继通道。它不透露地址，目的限于本组网成员，没有规则的对端收不到业务数据；但网关的转发资源可被任何成员占用，规格“网关仅为获准的对端提供服务”的严格读法没有完全满足。补上它需要在 `third_party/nebula/relay_manager.go` 加一处检查（约 5 行，调用同一个过滤函数），而该文件在受保护清单里，按约定本卡没有动。详见 [ADR 0010](../../adr/0010-受控灯塔发现与中继.md)。

## 6. 尚待内网真机验证

- 真实 NAT 之后的打洞与直连成功率；对称 NAT 下是否稳定落到中继。实验网里所有节点在同一网段，没有 NAT。
- Wi-Fi 换网、休眠唤醒、网线插拔后的自动重连与路径显示。
- 低 MTU 链路上的大包（隧道接口 MTU 1300）。
- IPv6 底层网络（容器不支持 IPv6）。
- 切换耗时：实验网的数字来自本机 veth，真实网络下会不同；`Tuning` 的默认值（存活检查 3 秒、判死等待 3 秒、每 16 个包探测直连）需要按真机结果复核。
- systemd 单元的 `LoadCredential` 解锁方式与启动顺序（容器没有 systemd）。
- 吞吐与 CPU：没有做性能测试（M1-E / M2）。

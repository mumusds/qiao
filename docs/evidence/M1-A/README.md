# M1-A 引导与分流：交接记录

- 日期：2026-12-08
- 环境：开发容器（Ubuntu 24.04，Go 1.27.4，root，无 IPv6、无 systemd、无 TPM、无图形），单元测试、进程内 TLS 集成测试、`scripts/lab` netns 实验网。**没有真机结果。**
- 结论：任务卡的通过条件在模拟环境内全部满足；第 4 节列出的项目待内网真机验证或留给后续任务卡。

## 1. 交付物

| 路径 | 内容 |
|---|---|
| `cmd/qiao-admin` | `init` 建网、`pending` / `approve --fingerprint` / `reject`、`devices`、`revoke` |
| `cmd/qiao-install` | `gateway`、`client`；可重入；预检网段冲突；秘密只从文件读 |
| `cmd/qiao-gateway` | `serve` 控制服务、`invite --out` 生成一次性邀请码 |
| `cmd/qiaod` | 载入并重验身份 → 装出站保护并读回 → 建隧道接口、配单地址 → 持有 |
| `cmd/qiaoctl` | `status`、`doctor`（`--json`，稳定退出码） |
| `internal/core/trust.go` | 信任根、引导文件、指纹、入网挑战、`IssuerRequest` |
| `internal/identity/{name,issued}.go` | 名称规范化与候选名；设备对签发结果的验证 |
| `internal/preflight` | 网段合规检查、与本机接口及路由的重叠检测 |
| `internal/gateway/enroll` | 邀请、申请、地址池、待批、签发结果验证、管理调用认证 |
| `internal/admin` | 角色密钥、根证书、SQLite 签发登记簿、核对指纹后签发 |
| `internal/control` | 控制通路报文与客户端（TLS 1.3、固定公钥、无代理） |
| `internal/endpoint` | 端点入网状态机、已注册身份的载入与重验 |
| `internal/hostnet/addr_linux.go` | 用 ioctl 配置隧道接口地址、掩码、MTU |
| `internal/doctor`、`internal/cli` | 自检项；退出码、解锁秘密来源 |
| `deploy/systemd/` | `qiaod.service`、`qiao-gateway.service` 模板 |
| `api/openapi/v1.yaml`、`api/schema/objects.cddl` | 控制接口；`issuer-request` 对象 |
| 新依赖 | `golang.org/x/text`（NFKC 与大小写折叠；BSD-3-Clause；纯计算，无出站） |

设计说明在 [`docs/dev/11`](../../dev/11-签名对象与密钥.md) 第 3 节，路径在 [`docs/dev/03`](../../dev/03-目录结构说明.md)，参数在 [`docs/dev/10`](../../dev/10-部署参数与默认值.md)。

## 2. 已运行验证

### 2.1 进程内集成测试（`go test ./test/integration/m1a/`，含 `-race`）

网关、管理端、设备三方经真实 TLS 连接。

| 情形 | 结果 |
|---|---|
| 完整入网；等待批准时重入是同一申请、同一密钥；已注册后重入不联系网关 | 通过 |
| 信任根指纹与带外值不符 | 拒绝，状态目录为空 |
| 服务器出示的 TLS 公钥不是登记的那把 | 拒绝（`ErrPin`） |
| 被控制的网关递来：别的设备的真绑定与证书 / 攻击者密钥签的绑定 / 空结果 / 真绑定配别人的证书 | 设备全部拒绝，不落盘，不进入已注册 |
| 网关把待批申请调包成攻击者的公钥（ID-01） | 操作者手里的指纹对不上，签发失败，登记簿为空 |
| 邀请码复用、不存在、过期；截获的申请配另一个邀请 | 全部拒绝 |
| 规范化后重名（全角、大小写、多空格）（T19） | 拒绝并返回可用名称 |
| 24 台设备并发注册（GW-01） | 候选地址互不相同，不含网络、广播、网关地址 |
| 16 个申请并发声称同一地址（T04） | 登记簿只成功 1 个，其余 15 个“地址占用”；撤销后地址可再分配，被撤销设备的旧密钥不能回来（2026-12-10 注：后改为地址不回收，见 [ADR 0019](../../adr/0019-续证改名与名称回收.md) 第 6 节） |
| 管理接口：未受信密钥、凭据重放、凭据挪用到另一动作、过期凭据 | 全部拒绝 |
| 网关收到与候选地址不符的签发结果、垃圾数据、不存在的申请 | 不保存 |
| 拒绝申请 | 名称与地址释放，被拒设备得到明确结果 |
| 网关库备份中查找邀请码明文（T01） | 没有 |

### 2.2 实验网（`test/integration/m1a/install_lab.sh`，netns）

输出在 [`lab/install_lab.txt`](lab/install_lab.txt)，共 45 项，全部通过（2026-12-10 注：脚本后来加了交互向导，原第 8 步“秘密”改为第 9 步，现行输出见 [M2-收口](../M2-收口/lab/install/install_lab.txt)）；doctor 的 JSON 在 [`lab/`](lab/)。S 做管理端，G 做网关，A、B、C 做端点，全部用编译出的命令操作。

| 通过条件 | 方法 | 结果 |
|---|---|---|
| 相同安装操作可重入 | `qiao-admin init`、`qiao-install gateway`、`qiao-install client` 各重复执行，前后比较密钥、信任根、TLS 密钥、绑定、证书的 SHA-256 | 逐字节不变；已建网目录拒绝换网段；已入网设备拒绝另一个网络的引导文件 |
| 互联网、DNS、IPv6 默认路由维持原路径 | `qiaod` 启动前后比较 `ip -4 route`、`ip -6 route`、`/etc/resolv.conf` 摘要 | 只多一条 `10.77.0.0/24 dev qiao0`；其余不变；默认路由仍经原网关 |
| 两种应用访问同一组网地址按同一规则 | A 上对同一组网地址发 ICMP 与 TCP，读隧道接口发包计数；G 上对目的为组网网段的入站包计数 | 两种流量都进隧道接口；物理链路上 0 个包 |
| 服务停止后不走明文（CL-02） | 杀掉 `qiaod` 后再发 ICMP 与 TCP | 接口消失，G 计数仍为 0；`doctor` 退出码 1，报告隧道缺失、保护仍在 |
| 网段冲突预检（T29） | C 上加一个 `10.77.0.128/25` 的接口后安装 | 退出码 4，指出接口名与前缀，未创建状态目录 |
| 自定义网段 | 用 `172.20.5.0/24` 另建一个网络并入网 | 地址 `172.20.5.2/24`、路由正确 |
| 不合规网段 | 公网段、容量不足的段 | 建网被拒，不留文件 |
| 指纹核对 | 给网关安装、设备安装、签发各传一次错误指纹 | 三处都拒绝 |
| 秘密不外泄（T01、PRIV-01） | 在进程参数、服务日志、网关库与 WAL 中查找邀请码与解锁秘密；列网关目录；查密钥文件权限 | 都没有；网关目录只有控制通路 TLS 密钥；密钥文件均为 600 |

### 2.3 其他

- `make all race docs-check upstream-check` 通过。
- `hostnet.ConfigureTUN` 的单元测试在本机网络命名空间内核对：接口地址、MTU、新增路由恰为一条。
- `go list -deps`：`qiaod`、`qiaoctl` 不含 `internal/gateway/*`；`qiao-gateway` 不含 `internal/admin`、`internal/endpoint`、`internal/hostnet`。

## 3. 已从源码核实（未单独做实验）

- 安装器与 `qiaod` 的代码路径里没有写 DNS 配置、添加默认路由或改动其他接口的调用；特权操作只在 `internal/hostnet`。
- 邀请码在网关库里只存 SHA-256 摘要；设备端的 `invite.pending` 权限 600，入网完成或放弃时删除。
- `qiaod` 的顺序是：验证身份 → 冲突检查 → 装保护 → 读回 → 建接口。保护装不上或读回不符就不建接口。退出时不拆保护。

## 4. 尚待验证 / 未做

待内网真机验证：

| 项 | 原因 |
|---|---|
| IPv6 默认路由不变 | 容器不支持 IPv6，比对的是两张空表；检查代码已写（doctor 的 `routes` 项） |
| systemd 单元（启动顺序、能力限制、重启） | 容器没有 systemd |
| DNS 不变 | netns 与宿主共用 `/etc/resolv.conf`，只能证明文件未被改写；systemd-resolved、NetworkManager 下的行为未测 |
| 与 firewalld / ufw / Docker 的 nftables 规则共存 | 沿用 M0-C 的待验项 |
| 桌面环境下的安装（T20 的图形部分） | 无图形；本卡只覆盖服务端与无头端 |

留给后续任务卡：

- **隧道数据面**：`qiaod` 现在只持有接口并丢弃进入的包，组网内还不能互通。网关自身的隧道身份（`.1`）也未建立。M1-B。
- **激活**：设备停在“已注册待激活”，成员清单与状态证明的下发在 M1-B/M1-C。
- **撤销的发布**：`qiao-admin revoke` 只改登记簿，撤销对象的签发与分发在 M1-C/M2-A。
- **入网接口限速**：`/v1/enroll` 有请求体上限与邀请码门槛，没有按来源限速。M1-D 与网站登录的限速一并做。
- **密钥保护**：只实现了“解锁秘密文件”与显式的本地弱保护模式；TPM、系统密钥设施的接入在 M2-A（KEY-01、KEY-02）。
- **退网与卸载**：没有命令；`qiaod` 停止后出站保护会一直保留，需手工 `nft delete table inet qiao_guard`。M1-D。
- **重启后 `qiaod` 启动前的保护**：开机加载的规则文件与顺序，M1-C。
- **审计事件**：入网、签发、拒绝目前只写服务日志。M1-E。

## 5. 给下一张卡的提示

- 设备的已验证身份用 `endpoint.LoadEnrolled`，隧道私钥用 `keystore.LoadTunnel`，证书在 `cert.pem`。
- 网关要知道已签发成员：`enrollments` 表里 `state='issued'` 的行带绑定原文与证书，但它们只是转交件，成员资格以签发端签署的成员清单为准。
- 签发端到网关的认证方式（`IssuerRequest`）可直接复用于后续的管理接口，加新的动作常量即可。

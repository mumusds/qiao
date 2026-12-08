# third_party/nebula：来源与改动

- 上游：https://github.com/slackhq/nebula
- 版本：v1.12.0，提交 `fb4ef139cbb4af67d142c72083fb735f56460e50`，模块摘要 `h1:MNiemg4HtLIwYuAvLFjHy7cVvRK4SMcvHFH/Jtg4p3I=`
- 许可证：MIT，见本目录 `LICENSE`（上游原文）
- 决策：[ADR 0009](../../docs/adr/0009-裁剪提取Nebula而非整体嵌入.md)

本目录 = 上游该版本 − [`DROPPED.txt`](DROPPED.txt) + [`patches/qiao.patch`](patches/qiao.patch) + `metrics/`（qiao 自写）。
`make upstream-check` 按这个等式从上游重建并逐字节比较；改动本目录后先跑 `scripts/upstream/mkpatch.sh`，再更新本文件。

## 1. 没有提取的上游目录

| 目录 | 内容 | 不要的原因 |
|---|---|---|
| `sshd/` | 内置 SSH 调试服务 | PRIV-01、GW-06：不留调试入口 |
| `localapi/`、`commands/` | 本机信息与命令接口 | 同上；本机控制由 qiaod 的 IPC 提供 |
| `pkclient/` | PKCS#11 客户端 | 需要 cgo 与外部库；硬件密钥路径另行设计（CRY-03） |
| `cmd/`、`service/` | 上游命令行与系统服务封装 | 不分发上游程序（规格 3.2） |
| `wintun/`、`wfp/` | Windows 支持 | 首版只做 Linux |
| `dist/`、`docker/`、`examples/` | 打包与示例 | 不需要 |

保留包内只取在 linux（amd64、arm64）上参与构建或测试的文件，其他平台的文件不提取。

## 2. 保留包内删除的文件（`DROPPED.txt`）

| 文件 | 功能 | 原因 |
|---|---|---|
| `ssh.go` 及其测试 | SSH 调试服务的接线 | 见上 |
| `dns_server.go` 及其测试 | 灯塔 DNS 应答服务 | 不提供；去掉 `miekg/dns` |
| `hostdns.go` 及其测试 | 改写本机 DNS 解析配置 | qiao 不动主机 DNS（差距 G7）；去掉 `DefinedNet/dnsconfig` |
| `stats.go`、`graphite.go` 及其测试、`interface_emit_test.go` | Prometheus / Graphite 统计上报 | PRIV-01：不做上报；去掉 Prometheus 全家 |
| `info_api.go`、`commands.go`、`identity.go` 及其测试、`command_surfaces_test.go` | 本机信息接口与命令注册 | 随 `localapi/`、`commands/` 一并去掉 |
| `noiseutil/pkcs11.go` | 用 PKCS#11 做 P-256 密钥交换 | 随 `pkclient/` 去掉 |
| `pprof_nodebug.go` | 调试构建的性能剖析入口 | 不留调试端口 |
| `pki_hup_benchmark_test.go` | 依赖已删接口的基准测试 | 随之删除 |
| `e2e/sshd_test.go`、`e2e/info_api_test.go`、`e2e/commands_output_test.go` | 已删功能的端到端测试 | 随之删除 |

## 3. 修改的文件（`patches/qiao.patch`，18 个文件）

**只改了一行导入路径**（`github.com/rcrowley/go-metrics` → 本目录的 `metrics`）的 12 个文件：
`bits.go`、`firewall.go`、`handshake_manager.go`、`lighthouse.go`、`message_metrics.go`、`punchy.go`、`overlay/tun_disabled.go`、`udp/udp_linux.go`，以及 4 个测试文件。

**为摘掉已删功能而改动**的 6 个文件：

| 文件 | 改动 |
|---|---|
| `main.go` | 去掉对 SSH 服务、主机 DNS、DNS 应答服务、统计服务、命令注册、性能剖析的创建与接线 |
| `control.go` | 去掉对应的启动回调字段与 `Commands()` 方法 |
| `interface.go` | 去掉 DNS 应答服务字段与统计输出函数 |
| `hostmap.go` | 去掉“新会话加入 DNS 记录”的 4 行 |
| `pki.go` | `pkcs11:` 形式的私钥改为明确报错，不再走 PKCS#11 |
| `main_test.go` | 去掉针对主机 DNS 配置的一个测试 |

这 6 个文件里没有握手、密钥派生、反重放、加解密的逻辑。

## 4. 没有改动、并由脚本强制保持一致的文件

`handshake/`、`noiseutil/`、`header/`、`cert/` 四个包，以及根包的 `bits.go`（反重放窗口）、`connection_state.go`、`inside.go`、`outside.go`、`handshake_manager.go`、`relay_manager.go`、`nebula.pb.go`、`notboring.go`，共 32 个非测试文件。`scripts/upstream/check.sh` 逐个与上游比较，唯一允许的差异是上面那一行导入路径。

## 5. `metrics/`

qiao 自写的替身，接口与上游用到的 `go-metrics` 子集相同：计数只留在进程内存里，不注册导出器，没有任何网络行为。上游测试里读取计数值的断言照常有效。

## 6. 仍然链接的第三方模块（13 个）

`flynn/noise`、`gaissmai/bart`、`gogo/protobuf`、`google.golang.org/protobuf`、`DefinedNet/netlink`、`vishvananda/netns`、`dario.cat/mergo`、`go.yaml.in/yaml/v3`、`filippo.io/bigmod`、`golang.org/x/{crypto,net,sys}`、`gvisor.dev/gvisor`（只链接其中的校验和计算包 `pkg/tcpip/checksum`，不含用户态网络栈）。

## 7. 尚未处理

- 灯塔（`lighthouse.go`）整体保留：中继信息的传递目前经过它。端点侧能否只用静态主机表加中继、从而再去掉它，留给 M1-B 验证（差距 G2，[ADR 0008](../../docs/adr/0008-成员目录对端点可见.md)）。
- `config/` 仍用 YAML 配置（`mergo`、`yaml`）。qiaod 生成配置后经它加载；是否改为直接构造，M1-B 决定。
- 差距 G1、G3 的接入（出站先查授权、注入证书校验）尚未做，属于 M1-B / M1-C。做的时候只加检查，逐条登记到本文件。

# ADR 0009：裁剪提取 Nebula 源码，不整体嵌入

- 状态：已采纳（项目负责人决定，2026-12-08）；取代 [ADR 0002](0002-复用Nebula-v1.12.0.md) 中“以 Go module 整体嵌入 `nebula.Main`”的部分
- 相关需求：REUSE-01、CRY-01～03、PRIV-01、NFR（无头端空闲内存 ≤ 80 MiB）、SC-01/02
- 实现归属：任务卡 M0-D（已完成，结果见 [交接记录](../evidence/M0-D/README.md)）

## 背景

M0-A 的结论是经 `nebula.Main` 整体嵌入上游。代价是把 28 个第三方模块带进发行物（Prometheus 客户端、DNS 库、SSH 调试服务等），功能只能靠配置关闭。项目负责人决定：只取用得到的部分，理由是攻击面与体积。

上游的会话、反重放、数据帧和中继都在根包里且未导出，所以“只取有用的”不能靠只导入几个子包做到，必须把源码提取进本仓库再裁剪。规格 3.2 与 REUSE-01 允许源码提取，条件是来源、提交、许可证和改动可追溯。

## 决定

1. 把 Nebula v1.12.0（提交 `fb4ef139cbb4af67d142c72083fb735f56460e50`）中用得到的源码提取到 `third_party/nebula/`，作为本仓库内的包，由 `internal/tunnel` 及其子包导入。`go.mod` 不再依赖 `github.com/slackhq/nebula`。
2. **删除**：SSH 调试服务（`ssh.go`、`sshd/`）、DNS 服务（`dns_server.go`）、统计上报（`stats.go`、`graphite.go`、Prometheus）、本机信息接口（`localapi/`）、PKCS#11（`pkclient/`）、系统服务封装与命令行（`cmd/`、`service/`）、非 Linux 平台代码（`wintun/`、`wfp/` 及各 `_windows/_darwin/_bsd` 文件）、gVisor 用户态网络栈、示例与打包文件。
3. **替换**：`rcrowley/go-metrics` 在数据面 10 个文件里被引用，用一个接口相同的本地空实现包替换，上游文件只改导入路径。
4. **不动**：握手（`handshake/`、`noiseutil/`、`handshake_ix.go`、`handshake_manager.go`）、密钥派生、反重放窗口（`bits.go`）、数据帧与会话（`connection_state.go`、`inside.go`、`outside.go`、`header/`）、证书（`cert/`）、中继帧格式。这些文件除导入路径与指标调用外须与上游逐字节一致，由脚本对照上游标签校验，列入 `make docs-check` 或单独的 `make upstream-check`。
5. 每一处删除与改动登记在 `third_party/nebula/CHANGES.md`（文件、原因、对应差距编号），并保留上游 LICENSE 与版权声明。上游测试随代码一并保留并在 CI 中运行。
6. 提取后，M0-A 登记的差距 G1（先握手后查规则）、G2（灯塔查询）、G3（不能注入证书校验）可以在调用处直接接入，而不是靠包装层绕。这类改动只允许加检查、不允许去掉或放宽上游已有检查，逐条登记并各带测试。

## 后果

- 上游发布安全修复时要人工同步。`docs/upstream/README.md` 记录跟踪方式；发行前核对上游自锚点以来的安全公告。
- 灯塔是否保留在 M0-D 定：候选地址改由 qiao 网关下发（ADR 0008）后，端点侧可能只需要静态主机表与中继部分。
- M0-A 的证据（握手拒绝测试、G 只见密文）是在未裁剪的上游上取得的，裁剪后须原样重跑并通过。
- M0-C 测得的上游空闲内存只作“裁剪前基线”。

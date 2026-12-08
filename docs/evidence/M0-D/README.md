# M0-D 上游裁剪提取：交接记录

- 日期：2026-12-08
- 环境：开发容器（Ubuntu 24.04，Go 1.27.4，root），单元测试、上游端到端测试、`scripts/lab` netns 实验网。没有真机结果。
- 依据：[ADR 0009](../../adr/0009-裁剪提取Nebula而非整体嵌入.md)（项目负责人决定只取用得到的部分）
- 结论：通过条件全部满足

## 1. 交付物

| 路径 | 内容 |
|---|---|
| `third_party/nebula/` | 裁剪后的上游源码、上游 LICENSE、[`CHANGES.md`](../../../third_party/nebula/CHANGES.md)、`DROPPED.txt`、`patches/qiao.patch`、`metrics/` |
| `scripts/upstream/extract.sh` | 从上游固定版本生成未打补丁的树 |
| `scripts/upstream/mkpatch.sh` | 由入库的树反推删除清单与补丁 |
| `scripts/upstream/check.sh` | 校验可重建性与受保护文件一致性；`make upstream-check` |
| `test/tools/tunneld` | 用裁剪后的代码按配置起一个节点，供实验与测量 |
| `go.mod` | 不再依赖 `github.com/slackhq/nebula` |

## 2. 已运行验证

| 通过条件 | 方法 | 结果 |
|---|---|---|
| 入库的树可由上游机械重建 | `make upstream-check`：上游 v1.12.0（核对模块摘要）− 25 个删除文件 + 补丁，与入库的树逐字节比较 | 一致 |
| 握手、派生、反重放、数据帧、证书文件未被改动 | 同一脚本：32 个非测试文件逐个与上游比较，只允许指标库导入路径那一行不同 | 一致 |
| 保留的上游测试通过 | `go test ./third_party/nebula/...` | 20 个包通过；`udp` 包有 2 项失败，见下。输出在 [`upstream-tests.txt`](upstream-tests.txt) |
| 上游端到端测试通过（握手、中继、重握手、竞争、漫游等） | `go test -tags e2e_testing ./third_party/nebula/e2e/...` | 通过（约 55 秒），[`upstream-e2e-tests.txt`](upstream-e2e-tests.txt) |
| M0-A 的握手拒绝测试重跑 | `internal/tunnel` 改为导入裁剪后的代码，4 项测试 | 通过 |
| M0-A 的“网关只见密文”实验重跑 | `test/integration/m0a/relay_ciphertext.sh`，节点程序换成 `tunneld` | 通过：B 收到 50 行，G 物理口 35 个 UDP 帧中明文标记 0 次，B 隧道口对照 3 帧。输出在 [`relay-ciphertext/`](relay-ciphertext/) |

`udp` 包失败的 2 项是 `TestStdConnIPv4Only` 与 `TestWriteBatchNoAllocs/v6`，原因是本容器不支持 IPv6（`address family not supported by protocol`）。在未改动的上游源码上运行，同样是这 2 项失败、同样的原因，与裁剪无关。在支持 IPv6 的主机上是否通过：**尚待验证**（CI 运行器或内网真机）。

## 3. 裁剪前后对照

同一台容器、同一份配置，实验网节点上空闲约 13 秒后测量。

| 项 | 裁剪前（上游 `nebula`） | 裁剪后（`tunneld`） |
|---|---|---|
| 链接的第三方模块 | 27 | 13 |
| 二进制体积（strip） | 15.4 MB | 9.9 MB |
| 二进制体积（未 strip） | 22.6 MB | 14.6 MB |
| 空闲常驻内存 | 17.5 MiB | 12.1 MiB |

去掉的 14 个模块：Prometheus 客户端及其 5 个依赖、`go-metrics`、`go-metrics-prometheus`、`miekg/dns`、`dnsconfig`、`go-shlex`、`go-pkcs11uri`、`golang.org/x/term`。清单见 [`modules-before.txt`](modules-before.txt) 与 [`modules-after.txt`](modules-after.txt)。

## 4. 已从源码核实

- 上游根包里对 `go-metrics` 的调用散在数据面各文件，但只用到计数器、量表、直方图的少数方法；换成接口相同的本地实现后，这些文件只需改导入路径。
- `overlay/checksum` 在 amd64 上用了 gVisor 的校验和汇编实现；链接进来的只有那一个包，不含用户态网络栈。
- 上游 `Main` 里主机 DNS 的“启动时恢复”逻辑随 `hostdns.go` 一起去掉；qiao 不改主机 DNS，没有需要恢复的东西。

## 5. 尚待验证 / 留给后续

| 项 | 归属 |
|---|---|
| 灯塔能否从端点侧去掉（只用静态主机表加中继） | M1-B |
| 差距 G1、G3 在调用处接入 | M1-B、M1-C |
| 上游发布安全修复后的同步流程演练 | M3-A 前做一次 |
| `udp` 包两项 IPv6 测试 | CI 或内网真机 |

## 6. 以后怎么改这个目录

1. 直接改 `third_party/nebula/` 下的文件。
2. 运行 `scripts/upstream/mkpatch.sh` 重新生成 `DROPPED.txt` 与补丁。
3. 运行 `make upstream-check`。如果动了受保护文件，脚本会报错——那属于“改密码协议”，要停下来交负责人决定。
4. 在 `CHANGES.md` 里登记改了什么、为什么。
5. `make upstream-test`。

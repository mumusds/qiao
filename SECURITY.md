# 安全策略

本文对应规格 SC-05（长期维护）。自建发行的部署者照此维护自己的发行版。

## 报告漏洞

**安全联系人：由发行者在首次正式发行前填写。** 填写时一并给出加密联系方式与公钥指纹，指纹要能经独立途径核对。

在指定之前，请经仓库所有者的私下渠道报告，**不要**公开提交 issue。报告里请写明：
- 版本与提交（`qiaoctl version`、`qiaod --version` 或发行包的 `BUILD-INFO.json`）；
- 受影响的组件：网关、端点、管理端、安装器；
- 复现步骤与影响。

不要附带私钥、解锁秘密、验证码或业务数据。

处理流程（确认收到的时限由发行者与联系人一并填写）：
1. 确认收到。
2. 评估适用性与严重程度。
3. 修复，按下面的“紧急发布”发版。
4. 发布公告，致谢报告者（报告者同意时）。

## 支持版本

| 版本 | 状态 |
|---|---|
| v1.0.x（首次正式发行之后） | 支持 |
| 1.0 之前的候选版与开发版 | 不支持；状态格式不做迁移，须重新入网（ADR 0026） |

规则：
- 同时支持当前小版本与上一个小版本。
- 每个小版本自发布起提供 12 个月安全修复。
- 停止支持的日期在该版本发布时写进发布说明。
- 最低安全版本写在签名的发行清单里（ADR 0027）。低于它的版本不能经合法回退装回。

## 上游 Nebula 公告

本项目从 Nebula v1.12.0 裁剪提取了握手与数据面（ADR 0002、ADR 0009），代码在 `third_party/nebula/`。

- **订阅什么**：上游的 `SECURITY.md` 与 `CHANGELOG.md` 的 Security 小节。
- **怎样判断适用性**：按**代码路径**判断，不按版本号。已评估的公告见 [docs/upstream/README.md](docs/upstream/README.md) 第 5 节。
- **怎样回移修复**：只接受经负责人同意、登记的上游原文回移（ADR 0024）；用 `make upstream-check` 核对。
- **最近一次核对**：2026-12-11（M3-A 第十批）。
  - 经 Go 模块代理，上游最新发行版仍是 v1.12.0。
  - 主线快照 `v1.12.1-0.20261207185051-de4321eabc69` 的变更日志“Unreleased”一节只有移除 boringcrypto 构建一项，没有新的安全条目。

## Go 工具链与依赖公告

Go 标准库与依赖模块的公告用 govulncheck 核对。它按**调用路径**判断，只报代码真会调到的漏洞。

- **怎样跑**：开发机上执行下面两步。govulncheck 是开发工具，不进 `go.mod`，也不进发行包；它会联系 `vuln.go.dev` 取公告库，产品本身不联系。
  ```bash
  GOTOOLCHAIN=$(awk '$1=="toolchain"{print $2}' go.mod) go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
  govulncheck -show verbose ./...
  ```
  `go install` 要用 `go.mod` 指定的工具链，PATH 里的 `go` 也要是这个版本，否则会把标准库当成旧版本检查而报错。
- **报出问题时**：
  - 标准库的问题：升 `go.mod` 的 `toolchain` 行，同时更新 `scripts/release/toolchain.sum`（摘要取自 `sum.golang.org` 与本机模块缓存，两处要一致）；
  - 依赖模块的问题：`go get 模块@修复版本`，`go mod tidy`；
  - 然后按“紧急发布”发版。
- **最近一次核对**：2026-12-11（M3-A 第十一批）。
  - go1.27.4 有六项标准库公告：net/http 四项、encoding/json、mime/multipart。升到 go1.27.5。
  - x/net、x/crypto 有模块级公告，代码调不到，仍升到 v0.65.0、v0.61.0。
  - 复扫结果：没有漏洞。

## 紧急发布

紧急发布不跳过任何一步：
1. **验签**：`make release` 在干净工作区构建，签发行清单，并用 `ssh-keygen -Y verify` 独立核对。
2. **依赖差异**：对比新旧 `BUILD-INFO.json` 与 SBOM，逐项说明新增或变更的依赖。
3. **关键隔离回归**：
   - `make all`、`make race`、`make upstream-check`；
   - 实验网上跑 `m1c/grants_lab.sh`、`m2b/interrupt_lab.sh`、`m3a/release_lab.sh`、`m3a/egress_lab.sh`、`m3a/adversary_lab.sh`。

## 密钥轮换

| 密钥 | 怎样轮换 | 说明 |
|---|---|---|
| 发布密钥、发布根 | `qiao-admin release rotate-root` | 新根须同时满足旧根与新根的阈值（ADR 0027） |
| 网络的签发、策略、状态签名密钥 | 信任世代轮换 | [docs/dev/13](docs/dev/13-信任世代轮换.md) |
| 设备密钥 | 按新设备办理（撤销后重新入网） | — |

各密钥的位置与保护见 [docs/dev/17](docs/dev/17-自托管运维手册.md) 第 7 节。

## 定期独立评审

以下四项每个大版本至少评审一次；改动涉及它们时，发行前评审：
- 握手复用；
- 策略解释器与视图派生；
- 撤销新鲜度；
- 安装与更新链。

评审范围与入口见 [docs/evidence/M3-A/评审范围.md](docs/evidence/M3-A/评审范围.md)。**首版的独立评审尚未执行。**

## 范围

- 威胁模型与可验收的保证：规格第 2 节。
- 发布阻断项：[docs/dev/07](docs/dev/07-里程碑与任务卡.md) 第 4 节，逐项状态见 [docs/evidence/M3-A/阻断项台账.md](docs/evidence/M3-A/阻断项台账.md)。
- 已知限度：各 ADR 的“限度”一节，以及 [用例总账](docs/evidence/用例总账.md)。

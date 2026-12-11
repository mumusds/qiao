# M3-A：交接记录

M3-A 是首次正式发行前的最后一张卡：发行构建、签名包、升级与退网、出站核查、规模压测、手册与候选包全量回归（[07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)）。本记录按批次追加。

所有结果来自开发容器里的模拟环境（单元测试、netns 实验网、同一台机器上的两次构建）。**没有任何一项是真机结果**；“另一台机器上的独立重建”“arm64 硬件上运行”等归真机验收。

- [第五批：可复现构建、打包、SBOM、许可证](#第五批可复现构建打包sbom许可证)
- [第六批：发行签名与安装验签](#第六批发行签名与安装验签)
- [第七批：升级、回退、退网与开机保护](#第七批升级回退退网与开机保护)

# 第五批：可复现构建、打包、SBOM、许可证

关联：SC-01、SC-02、REUSE-01；X01、T11（构建部分）；dev/08 第 6 节第 4 项。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 发行构建：工作区须干净；`CGO_ENABLED=0`、`-trimpath`、`-buildid=`、`-buildvcs`、`GOAMD64=v1`、`GOARM64=v8.0`；工具链取 go.mod 的 `toolchain` 行并按登记的 h1: 摘要核对；模块缓存每次新建；不读调用者的 go env 配置；时间一律取提交时间 | `make release`、`scripts/release/build.sh`、`scripts/release/toolchain.sum` |
| 三个组件包 × 两个平台：`qiao-gateway`（qiao-gateway、qiao-install、网关单元）、`qiao-client`（qiaod、qiaoctl、qiao-install、qiaod 单元；托盘资源与托盘用户单元在 qiao-install 里）、`qiao-admin`（qiao-admin、签名器单元）。包内另有 LICENSE、NOTICE、THIRD_PARTY_LICENSES | `scripts/release/relkit` |
| 每个包一份 SPDX 2.3 SBOM；全部分发文件的 SHA256SUMS；构建说明 BUILD-INFO.json（各程序摘要、构建设置、链接的上游包、参与构建的仓库文件摘要） | 同上 |
| 离线构建材料 `qiao-deps_<版本>.tar.gz`：这次构建下载的全部模块与工具链，按模块代理的目录结构 | 同上（`depsBundle`） |
| 独立重建比较 | `scripts/release/rebuild.sh`、`make rebuild-check` |
| X01：每个发行程序链接的提取上游包与来源清单逐项对照；隧道程序须与清单一致，其余只许链接证书包 | `scripts/release/relkit`（`checkUpstream`） |
| 托盘资源逐类嵌入，工作区里的解释器缓存与测试不进入安装器 | `desktop/embed.go` |
| CI：发行构建与独立重建比较（不签名） | `.github/workflows/ci.yml`（`release`） |

## 2. 与计划不同的地方

- **打包、SBOM、许可证合成一个工具**：计划写的是 `scripts/release/pack.sh` 加 `scripts/release/sbom/`。实际做成一个只用标准库的 Go 程序 `scripts/release/relkit`：打包、SBOM、许可证、离线材料、构建说明共用同一份“这个程序实际链接了什么”的结果，不必在两处各算一遍。
- **托盘资源不单独进包**：计划写客户端包里有“托盘资源”。托盘的 Python 文件与用户单元原本就内嵌在 `qiao-install` 里（`qiao-install ui` 释放），包里不再另放一份；`desktop/embed.go` 改为逐类列出，解释器缓存与测试不会被嵌进去。
- **多了离线构建材料**：计划里没有。独立重建的乙要在断网的命名空间里构建，模块与工具链只能来自一个可核对的离线来源，所以把这次构建下载的全部模块与工具链按模块代理的目录结构打成 `qiao-deps_<版本>.tar.gz`，随发行分发（SC-02 的离线构建）。
- **链接参数改从二进制本身核对**：第一次跑发行构建时 relkit 拒绝打包，报“-ldflags 缺少 -buildid=”。原因是 `-trimpath` 时 go 不在嵌入的构建信息里记 `-ldflags`（它可能含路径），而 relkit 的单元测试用的是手写的构建信息，没有发现。改为从 ELF 本身核对：没有 `.note.go.buildid`、没有符号表与调试段、含本次的发行版本与提交；新增 `TestCheckBinary` 用真实构建的二进制覆盖四种反例。改动并入本批提交，证据取自改后的提交。

## 3. 已运行验证

### 单元测试

- 主树上：`make lint`、`go test ./cmd/... ./internal/... ./test/... ./desktop/... ./scripts/...`、`make tray-test`、`make build` 通过；`make docs-check` 通过。
- relkit：`TestTarballCanonical`（两次打包逐字节相同；gzip 不带文件名与时间；tar 里时间为提交时间、属主 0）、`TestCheckBuild`（开了 cgo、工作区有改动、别的提交、指令集级别更高、带故障注入标签、主包不对，各自拒绝）、`TestCheckBinary`（留了构建 ID、没去符号表、版本不对、提交不对、不是 ELF，各自拒绝）、`TestSPDXShape`、`TestSQLiteVersion`、`TestLicenseTable`、`TestCheckMarkers`、`TestBundled`。
- `TestEmbedCoversTray`：托盘目录里除测试、说明与解释器缓存外的文件都嵌进了安装器；新加一类文件而忘了改 `embed.go` 时失败。
- `TestSystemGroups`：`CGO_ENABLED=0` 时本机接口的组判定照常（`build.sh` 每次构建前跑）。

### 发行构建与独立重建（同一台开发容器）

都在提交 `6e011eff76c5` 上做，版本 `v1.0.0-rc.1`。结果在 [build/](build/)。

| 项 | 结果 | 证据 |
|---|---|---|
| `make release`（主树） | 通过：3 个组件 × 2 个平台的包、6 份 SBOM、离线材料、构建说明、SHA256SUMS，共 14 个分发文件；打包前每个程序的构建设置、链接参数效果与链接的上游包都核对通过 | [release.txt](build/release.txt)、[SHA256SUMS](build/SHA256SUMS)、[BUILD-INFO.json](build/BUILD-INFO.json)、[contents.txt](build/contents.txt)（各包的文件、权限、属主与时间） |
| `scripts/release/rebuild.sh`（`make rebuild-check`） | 全部相同：10 个未签名二进制与 14 个分发文件逐个比较 SHA-256，没有一个不同 | [rebuild-report.txt](build/rebuild-report.txt) |
| 两次构建的差别 | 甲：root、仓库克隆路径、未设时区、umask 022、联网取模块。乙：nobody、含空格与中文的另一路径、`TZ=Asia/Shanghai`、umask 077、全新的构建缓存与模块缓存、`unshare --net` 断网，模块与工具链只取自甲产出的离线材料 | 同上 |
| 主树那次与重建的两次 | 相同：主树 `make release` 的 SHA256SUMS 与重建报告里的摘要逐项一致，是第三份相同的结果 | 同上 |
| X01：链接的上游包 | `qiaod`、`qiao-gateway` 链接的提取上游包与 `docs/upstream/linked-packages.txt` 逐项一致；`qiaoctl`、`qiao-admin`、`qiao-install` 只链接证书包；没有一个程序链接上游的进程入口 | BUILD-INFO.json 各程序的 `upstream_packages` |
| SBOM | 每个包列出包内文件摘要、实际静态链接的模块（版本与 go.sum 摘要）、工具链 go1.27.4、提取的 Nebula v1.12.0（附补丁、回移与原子化补丁的摘要）、SQLite 3.54.1（modernc 转译）、托盘的系统运行依赖（python3、PyGObject、GTK 4，不随包分发） | 6 份 `*.spdx.json` |

## 4. 已从源码核实

- 构建脚本不读调用者的 `go env` 配置（`GOENV=off`、`GOWORK=off`、`GOFLAGS` 只给 `-mod=readonly`），工具链由 go.mod 的 `toolchain` 行决定，并按 `scripts/release/toolchain.sum` 登记的 h1: 摘要核对（联网时取自模块代理、经校验和数据库核对；离线时取自离线材料、先核对再用）。
- 打包时间、tar 头的时间与 SBOM 的创建时间都取提交时间（`SOURCE_DATE_EPOCH`）；tar 内文件排序，属主 0，模式只有 0755 与 0644；gzip 不写文件名与时间。
- 许可证：链接到的每个模块都须在 relkit 的对照表里，许可证原文里须有对应标识的特征句，否则拒绝打包；对照表与 go.mod 双向一致由测试核对。
- 发行构建不打开 `qiaofault` 标签；故障注入代码不在发行程序里（`checkBuild`）。

## 5. 限度与尚待验证

- **另一台机器上的独立重建**：两次构建在同一台开发容器里，内核、CPU 与文件系统相同。换一台机器、另一个人重建是真机验收项。
- **arm64 程序**：只交叉编译并核对了构建信息与摘要，没有在 arm64 硬件上运行过，归真机。
- **离线构建材料的完整性**：乙在断网的命名空间里只用它构建成功，说明它够用；材料本身没有签名，它的可信来自第六批的发行清单（`SHA256SUMS` 与清单里都有它的摘要）。
- **限度：关掉 cgo 之后**，账户与组只从 `/etc/passwd`、`/etc/group` 读，LDAP、SSSD 里的账户与组看不到（按没有权限处理）；主机名解析只走 `/etc/hosts` 与 DNS。安装器建的是本地组，够用；用目录服务管账户的主机要把操作员账户加进本地组。已登记在 dev/10。
- 未签名：签名与安装验签在第六批。

# 第六批：发行签名与安装验签

关联：SC-03、ID-02、CL-01、OPS-01、L216、L341；T02（发布清单部分）、T11（签名与安装部分）；ADR 0027。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 发行元数据：发布根 `root.json` 与发行清单 `release.json`；角色分离、各自阈值、版本、到期；按收到的原始字节验签，解析拒绝重复键、未知字段与尾随内容 | `internal/release`（`meta.go`） |
| OpenSSH 签名格式（命名空间 `qiao-release`），只用标准库；可用系统的 `ssh-keygen -Y verify` 独立核对 | `internal/release`（`sshsig.go`） |
| 根链逐版前进、清单核对（序号、最低安全版本、本机高水位）、发行目录读取、包边读边核对地复制进暂存目录、受限解包、按组件安装与原子切换、本机信任文件 | `internal/release`（`dir.go`、`install.go`） |
| 发布者工具：`init`、`sign`、`rotate-root`、`fingerprint`；发布根密钥用新用途 `release-root`，与发布密钥、网络信任根、策略密钥都分开 | `qiao-admin release`（`cmd/qiao-admin/release.go`）、`internal/core`（`PurposeReleaseRoot`） |
| 安装方：`qiao-install verify 发行目录`、`qiao-install install --component 组件 发行目录` | `cmd/qiao-install/release.go` |
| 实验脚本 | `test/integration/m3a/release_lab.sh` |
| 决定与参数 | [ADR 0027](../../adr/0027-发行元数据与安装验签.md)；dev/10“发行签名与安装”；dev/06“M3-A 落点（第 6 批）” |

没有新增依赖，控制接口与本机接口都没有改动。

## 2. 与计划不同的地方

- **按组件分目录安装**：计划写的是装到 `/opt/qiao/releases/<版本>/`。一台主机可能装几个组件（网关主机上也放签名器），三个组件的程序与单元互不相同，共用一个 `current` 会互相覆盖。改为 `/opt/qiao/<组件>/releases/<版本>`，每个组件一个 `current`。
- **`install` 不兼做 `gateway`/`client`**：计划写“`install` 与 `gateway`/`client` 从包安装”。`qiao-install gateway`、`client` 是入网向导，不装程序；程序由 `install` 从核对过的包装上，再运行向导。两步分开，向导就不必知道发行目录。
- **发现并修了一个产品缺陷**：实验第一次运行时 `qiao-install version` 退出码是 1。只有 qiao-install 有这个问题（它的退出码初值是“失败”，`version` 分支没有改写），其余程序都是 0。已改，并入本批提交。
- **实验方法的两处修正**（不是产品缺陷）：
  - 核对“安装根没有任何变化”的快照函数在安装根还不存在时进错了目录，在 `set -e` 下中断了脚本；
  - 被拒的安装会留下安装器的锁目录，快照里因此多出安装根自身这一项，五种拒装都被误报“安装根有变化”。安装器的拒绝理由五种都对。

  改为：安装根不存在时摘要为空内容；比较时不计安装根自身与 `var`（锁所在），另把本机信任文件计入。

## 3. 已运行验证

### 单元测试

- `internal/release`：
  - `TestSSHKeygenVerifies`：双向核对，本包签出的 `ssh-keygen` 认，`ssh-keygen` 签出的本包认；
  - `TestSignatureRejects`、`TestOtherNamespaceRejected`；
  - `TestRootChecks`：阈值为 0 或超过密钥数、同一把密钥兼任两个角色、角色引用未登记的密钥、指纹与公钥不符、类型、版本；未知字段、重复键、尾随内容；
  - `TestTrustAndAdvance`：逐版前进、不能跳版、新根须满足新旧两版阈值；
  - `TestVerifyManifest`：内容被改、根密钥签的清单、他人的发布密钥、清单过期、根过期、序号回退、同序号不同原文、低于清单的最低安全版本；合法回退（序号更高、载荷更旧）能过，但低于本机记下的最低安全版本时被拒；
  - `TestCompareVersions`、`TestOpenAndStage`；
  - `TestInstall`：安装（替换手工装的旧程序并列出）、重装沿用、保存的根被换了内容时拒绝、同版本不同内容拒装且 current 不变、新版本切换 current 并保留旧目录、清单里没有的组件或平台被拒；
  - `TestInstallRejectsBadTar`：符号链接、硬链接、越出包目录、别的顶层目录、绝对路径、`..`、空路径段、setuid、可写权限、重复条目、设备、没有程序，各自拒装且不留下解开的文件；
  - `TestFirstTrustNeedsVersion1`。
- `cmd/qiao-admin`：`TestReleaseInitSignRotate`、`TestReleaseRotateNeedsOldRoot`。
- 主树上 `make lint`、相关包的测试、`make docs-check` 通过。

### 实验（不需要网络命名空间）

发布者与各台“主机”都是临时目录，安装用 `--root` 装进各自的安装根。在临时克隆里对本批提交做发行构建，版本 `v1.0.0-rc.1`。跑了两遍：第一遍输出到开发容器的临时目录，第二遍输出到 [lab/](lab/)，两遍都是 35 项全部通过。

| 步 | 核对 | 结果 |
|---|---|---|
| 0 | 发布者 `init`、`sign`，签出序号 1、2 两份清单 | 通过 |
| 1 | 首次安装前只用 `sha256sum`、`ssh-keygen`、`python3` 核对：根指纹、`allowed_signers` 与根里的发布密钥一致、清单签名、客户端包摘要；从核对过的包里取出 `qiao-install`；`ssh-keygen` 拒绝改过的清单 | 通过 |
| 2 | 三个组件装进同一个安装根；经 `/usr/local/bin` 运行的程序报出发行版本；重装沿用；`verify` 逐个打勾；序号 2 的清单装上后本机高水位前进 | 通过 |
| 3 | 装不上，且安装根没有任何变化：篡改包内一个字节（首次与已装两种）、替换清单而签名不变、过期清单、他人发布根签的包（首次与已装两种）、已装主机给出他人的发布根指纹、低于本机高水位、缺少清单列出的包；被拒的首次安装没有留下程序、单元或解开的文件 | 通过；每项的拒绝理由在 `release_lab.txt` |
| 4 | 根轮换（根密钥与发布密钥都换）：已装主机逐版接受；之后第 1 版根时期的发布密钥签的清单被拒；新主机从第 1 版根起步逐版走到第 2 版 | 通过 |
| 5 | 解锁秘密不在任何输出里；发布密钥文件 0600；发行目录里没有密钥文件 | 通过 |

证据文件：[release_lab.txt](lab/release_lab.txt)、签出的清单与根（[release.json](lab/release.json)、[root-1.json](lab/root-1.json)、[root-2.json](lab/root-2.json)、[release-rotated.json](lab/release-rotated.json)）、[ssh-keygen-verify.txt](lab/ssh-keygen-verify.txt)、[install-client.txt](lab/install-client.txt)、[verify.txt](lab/verify.txt)。

## 4. 已从源码核实

- 安装方默认拒绝，任一步失败即停：根链、清单签名与到期、序号与高水位、最低安全版本、包摘要、解包、安装，前一步不过不进下一步；本机信任与高水位在安装都成功后才写（ADR 0027 第 6 节）。
- 签名只认本机信任的根里列出的密钥，不认文件里自带的公钥；验签对象是收到的原始字节，不重新序列化。
- 发布者 `sign` 先按 `SHA256SUMS` 重算构建输出的摘要、核对包名里的版本与 `BUILD-INFO.json`，写出前按安装方的规则自验；序号只增，最低安全版本不能调低。
- 网关不分发发行包，网关的代码里没有发行相关的接口。T02 里“失陷网关提交替换的发布清单”，在本产品里就是分发途径不可信：包目录经谁转交都一样，第 3 步的替换清单、他人签名、低于高水位三项覆盖了它。

## 5. 限度与尚待验证

- **独立评审**：自写的更新验证组件（`internal/release`）必须经独立评审。“安装与更新链”在 dev/08 第 6 节的评审范围内，结论：未执行。
- **冻结窗口**：离线分发没有在线时间戳角色，冻结攻击的窗口最长是清单有效期（默认 365 天）；本机时钟被调回时，过期的清单可能被接受。
- **阈值大于 1 时的独立核对**：`ssh-keygen -Y verify` 只核对签名文件里的第一个签名块，只能确认其中一把；阈值由 `qiao-install` 核对。
- **升级、自检、回退与退网**在第七批；本批的 `install` 只做首次安装与同组件换版本时的切换，不停启服务。
- **真机**：真实主机上从下载介质首次安装、内部镜像、arm64 包的安装与运行，归真机验收。

# 第七批：升级、回退、退网与开机保护

需求：规格“升级/故障回退”一行（L341）、“退网”一行（L343）、CL-06、L140、L152、OPS-01；用例 T13。决定写在 [ADR 0028](../../adr/0028-升级回退退网与开机保护.md)。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 升级：核对 → 解开 → 自检 → 停服务、快照、升级日志 → 切换、启用新增单元 → 启动 → 健康检查 → 高水位前进 | `qiao-install upgrade`（`cmd/qiao-install/upgrade.go`）、`internal/release`（`upgrade.go`） |
| 回退与中断恢复：先在当前状态上起升级前的版本，起不来才换回快照；被打断后新版本健康就继续完成 | 同上（`rollback`、`recoverPending`） |
| 健康检查：qiaod 本机接口报出的版本；网关主进程的程序文件与控制接口；签名器连续运行 | 同上（`health`）、`internal/hostnet`（`Services.MainExe`） |
| 端点上报运行版本，网关记下，网站设备页显示 | `internal/control`、`internal/gateway/sync`（`RecordVersion`）、`web/templates/devices.html` |
| 开机保护：`guard.nft` 与 `qiao-guard.service` | `internal/hostnet`（`PersistGuard`）、`deploy/systemd/qiao-guard.service` |
| 退网：停 qiaod → 签名的退网申请 → 等签名的撤销状态 → 撤保护、擦除密钥与快照；离线卸载 | `qiao-install leave`（`cmd/qiao-install/leave.go`）、`internal/keystore`（`Erase`）、`/v1/leave`、`/v1/admin/devices/leaves`、`qiao-admin pending` |
| 卸载：只删程序与本产品装的单元；状态还在时留下开机保护单元 | `qiao-install uninstall`、`internal/release`（`uninstall.go`） |
| 维护页与备份读回核验 | `internal/gateway/web`（`/maintenance`）、`qiao-gateway backup` |
| 实验脚本 | `test/integration/m3a/upgrade_lab.sh` |
| 决定与参数 | ADR 0028；dev/10“升级、回退、退网”；dev/06“M3-A 落点（第 7 批）”；OpenAPI `v1.yaml`、`local-v1.yaml` |

## 2. 与计划不同的地方

- **退网顺序**：计划写的是“发送退网请求 → 停服务、撤保护、删密钥”，即只通知网关就清理。CL-06 原文是“退网先撤销，再删除本机密钥和服务”，L343 是“服务端永久撤销 → 确认或等待租约到期 → 客户端清理”。改为：
  1. 停 qiaod，出站保护留着；
  2. 通知网关；
  3. 等本机已验签的状态显示本机已被撤销，再撤保护、擦除密钥。

  没等到撤销时密钥保留，退出码 3。连不上网关或加 `--no-wait` 时照样清理，并写明“待远端撤销”，这是 CL-06 的“离线卸载”。
- **回退不总是换回快照（T13）**：最初的实现是回退一律换回快照。核对 T13 原文“升级中断后恢复并重放老策略 → 无版本回退，无丢失本地拒绝”后发现，换回快照会把新版本运行期间本机的拒绝与收到的更新状态一起丢掉，安装器被杀之后这段时间可以很长。改为：
  - 被打断后，新版本在运行且健康就继续完成；
  - 回退时先在当前状态上起升级前的版本，起不来才换回快照，并说明丢了什么。
- **健康检查**：计划写的是 `qiaoctl status` 与网关 `/readyz`。
  - 客户端用本机接口报出的版本（`qiaoctl status` 读的是状态文件，不经过正在运行的 qiaod）。
  - 网关看单元主进程的程序文件是否在新版本目录里，再确认控制接口能答。`/v1/health` 不认证，按 M1-A 的约定不报版本：本批一度在它上面加了版本，提交前已撤回。
- **旧版本的来源**：旧版本 v0.9.0 取第 4C 批之后的提交 43bac46，在临时克隆里配上本批的发行构建脚本（克隆里的这个提交每次运行都不同，见 `upgrade_lab.txt` 第 0 步），客户端单元表去掉 `qiao-guard.service`（那时还没有它）。旧版本的 `qiao-install` 还没有 `install` 子命令，四台主机的首次安装用候选版的 `qiao-install`，从序号 1 的清单装 v0.9.0。

### 本批发现并修好的产品缺陷

| 缺陷 | 修正 |
|---|---|
| 中断恢复后紧接着再升级，两份快照落在同一秒里重名 | 快照名带纳秒 |
| 设备页加了版本一列后，400px 宽出现页面级横向滚动 | 版本写进在线状态下面的小字，不另占一列 |
| 本机信任目录（第六批定为 0700、`trust.json` 0600）：网关以 `qiao-gateway` 账户运行，维护页读不到发布根指纹与已装清单 | 目录 0755、`trust.json` 0644（不含秘密）；锁不加在 0755 的目录上（别的账户能占住），移到 0700 的 `.lock` |
| 自检不过时留下了刚解开的目录，同一版本的正确的包（另一个平台的）因内容不同装不上 | 删掉这次才解开的目录 |
| 端点回退到早于版本上报的程序后，设备页仍显示它之前报过的版本 | 没报的记为未上报，每次同步都更新 |
| 升级时新版本新增的单元（`qiao-guard.service`）没有设为开机启动 | 设为开机启动，回退时取消 |
| 卸载只认当前版本的单元，“升级后又回退”留下的新单元删不掉 | 比对所有已解开版本 |
| 维护页的说明提到“程序版本一列”，与设备页不符 | 改写 |
| 退网留下了升级快照，里面有加密保存的密钥 | 退网一并擦除 |
| 退网与升级可以同时进行 | 退网也锁安装器；有未完成的升级时拒绝 |
| 退网先删密钥、后等撤销，与 CL-06 的顺序相反 | 见上 |
| 回退一律换回快照，丢失本地拒绝、证明序号倒退（T13） | 见上 |

另有一处开发过程中的失误：一个中途提交误带了在仓库根目录直接 `go build` 留下的 32 MB 程序，合入前已删掉，并在 `.gitignore` 里忽略这几个程序名。

### 实验方法的修正（不是产品缺陷）

- systemctl 桩最初把别的组件的状态目录也映射到本机目录：签发端的桩看到网关的 `gateway.json`，签名器单元的“不在网关主机上”条件不成立，签名器没有启动。改为只映射本机组件的目录。
- 等证明的函数在 `qiaoctl` 失败时把空串当成“有证明”。
- 读版本最初用 `qiaoctl status`：它读状态文件，没有运行中的版本。改用 `qiaoctl peers --json`。
- 网关健康最初用 curl 访问控制接口。控制接口只用混合后量子密钥交换（ADR 0023），容器里的 curl（OpenSSL 3.0.13）不支持，所以连不上。改为经 `qiao-admin` 调用控制接口，并核对网站报出的版本。
- 一次运行时改了正在执行的脚本，bash 边读边执行，读到错位处报语法错误。之后实验都从冻结的克隆里运行。
- 证明序号只在中央状态有变化时前进，中断期间只等不发布时等不到。改为中断期间由管理员发布一版新策略：在默认的“都可以申请”之外加一条具体规则，不收紧任何访问。
- 被 SIGKILL 的进程在容器里成为僵尸（容器的 1 号进程不回收），桩用 `kill -0` 判断时仍当它在运行。中断恢复因此按“新版本在运行”去等健康检查，等满 60 秒，A→B 的 SSH 长会话按保活规则断开。systemd 能看到主进程已退出，所以桩改为把状态 Z 的进程当作已退出。
- SSH 停顿最初只统计落在每段时间窗里的输出间隔，跨过段边界的停顿被截掉。B 回退起旧版本后紧接着正常升级，两次重启的停顿连在一起（7.1 秒），却记成“B 期间 -1 毫秒”。改为凡与该段重叠的间隔都算；每段开始前先等 SSH 输出恢复流动，上一段的停顿不延续到下一段。
- 重放旧状态的检查最初只认状态校验（`freshness`）的拒收原因。端点在那之前先按策略版本拒收（“网关给出的策略版本低于本机已接受的版本”），两种都是拒收回退，改为都认。

## 3. 已运行验证

### 单元测试

- `internal/release`：
  - `TestSnapshotRestore`：快照目录 0700、套接字不进快照；新版本迁移了库、加了文件之后换回，库、链接、权限复原，新加的文件消失，换下来的目录删掉；只留最近几份，别的组件的快照不动；同一秒里的两份快照不重名；
  - `TestJournal`：升级日志只给本组件读，阶段不对的日志拒绝，完成后删除；
  - `TestActivateAndDescribe`：解开不切换 current、程序不变，切换后才变；
  - `TestUninstall`：只删本组件的程序链接、与包里相同的单元和程序目录，改过的与要求留下的单元留下，别的组件、状态与本机信任不动；
  - `TestTrustDirModes`：本机信任 0755、`trust.json` 0644，锁目录与快照 0700；早先建成 0700 的信任目录被放宽，锁目录不受影响。
- `cmd/qiao-install`：
  - `TestUpgradeAndRollback`，用假 systemctl 按版本与状态决定起不起得来：
    1. 正常升级；
    2. 自检不过，不停服务、不切换；
    3. 健康检查不过且新版本迁移了库：旧版本在当前状态上起不来，换回快照再起；
    4. 健康检查不过、新版本没迁移库但运行期间本机加了一条拒绝：旧版本在当前状态上起来，不换回快照，拒绝保留；
    5. 切换后被打断、新版本没在运行且库已迁移：再运行先回退并换回快照，之后照常升级；
    6. 切换后被打断、新版本在运行且健康：继续完成，不停服务、状态目录不动，再运行同一个发行目录时高水位前进；
    7. 新版本多一个单元：升级时设为开机启动，回退时取消，已有的单元不重复设。
  - `TestEraseState`、`TestEraseSnapshots`：擦除后删除，遇到冒充密钥文件的符号链接就停下；只擦本组件的快照。
  - `TestWriteLeaveNote`：四种情形（确认撤销、没通知到网关、`--no-wait`、通知了但没等到撤销）的说明文字，确认撤销时不写“待远端撤销”。
  - `TestUninstallCommand`：客户端状态还在时留下开机保护单元，不停不禁用；状态不在时一起删；有未完成的升级时拒绝，什么都不删。
- `internal/gateway/sync`：`TestLeaveAndVersion`（版本只收合规写法、只记在册设备；退网申请须本设备签署、动作是 `device.leave`；撤销后不再列出，被撤销的设备不能再申请）、`TestBackupRecord`。
- `internal/gateway/web`：`TestDevicesVersionAndLeave`、`TestMaintenancePage`（三种角色可看、不执行升级、读不出信任或核验没通过时如实写出）。
- `internal/hostnet`：`TestPersistGuard`（与 `ApplyGuard` 同一份规则，0644，内容不变不重写，不合规的配置不写）。
- `internal/keystore`：`TestErase`（不跟随符号链接、不碰目录）。
- `cmd/qiao-gateway`：`TestVerifyBackup`（解密、库完整性、状态序号三项任一不对都报出）。
- 门禁：`gofmt`、`make all`（含托盘测试）、`make race`、`make docs-check`、`make upstream-check` 通过。

### 实验网（netns，五台主机中的 G、S、A、B 四台）

`test/integration/m3a/upgrade_lab.sh`。旧版本 v0.9.0、候选版 v1.0.0-rc.1 都按 `scripts/release/build.sh` 构建，由实验里的发布者签名，四台主机用 `qiao-install` 从签名包安装进各自的安装根。容器里没有 systemd，服务由一个按单元文件起停程序的 systemctl 桩管理（见第 5 节）。跑了两遍。第一遍从冻结的克隆运行，用预先构建的两个版本，输出到开发容器的临时目录。第二遍从主线提交 ece32b5 运行，现场构建两个版本，输出到 [lab/](lab/)。两遍都是 66 项全部通过。调试中的各次运行与失败原因见第 2 节“实验方法的修正”。

| 步 | 核对 | 结果 |
|---|---|---|
| 0 | 旧版本 v0.9.0 与候选版 rc.1 都用发行构建脚本构建；发布者签出三份清单：序号 1 v0.9.0、序号 2 rc.1、序号 3 v0.9.0（合法回退）；升级用的 `qiao-install` 从核对过的候选版包里取出 | 通过 |
| 1 | 四台主机从序号 1 的清单装上 v0.9.0；服务经桩按单元文件启动；A、B 入网并拿到证明；三条授权；A→B 的 SSH 长会话在输出 | 通过 |
| 2 G | 新网关起来后安装器被 SIGKILL；新网关还在时发布新策略，A、B 收到（序号 1 → 2）；签名器停下，新网关也被 SIGKILL，库已迁到第 13 版。再运行：升级前的网关在第 13 版的库上起不来，才换回快照（第 11 版），之后升级成功。换回快照的网关给出中断前的旧状态，A、B 都拒收，仍是序号 2、策略第 3 版；签名器起来后照常同步 | 通过 |
| 2 S | 签名器升级，连续运行 3 秒算健康 | 通过 |
| 2 A | 给另一个平台的包：自检不过，不停服务、不切换、不留解开的目录。新 qiaod 起来后安装器被 SIGKILL：新 qiaod 照常运行，新增的 `qiao-guard.service` 已设为开机启动；中断期间 A 在本机撤回一条授权，管理员发布新策略（序号 2 → 3）。再运行：新版本健康，继续完成，不停服务、不回退、状态目录不动；本地拒绝仍在，序号与策略版本不倒退 | 通过 |
| 2 B | 同样被杀；中断期间 B 在本机撤回一条授权，又发布一版策略（序号 3 → 4），然后新 qiaod 被 SIGKILL。再运行：回到 v0.9.0，旧 qiaod 在当前状态上正常，不换回快照；本地拒绝仍在，序号与策略版本不倒退。之后 B 正常升级 | 通过 |
| 2 | SSH 长会话经过整个滚动升级仍在 | 通过 |
| 3 | 设备页显示 A、B 上报的版本；本机接口报出运行中的版本；`guard.nft` 经 `nft -c` 核对；qiaod 停着时保护表仍在；清掉规则集后，`qiao-guard.service` 在 qiaod 起来之前装回保护 | 通过 |
| 4 | 序号 1 的清单（本机高水位 2）被拒，不停服务 | 通过 |
| 5 | B 按序号 3 的清单合法回到 v0.9.0，设备页改为“程序版本未上报”，新旧混跑的 SSH 照常。G 回 v0.9.0：旧网关拒绝第 13 版的库，健康检查不过，自动回到 rc.1；rc.1 在当前库上正常，不换回快照，本机高水位不前进；网关照常服务 | 通过 |
| 6 | 备份写完即读回核验；维护页显示版本、发布根指纹、已装清单序号与最低安全版本、备份核验结果，没有执行升级的表单 | 通过 |
| 7 | A 退网只等 5 秒：退出码 3，qiaod 已停，保护仍在，密钥保留；网站标出“已申请退网 · 待撤销”，`qiao-admin pending` 列出。A 再次退网并等待，管理员撤销：A 收到签名的撤销状态之后才撤保护、擦除密钥与快照，退出码 0；B 的设备列表里不再有 A；A 的旧状态副本得知自己已被撤销，连不上 B；卸载后留下本机信任与退网说明 | 通过 |
| 8 | B 先卸载程序：状态还在，留下 `qiao-guard.service` 并提示。再离线退网：退出码 3，照样擦除，输出与说明文件都写明待远端撤销的命令 | 通过 |
| 9 | 输出与日志里没有解锁秘密，也没有私钥；快照目录 0700，保留 3 份 | 通过 |

SSH 长会话（A→B，经隧道，保活每 2 秒一次、15 次无应答即断）在 A 一侧的最长输出间隔：

| 段 | 时长 | 最长间隔 |
|---|---|---|
| G（被杀、换回快照、重放旧状态、再升级） | 42.6 秒 | 113 毫秒 |
| S | 4.7 秒 | 108 毫秒 |
| A（自检不过、被杀、继续完成） | 11.1 秒 | 2947 毫秒 |
| B 中断（被杀、回到旧版本） | 12.1 秒 | 2672 毫秒 |
| B（正常升级） | 3.3 秒 | 2285 毫秒 |

间隔按 A 收到输出的时刻算，与某段有重叠的间隔都记在该段；每段开始前先等输出恢复。网关与签名器升级时，已建的隧道照常。端点那几段的停顿与桩记下的 qiaod 停、起时刻对得上；比重启本身长出的部分推测是 TCP 重传退避，没有单独测。真机上的中断时长归真机验收。

证据文件：[upgrade_lab.txt](lab/upgrade_lab.txt)；
- 中断与恢复：[upgrade-gateway-killed.txt](lab/upgrade-gateway-killed.txt)、[upgrade-gateway-recover.txt](lab/upgrade-gateway-recover.txt)、[upgrade-client-killed.txt](lab/upgrade-client-killed.txt)、[upgrade-client-continue.txt](lab/upgrade-client-continue.txt)、[upgrade-client-b-killed.txt](lab/upgrade-client-b-killed.txt)、[upgrade-client-b-recover.txt](lab/upgrade-client-b-recover.txt)；
- 其余升级：[upgrade-admin.txt](lab/upgrade-admin.txt)、[upgrade-client-b.txt](lab/upgrade-client-b.txt)、[upgrade-client-wrong-platform.txt](lab/upgrade-client-wrong-platform.txt)、[upgrade-below-highwater.txt](lab/upgrade-below-highwater.txt)、[upgrade-client-rollback.txt](lab/upgrade-client-rollback.txt)（B 的合法回退）、[upgrade-gateway-rollback-refused.txt](lab/upgrade-gateway-rollback-refused.txt)；
- [upgrade-ssh-gaps.txt](lab/upgrade-ssh-gaps.txt)、[upgrade-guard.nft](lab/upgrade-guard.nft)、[upgrade-systemctl-g.txt](lab/upgrade-systemctl-g.txt)（桩记下的网关主机上的调用）；
- 退网与卸载：[leave-wait-timeout.txt](lab/leave-wait-timeout.txt)、[leave-online.txt](lab/leave-online.txt)、[leave-admin-pending.txt](lab/leave-admin-pending.txt)、[leave-offline.txt](lab/leave-offline.txt)、[uninstall-state-kept.txt](lab/uninstall-state-kept.txt)、[uninstall-after-leave.txt](lab/uninstall-after-leave.txt)。

## 4. 已从源码核实

- 升级的每一步失败都停在原地或回到升级前：核对、解开、自检在停服务之前；停服务之后先写快照与升级日志，再切换；健康检查通过之后才写本机信任与高水位，最后删日志（ADR 0028 第 2 节）。
- 回退与中断恢复只用升级日志里记下的版本与单元，不按目录猜；日志只有 root 能读写，阶段或组件不对的日志拒绝。
- 回退时先在当前状态上起升级前的版本，只有起不来才换回快照（T13）；换回时命令写明会丢失哪段时间的变化。
- 出站保护在升级、回退、退网等待撤销期间都不撤：`qiao-install` 不调用 `RemoveGuard`，只有退网确认撤销（或离线卸载）之后调用一次（L140）。开机保护规则由 qiaod 写出，`qiao-guard.service` 在 qiaod 之前装回。
- 退网的撤销确认用的是本机已验签的状态（证明与撤销状态通过 `freshness` 的整组校验后，本机被撤销），不是网关的应答文字。
- 端点上报的版本不签名，只用于显示，不参与任何授权判定；`/v1/health` 不认证，不返回版本。
- 新增的特权操作（停起服务、读主进程的程序文件、写开机保护规则）在 `internal/hostnet`；密钥文件的擦除在 `internal/keystore`。

## 5. 限度与尚待验证

- **真机 systemd**：容器里没有 systemd，`Restart=`、开机启动、`qiao-guard.service` 在 qiaod 之前装回保护的开机顺序，都只在桩上按单元文件模拟，归真机验收（待内网真机验证）。桩把僵尸进程当作已退出，这与 systemd 的行为一致，但仍是模拟。
- **擦除**：在 SSD、写时复制文件系统上，覆盖写不能保证旧数据块被擦掉（ADR 0028 第 7 节）。需要更强保证时用整盘加密。
- **单元文件的默认路径**：`qiao-guard.service` 写死默认状态目录，改过状态目录的部署要自己改单元。
- **相邻版本**：只测了 v0.9.0 ↔ v1.0.0-rc.1。v0.9.0 是第 4C 批之后的开发提交配上本批的打包脚本，不是正式发过的版本。
- **客户端换回快照**：只在升级前的程序用不了当前状态时发生；v0.9.0 与 rc.1 之间不发生（第 2 步 B 的回退核对了）。发生时，快照之后的本地拒绝会丢失，本机的证明高水位也回到快照时的值，命令会写明。T13 的“无丢失本地拒绝、无版本回退”在这条路径上不成立；要避免，客户端状态的迁移须让上一个版本仍能打开，目前没有机制保证（ADR 0028“限度”）。
- **旧程序读错没有版本号的文件**、**试起的等待时长**：见 ADR 0028“限度”。
- **签名器的健康**只按持续运行 3 秒判断。
- **独立评审**：升级、回退与退网属于“安装与更新链”，在 dev/08 第 6 节的外部评审范围内，结论：未执行。
- **滚动升级的业务中断**只在 netns 里测了一条 SSH 会话，真机上的中断时长归真机验收。

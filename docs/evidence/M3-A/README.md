# M3-A：交接记录

M3-A 是首次正式发行前的最后一张卡：发行构建、签名包、升级与退网、出站核查、规模压测、手册与候选包全量回归（[07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)）。本记录按批次追加。

所有结果来自开发容器里的模拟环境（单元测试、netns 实验网、同一台机器上的两次构建）。**没有任何一项是真机结果**；“另一台机器上的独立重建”“arm64 硬件上运行”等归真机验收。

- [第五批：可复现构建、打包、SBOM、许可证](#第五批可复现构建打包sbom许可证)
- [第六批：发行签名与安装验签](#第六批发行签名与安装验签)
- [第七批：升级、回退、退网与开机保护](#第七批升级回退退网与开机保护)
- [第八批：出站核查](#第八批出站核查)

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

# 第八批：出站核查

需求：
- PRIV-01（运行时外连）；
- 规格“直连探测与出站审计”两段（L326～L328）；
- SC-04（运行验收）；
- 发布阻断项 12～14、16；
- 用例 T11（出站部分）与 T32（端点的实际出站与 DNS、选路选项）。

出站清单写在 [dev/15](../../dev/15-出站清单.md)。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 出站清单：每个组件主动连接的目的地、端口、用途与时机；不会出现的出站；依赖的核对；怎样核查 | `docs/dev/15-出站清单.md` |
| 端点只向自有网关请求中继：对端经灯塔应答报来的中继，只留名单里的网关 | `third_party/nebula/qiao_relayallow.go`、`lighthouse.go`（登记在 `third_party/nebula/CHANGES.md` 第 7 节）；`internal/tunnel`（端点配置 `qiao.relay_allow`）；ADR 0010 补充一节 |
| 出站记录：外网桩；按阶段记下每台主机从物理接口发出的、本机发起的包，逐条对照 | `test/integration/lib/egress.sh`、`egress.py` |
| 实验用的桌面通知服务 | `test/integration/lib/notifyd.py` |
| 实验脚本 | `test/integration/m3a/egress_lab.sh`；与第七批共用的装机与服务桩抽到 `test/integration/m3a/hosts.sh` |
| 取页工具的“只查请求、不截图”模式 | `test/integration/lib/shots.js`（输出目录写 `-`） |
| 参数表更正 | dev/10“内部 DNS、时间源、更新镜像、审计目的地”一行 |

## 2. 与计划不同的地方

- **读源码发现一处产品缺陷，已修（阻断项 14）**：
  - 上游里，A 去连 B 时用哪些中继，取决于 B 自己向灯塔报告、再经灯塔应答传给 A 的列表。端点自己报告的中继只有网关，但被攻破的成员可以报别的成员。这样 A 会去和那台设备握手、请它中继，违背规格“直连失败时只向经可信配置登记的自有网关发起中继请求”。
  - 现在端点配置加了 `qiao.relay_allow`，名单里只有自己的网关。灯塔应答写进 `RemoteList` 之前先过滤。
  - 只加检查，受保护文件不动，`make upstream-check` 通过。
  - 实验网里没有被攻破的成员，这一项靠单元测试 `TestQiaoRelayAllow` 证明：去掉过滤那一行，测试失败。
- **计划写“IPv6 照样记录”**：本容器的内核没有 IPv6（`/proc/sys/net/ipv6` 不存在），只记了 IPv4。IPv6 出站归真机。
- **计划写“时间源、更新镜像、审计目的地”属于可配置的出站目的**：核对源码后确认，产品没有这三项配置，也不联系它们。dev/10 原来那一行写成“可选、配置的进入出站清单”，与实情不符，已改。
- **进程与 DNS**：每台主机是一个网络命名空间，记录按主机分。同一主机上不同进程的外连，按阶段与目的对应到组件，没有逐包记进程号。实验里没有一处 DNS 查询（所有地址都写成 IP），所以“DNS 记录”这一项是“没有”，不是“记了且对上”。

## 3. 已运行验证

### 单元测试

- `third_party/nebula`：`TestQiaoRelayAllow`。
  - 灯塔应答里有名单外的中继：有名单时不进 `RemoteList`，没有名单时与上游相同。
  - 名单里写错的项丢掉；去掉配置键后恢复上游行为。
  - 去掉 `handleHostQueryReply` 里那一行过滤，本测试失败（已手工核对）。
- `internal/tunnel`：`TestRenderIsFixedAndMinimal` 加两项：端点配置有 `"relay_allow":["10.77.0.1"]`，网关配置没有。

### 实验网（netns）

`m3a/egress_lab.sh` 的全部检查通过（[egress/egress_lab.txt](egress/egress_lab.txt)）。装法与第七批相同：五台主机都从签名的发行包装上，服务经 systemctl 桩起停。

**记录方法**

- 外网桩是同一网桥上的 192.0.2.254，五台主机的默认路由与 DNS 都指向它。
- 代理环境变量（`HTTPS_PROXY`、`ALL_PROXY` 等）也指向它。哪个组件试图访问公网、做 DNS 解析，或按环境变量走代理，包都会真的发出并被记下。
- 每台主机在 `postrouting` 末尾按“本机发起的方向”记下离开物理接口的包。所在位置排在出站保护之后，所以记下的都是真正发出去的。
- 对照段（不参与判定）里，A 故意解析一个域名、访问 203.0.113.9。A 的记录与外网桩都记下了，证明记录有效。

**各阶段**

各阶段逐条的外连与用途见 [egress/egress-report.txt](egress/egress-report.txt)，原始集合在 [egress/raw/](egress/raw/)。

| 阶段 | 结果 |
|---|---|
| 安装（五台主机从签名包安装，A 装托盘） | 没有任何外连 |
| 冷启动 | G → S 的 SMTP（试发邮件）；S → G 控制接口 |
| 注册 | A、B、C → G 控制接口与隧道；A 上 `qiao-install client --operator` 建组、把桌面账户加进操作组 |
| 正常运行（60 秒，含 SSH 长会话、`qiaoctl doctor`） | A → B 隧道（已获准对端）；A 往没有授权的 C 发包，60 秒里 A 的物理接口上没有一个发往 C 的包（阻断项 13） |
| 网站加载与登录 | 无头浏览器打开登录页与 7 个管理页面，请求全在本站、页面没有脚本（[egress/web-requests.txt](egress/web-requests.txt)）；邮件验证码、开启动态码、动态码登录；G → S 的 SMTP |
| 托盘通知 | A 上以普通桌面账户起托盘（虚拟显示、会话总线、实验用通知服务）。B 向 A 申请，托盘发出通知：“有待处理的组网事件”（判断不了是否锁屏时的写法，OPS-04）。托盘没有任何外连 |
| 中继与切回 | 切断 A↔B 直连后 7834 毫秒自动经网关中继，恢复后 30770 毫秒自动切回（含 30 秒回切冷却）；只连了自有网关（阻断项 14） |
| 崩溃 | A 的 qiaod 被 SIGKILL 后，A 继续往 B 的组网地址发包：出站保护丢弃了这些包（10 个），物理接口上没有组网段的明文（阻断项 12）。网关被 SIGKILL 后重启，A 照常同步 |
| 升级 | 五台主机升级到 rc.2 |
| 退网与卸载 | C 在线退网（管理员撤销后才清理）、卸载程序 |

**汇总**：每一处外连都对应 dev/15 里已说明的功能，外网桩在判定的各段都没有收到包。另有 ICMP“端口不可达”：内核对来包的差错应答，只出现在接收进程被杀或重启期间——A 的 qiaod 被杀时 A → B，网关被杀或升级重启时 G → A、B、C。它们不是本机发起的连接，报告里单独注明。

**其他检查**

- 网站模板与静态文件里没有站外地址。
- 源码、网站与托盘都没有“强制中继”的选项（T32：同一份配置下自动选路）。
- 证据里没有解锁秘密、SMTP 口令、动态码种子与会话。

### 第七批实验在共用代码抽出后重跑

`m3a/upgrade_lab.sh` 改为引用 `m3a/hosts.sh` 之后，用第七批的旧版本构建与本批的候选版构建重跑了一遍，全部通过（输出没有入库，结果与第七批的证据相同）。

### 门禁

在合并前的工作分支上运行，全部通过：
- `gofmt`；
- `make all`；
- `make race`；
- `make docs-check`；
- `make upstream-check`（32 个受保护文件除登记的回移与原子化补丁外与上游一致）。

## 4. 已从源码核实

- **发起连接的地方**：本仓库里只有以下几处：
  - 控制通路客户端：显式不读代理环境变量，目的固定为引导文件里的网关；
  - 发邮件；
  - 经隧道接口的 TCP；
  - 本机套接字；
  - `qiao-install` 检查网关是否已停时连本机的监听地址。
- **第三方依赖**：发行构建（`CGO_ENABLED=0`）链接 86 个第三方包，逐个查了出站调用与写死的地址：
  - 没有一个调用 `net.Dial*`、`net.Lookup*`、`net/http`、`net/smtp`；
  - 出现的三处网址都是字符串，不会被访问。
- **提取的 Nebula**：只在配置里出现主机名时调用系统解析器。统计上报、SSH 调试口、DNS 服务已按 ADR 0009 裁掉（`third_party/nebula/DROPPED.txt`）。
- **网站**：响应头 `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self' data:; …`，浏览器不会加载任何站外资源。
- **中继**：端点的中继只有网关两层保证：
  - 本机报告的中继（`relay.relays`）只有网关；
  - 去连别人时用的中继经 `qiao.relay_allow` 过滤，同样只有网关。

  网关是唯一 `am_relay: true` 的节点。

## 5. 限度与尚待验证

- **IPv6 出站**：本容器的内核没有 IPv6，未执行，归真机。
- **主机名与内部 DNS**：实验里所有地址都写成 IP，没有 DNS 查询。网关地址、SMTP 地址写成主机名时的查询归真机。
- **真实桌面**：通知服务是实验用的替身，真实桌面环境自带的通知服务、托盘图标，以及桌面环境自己的网络行为，都归真机。
- **真实浏览器**：用的是无头 Chromium。真实浏览器的预取、扩展与同步，属于浏览器自己的策略（PRIV-01“其他应用的网络行为由各自策略管理”），只核对了页面本身不引用站外资源。
- **真机 systemd**：服务经桩起停，同第七批。
- **按进程归属**：没有逐包记进程号（见第 2 节）。真机上可以用 `nft` 的 `meta skuid`/`cgroup` 匹配或审计子系统补上。
- **被攻破成员报告假中继**：实验网里没有做，只有单元测试。
- **独立评审**：出站与中继选择属于 dev/08 第 6 节的外部评审范围，结论：未执行。

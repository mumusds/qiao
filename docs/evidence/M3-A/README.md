# M3-A：交接记录

M3-A 是首次正式发行前的最后一张卡：发行构建、签名包、升级与退网、出站核查、规模压测、手册与候选包全量回归（[07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)）。本记录按批次追加。

所有结果来自开发容器里的模拟环境（单元测试、netns 实验网、同一台机器上的两次构建）。**没有任何一项是真机结果**；“另一台机器上的独立重建”“arm64 硬件上运行”等归真机验收。

- [第五批：可复现构建、打包、SBOM、许可证](#第五批可复现构建打包sbom许可证)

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

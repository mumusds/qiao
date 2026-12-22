# qiao

自托管的端到端加密组网：一台公网网关、每台设备一个客户端、一个后台网站。按设备与端口授权，接收端拥有本地最终否决权；业务数据只在通信两端解密，能直连就直连，直连不可达时才经自有网关转发密文。

> **状态：v1.0.0 候选版，尚未发布。** M0～M3-A 的开发已完成，在模拟环境（单元测试与 netns 实验网）验证：当前候选包 v1.0.0-rc.13（在 rc.12 上加了第 16.3 节第 8、12、9 项）上规模实验之外的 32 个实验脚本全部通过（一遍），规模实验在 rc.13 上未执行，见[交接记录](docs/evidence/打磨/README.md)第 20 节。此前的 rc.12（在 rc.11 上加了发布前五项）上规模实验之外的 32 个实验脚本全部通过（一遍）；50 台端点 60 分钟规模实验（具名、通配两遍）通过；24 小时持续运行未执行、留待内网真机，签名服务专用账户待真机验证，两项 udp 上游测试因容器不支持 IPv6 未通过（rc.12 未重跑）。此前的 rc.11（含收紧后的兜底触发条件与第二轮全面审核的修复）上规模实验之外的 32 个实验脚本全部通过（一遍），50 台端点 60 分钟规模实验（具名、通配两遍）通过。此前的 rc.10（加了建中继卡死时重建网关会话的兜底；上游那处死锁本身没有修）上规模实验之外的 32 个实验脚本全部通过（一遍），50 台端点 60 分钟规模实验（具名、通配两遍）通过，24 小时持续运行未执行、留待内网真机；回归没有碰到那处死锁，兜底有效的依据只有注入实验，且对端只通 HTTPS 时兜底会白重建。此前的 rc.9（修了回切探测名额在候选地址为空时被空耗的问题）上 32 个实验脚本两遍都全部通过，60 分钟规模实验两遍通过；用例总账里 T26 据此改回通过，但 rc.8 那次偶发的机制是推断的、没有复现过。此前的 rc.8 上 32 个实验脚本 31 个通过、1 个（site）未通过：未通过的那条核对在 JSON 里搜端口号子串、会被指纹里的数字误中，已改为按字段判定，同一候选包重跑 4 遍通过，但那一次是否误中没有证据；用改后的脚本再跑一遍，site、paths 通过，failover（探测频率，产品行为，偶发）与 adversary（脚本采样时序，已改）各一项未通过——rc.7、rc.8 共三遍整套回归没有一遍全部通过，用例总账里 T26 当时因此改为失败；50 台端点 60 分钟规模实验（具名、通配两遍）在 rc.8 上通过，24 小时持续运行未执行；rc.7 上 31 个通过、paths 一次未通过（重跑 6 遍通过，原因未查明），60 分钟规模实验（具名、通配两遍）通过；rc.6 上 32 个脚本与 60 分钟规模实验（具名、通配两遍）通过，24 小时没有跑完；rc.4 上 32 个脚本与 24 小时运行全部通过，但 rc.4 不含之后打磨轮的改动。内网真机验收与外部评审都还没有做，发布阻断项尚未关闭；第二轮审核修了什么、留给负责人的 12 项见[交接记录](docs/evidence/打磨/README.md)第 16、17 节；其中 5 项已在 rc.11 之后修掉，见第 18、19 节。逐项结论见[用例总账](docs/evidence/用例总账.md)与[发布阻断项台账](docs/evidence/M3-A/阻断项台账.md)。

## 组件

| 二进制 | 作用 |
|---|---|
| `qiao-gateway` | 网关服务端与内嵌后台网站 |
| `qiaod` | 客户端系统服务 |
| `qiaoctl` | 客户端命令行 |
| `qiao-admin` | 可信管理工具（签发、策略签名、状态签名、发布） |
| `qiao-install` | 安装器与预检 |
| `qiao-tray` | 桌面托盘（Python，`desktop/`） |

## 安装发行包

生产部署用签名的离线安装包，不从源码构建：

1. 经独立途径拿到发布根指纹（不能只看下载站上的哈希）。
2. `qiao-install verify --release-root-fingerprint <指纹> <发行目录>` 核对整个目录。
3. `qiao-install install --component qiao-gateway|qiao-client|qiao-admin …` 安装，再按向导完成首次引导与入网。

完整步骤、主机清单、端口、密钥、备份与故障处理见[运维手册 dev/17](docs/dev/17-自托管运维手册.md)；上线前须负责人完成的事项见其第 11 节，部署参数见 [dev/10](docs/dev/10-部署参数与默认值.md)。

### 自建发行包

项目尚未发布，没有可下载的包；上面的安装步骤用的是自己构建、用自己的发布根签名的发行目录。在干净的工作区里（版本号自定）：

```bash
RELEASE_VERSION=v1.0.0-rc.13 make release
```

然后在离线的可信管理端上生成发布根（只做一次）、给 `dist/` 签名、打出要经独立途径交给安装者的指纹。前两条命令要给解锁秘密（`--unlock-file <文件>` 或 `--unlock-local`），发布者目录默认 `/var/lib/qiao/release`，可用 `--dir` 改：

```bash
qiao-admin release init --unlock-file <文件>
```

```bash
qiao-admin release sign --unlock-file <文件> dist/
```

```bash
qiao-admin release fingerprint
```

发布密钥的保管与轮换见[运维手册 dev/17](docs/dev/17-自托管运维手册.md) 第 2、11 节；两套独立重建的核对见[验收手册 dev/16](docs/dev/16-内网真机验收手册.md) 的 T11。

## 快速开始（开发）

需要 Ubuntu 24.04 x86-64、Go（工具链会按 `go.mod` 自动获取 1.27.5）。其余依赖（完整清单见 [dev/04](docs/dev/04-开发环境搭建.md)）：

```bash
sudo apt-get install -y make git gcc python3 iproute2 nftables iputils-ping
```

```bash
make check-env
```

```bash
make all
```

```bash
./bin/qiaoctl --version
```

本地五节点实验网（需 root）：

```bash
sudo make lab-up
```

`lab-up` 只建五个网络命名空间（G、S、A、B、C）和它们之间的底层网络，不启动任何 qiao 进程。各实验脚本自己编译并在其中起网关、签名器与端点，例如首次安装与入网：

```bash
sudo test/integration/m1a/install_lab.sh /tmp/qiao-install-lab
```

全部实验脚本的回归用 `test/integration/regress.sh <输出目录>`，说明见脚本开头与 [test/README.md](test/README.md)。用完 `sudo make lab-down`。

## 文档

从 [docs/README.md](docs/README.md) 开始。验收基线是 [docs/spec](docs/spec/加密组网项目开发需求规格说明书-v1.5.md) 下的 v1.5 规格原文加 [补充与勘误](docs/spec/补充与勘误.md)。

## 许可证

[Apache-2.0](LICENSE)。安全问题报告方式见 [SECURITY.md](SECURITY.md)。

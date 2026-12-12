# qiao

自托管的端到端加密组网：一台公网网关、每台设备一个客户端、一个后台网站。按设备与端口授权，接收端拥有本地最终否决权；业务数据只在通信两端解密，能直连就直连，直连不可达时才经自有网关转发密文。

> **状态：v1.0.0 候选版，尚未发布。** M0～M3-A 的开发已完成，在模拟环境（单元测试与 netns 实验网）验证：最终候选包 v1.0.0-rc.5 上 32 个实验脚本全部跑过并通过，其中两个是重跑后通过（一个是环境原因，一个原因没有查实，见 M3-A 交接记录第十九批）；24 小时持续运行还没有结论。内网真机验收与外部评审都还没有做，发布阻断项尚未关闭；逐项结论见[用例总账](docs/evidence/用例总账.md)与[发布阻断项台账](docs/evidence/M3-A/阻断项台账.md)。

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

## 快速开始（开发）

需要 Ubuntu 24.04 x86-64、Go（工具链会按 `go.mod` 自动获取 1.27.5）、make。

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

## 文档

从 [docs/README.md](docs/README.md) 开始。验收基线是 [docs/spec](docs/spec/加密组网项目开发需求规格说明书-v1.5.md) 下的 v1.5 规格原文加 [补充与勘误](docs/spec/补充与勘误.md)。

## 许可证

[Apache-2.0](LICENSE)。安全问题报告方式见 [SECURITY.md](SECURITY.md)。

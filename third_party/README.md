# third_party

存放从上游**提取**（而非以 Go module 方式依赖）的源码，以及逐组件许可证文本。

每个子目录必须附带：上游仓库、标签与完整提交号、原文件路径、许可证与版权声明、修改记录。登记表见 [docs/upstream/README.md](../docs/upstream/README.md)。`nebula/`：Nebula v1.12.0 的裁剪提取，按 [ADR 0009](../docs/adr/0009-裁剪提取Nebula而非整体嵌入.md)。来源、删除清单、补丁与校验方法见 [`nebula/CHANGES.md`](nebula/CHANGES.md)。

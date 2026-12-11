// Package desktop 把托盘源码（Python，见 ADR 0006）带进 qiao-install，安装时不需要另外分发文件。
package desktop

import "embed"

// Files 是托盘运行要用的文件。逐类列出而不是整个目录，只收仓库里跟踪的源码与资源：
// 工作区里的解释器缓存、测试与编辑器临时文件不会进入发行构建，构建结果只由提交决定（SC-02）。
//
//go:embed qiao_tray/*.py qiao_tray/style.css qiao_tray/icons/*.svg
var Files embed.FS

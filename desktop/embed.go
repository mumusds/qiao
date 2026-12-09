// Package desktop 把托盘源码（Python，见 ADR 0006）带进 qiao-install，安装时不需要另外分发文件。
package desktop

import "embed"

// Files 是 qiao_tray 目录。安装时跳过 tests 与解释器缓存。
//
//go:embed all:qiao_tray
var Files embed.FS

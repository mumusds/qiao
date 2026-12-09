// Package webassets 内嵌后台网站的模板与静态资源。全部随二进制本地提供：
// 不引用公共 CDN、第三方字体、分析脚本或任何站外地址（规格 5.3、PRIV-01）。
package webassets

import "embed"

// FS 含 templates/ 与 static/。
//
//go:embed templates/*.html static/*
var FS embed.FS

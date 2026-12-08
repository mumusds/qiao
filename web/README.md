# web

后台网站的服务端模板（`templates/`）与静态资源（`static/`），由 `internal/gateway/web` 通过 `embed` 打入 `qiao-gateway`。

硬性约束（规格 5.3、PRIV-01）：不得引用公共 CDN、第三方字体、分析脚本或外部认证；所有资源本地提供。

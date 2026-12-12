# deploy

- `systemd/qiaod.service`、`systemd/qiao-gateway.service`：服务单元模板（M1-A）。路径按默认状态目录写，改了 `--dir` 要同步改。开发容器没有 systemd，这两个单元**尚待内网真机验证**。用户级 `qiao-tray.service` 在 M1-D 加入。
- `systemd/qiao-guard.service`：开机时的出站保护（L140，ADR 0028）。oneshot，在网络上线之前用 `nft -f` 装入 `qiaod` 写在状态目录里的 `guard.nft`；还没入网或已退网（没有这个文件）时什么都不做。停止它不撤保护，只有 `qiao-install leave` 撤。路径按默认状态目录 `/var/lib/qiao/client` 写；状态目录在别处时用 `qiao-install install --state-dir` 生成覆盖文件（ADR 0028“限度”）。开机顺序**尚待内网真机验证**。
- `nftables/`：出站保护规则由 `qiaod` 通过 `internal/hostnet` 装入并读回核验，不依赖静态模板；同一份规则由 `qiaod` 写成 `guard.nft`，重启后 `qiaod` 启动之前由上面的 `qiao-guard.service` 装入（规格 5.2：保护规则的寿命必须独立于守护进程）。

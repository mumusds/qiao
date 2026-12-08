# deploy

- `systemd/qiaod.service`、`systemd/qiao-gateway.service`：服务单元模板（M1-A）。路径按默认状态目录写，改了 `--dir` 要同步改。开发容器没有 systemd，这两个单元**尚待内网真机验证**。用户级 `qiao-tray.service` 在 M1-D 加入。
- `nftables/`：出站保护规则由 `qiaod` 通过 `internal/hostnet` 装入并读回核验，不依赖静态模板；系统重启后在 `qiaod` 启动前的保护由开机加载的规则文件承担，该文件的生成与加载顺序在 M1-C 定稿（规格 5.2：保护规则的寿命必须独立于守护进程）。

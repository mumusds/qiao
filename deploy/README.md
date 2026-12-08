# deploy

- `systemd/`：`qiaod.service`、`qiao-gateway.service`、用户级 `qiao-tray.service` 单元（M1-A 加入）。
- `nftables/`：主机出站保护与入站约束的规则模板（M0-C 验证后加入）。保护规则的寿命必须独立于守护进程（规格 5.2）。

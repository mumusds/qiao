# M1-D 网站与本机操作：交接记录

任务卡见 [07-里程碑与任务卡](../../dev/07-里程碑与任务卡.md)。分四步提交：① 本机受限接口与 `qiaoctl`；② 邮件与网站登录；③ 网站页面、策略草稿、成员目录；④ 托盘、安装器的界面选择、命令行排版、文档。中间按负责人要求先做了全套界面设计（设计画布，9 张画板），网站随后按设计换肤。

所有结果来自开发容器里的模拟环境（单元测试与 netns 实验网）。**没有任何一项是真机结果**；真机项单列在第 5 节。

## 1. 交付物

| 内容 | 位置 |
|---|---|
| 本机受限接口：Unix 套接字、内核凭据、读取 / 操作两级权限（ADR 0012） | `internal/ipc`、`api/openapi/local-v1.yaml`、`cmd/qiaod` |
| `qiaoctl`：两栏、卡片、申请 / 编辑 / 取消、批准（修订与摘要）/ 拒绝 / 撤回、事先批准文件、连接检查、事件、对外暴露诊断 | `cmd/qiaoctl`、`internal/doctor` |
| 设备显示名：签发密钥签署的独立对象（ADR 0013） | `internal/core/objects.go`、`internal/admin`、`internal/endpoint/world.go` |
| 邮件：SMTP 投递、故障分类、试发确认后才启用网站登录、持久队列 | `internal/gateway/mail`、`qiao-gateway smtp-set / smtp-test / mail-status` |
| 网站登录：邮箱验证码、可选 TOTP、恢复码、独立恢复凭据、会话、三种角色 | `internal/gateway/auth`、`internal/gateway/web` |
| 网站页面：总览、设备、访问策略（三态）、审计、账号管理、账号安全；策略草稿（只是意图，签署在 `qiao-admin`） | `web/templates`、`web/static/app.css`、`internal/gateway/web/pages.go`、`qiao-admin policy drafts / show / sign / reject` |
| 成员目录与在线提示（ADR 0008）；入网接口限速 | `internal/gateway/conf`、`internal/gateway/sync`、`internal/ratelimit` |
| 桌面托盘与管理窗（Python + GTK 4，ADR 0006） | `desktop/qiao_tray` |
| 安装器的界面选择 `--ui auto|cli|tray` 与 `qiao-install ui` | `internal/desktopui`、`cmd/qiao-install`、`deploy/systemd/user/qiao-tray.service` |
| 命令行的终端排版（只在终端启用） | `internal/cli/style.go`、`cmd/qiaoctl/render.go` |
| 三端统一设计（ADR 0014）与规范 | [dev/12-界面设计规范](../../dev/12-界面设计规范.md)；设计画布链接在该文档内 |

新增依赖一项：`rsc.io/qr` v0.2.0（BSD 3-Clause，纯 Go，不含任何网络代码）。用途：在服务端把 TOTP 的开启链接画成二维码，以 `data:` 图片内嵌在“账号安全”页，浏览器不需要脚本也不访问站外。托盘只用系统自带的 Python 标准库与 PyGObject，没有新增 Python 依赖。

## 2. 已运行验证

### 2.1 实验网（netns，五节点）

| 脚本 | 输出 | 通过项 | 主要覆盖 |
|---|---|---|---|
| `test/integration/m1d/local_lab.sh` | [`lab/local_lab.txt`](lab/local_lab.txt) | 60 | T20 只用 CLI 全程；T24 / T14 业务账户与只读账户被拒并留痕；T22 并发与过期卡片；T23 / T27 许可、路径、服务可用性分别显示；X05；对外暴露诊断 |
| `test/integration/m1d/web_lab.sh` | [`lab/web_lab.txt`](lab/web_lab.txt) | 62 | T16 邮件登录；WEB-01～04：SMTP 故障分类、统一响应、CSRF、TOTP 开启与重放、恢复码、注销、停用即时生效；邮件故障不影响组网 |
| `test/integration/m1d/site_lab.sh` | [`lab/site_lab.txt`](lab/site_lab.txt) | 56 | T19 设备页；GW-03 / X03 三态与草稿冲突；T14 网站不能签署；成员目录与在线状态；入网限速；无头浏览器检查 |
| `test/integration/m1d/tray_lab.sh` | [`lab/tray_lab.txt`](lab/tray_lab.txt) | 34，另有界面冒烟 56 项 | 托盘与 `qiaoctl` 同一份状态；T21 锁屏气泡脱敏；UX-02 卡片指纹与真实身份逐字相同；权限由 `qiaod` 判定；T22 旧卡片被拒；立即阻断；`--ui`；终端排版；界面冒烟 |

要点（都在上面的输出文件里逐项列出）：

- **无头机只用 CLI 全程可操作**（通过条件 1）：申请、查看卡片、带修订与摘要批准、编辑后旧摘要失效、撤回、删除、事件查看，全部用 `qiaoctl` 完成，退出码稳定。
- **普通业务账户不能批准**（通过条件 3）：不在任何组网组里的账户，查看、批准、撤回、申请全部被拒（退出码 5）；绕过 `qiaoctl` 直接向套接字发带正确修订与摘要的批准请求，服务端返回 403；只读组账户能看不能批；每次越权都记为本机事件并写进服务日志。托盘走同一个接口，结果相同。
- **实际等待、执行失败、可用性、许可分别显示**（通过条件 4）：A 侧注明在等谁（“已送达 · 待对端批准”），对端批准并回执后才出绿勾；服务停止时连接检查显示“没有服务在监听”，路径中断时显示“没有可用数据路径”，两者不混；缺回执不出绿勾。网站策略页把已发布、已送达（网关记录）、已生效（设备签名）分三列；演练一台设备下发失败时，该设备在网站上计入“失败”，它自己把业务全部阻断并签名上报未应用。
- **锁屏隐藏详情**（通过条件 2，逻辑层）：同一条事件，按锁屏生成的气泡只有“有待处理的组网事件”，不含对方名称、地址、端口、申请编号，也不带操作；判断不了是否锁屏时按已锁定处理。真实锁屏界面上的表现见第 5 节。
- **网站不能代为同意**：没有批准、签署按钮；草稿只是意图，网站没有签名密钥；并发提交的两份草稿后签的一份因基于旧版本被标为过时并给出差异。
- **浏览器检查**：7 个页面在无头 Chromium 里没有任何站外请求、没有脚本；400px 窄窗没有页面级横向溢出。截图在 [`lab/pages/`](lab/pages/)：每页三张——深色宽窗、深色窄窗（`-narrow`）、浅色对照（`-light`）。
- **托盘界面冒烟**：在虚拟显示（xvfb + 独立会话总线）里用带 GTK 4 的系统 Python 建出管理窗（访问、设备、事件三个页签与空状态）、批准卡片（操作者与只读两种）、只读详情卡、确认框、申请窗口、服务未运行状态并渲染成图，并检查快捷键、提示条与从事件打开申请，见 [`lab/tray/`](lab/tray/)（图中是示例数据）；经会话总线读回图标名、状态与菜单。

### 2.2 单元测试与静态检查

`make all`（gofmt、`go vet`、全部 Go 单元测试、托盘单元测试、构建）、`make race`、`make docs-check`、`make upstream-check` 通过。本卡新增或扩充的测试：`internal/ipc`、`internal/gateway/auth`、`internal/gateway/mail`、`internal/gateway/web`、`internal/ratelimit`、`internal/doctor`、`internal/desktopui`、`cmd/qiaoctl`（终端排版）、`desktop/qiao_tray/tests`（26 项：托盘状态、筛选与查找、卡片、时长上限、批准带修订与摘要、收紧类操作不带、行上没有直达的批准、锁屏脱敏、接口错误码、事件收件箱、设备页的来源标注、确认只用于放弃类操作、空状态文字）。

### 2.4 界面审查与体验优化（完成后的一轮）

按“界面与功能对齐、简洁、易用、细节”逐页看截图与代码后做的修改，全部只动表现层，没有改任何权限判定，也没有新增本机接口操作：

- **网站**：时长写成“8 小时”（原来显示 `8h0m0s`；签署端 `qiao-admin` 的差异行同步变化）；审计与总览里的角色、动作、操作者写成中文，草稿冲突的记录改成一句话；导航加待办角标，总览加“最近的操作”；设备页查找框收成一行、设备编号不再截断、指纹在分组处折行；草稿编辑器默认折叠、出错时展开；账号页去掉与下拉重复的状态列、添加表单收成一行并标出“你”。
- **托盘**：新增“设备”“事件”两个页签（此前本机指纹、各设备路径与事件只能用命令行看）；每行可开只读详情；操作成功有反馈；放弃类操作先确认；空状态有引导；快捷键。
- **命令行**：`peers`、`events` 的终端排版与成功后的下一步提示；管道与 `--json` 输出不变（`local_lab.sh` 60 项照旧通过即为证）。

第二轮（统一与克制）：实心强调色只留给主按钮，角标与筛选改为柔和样式，导航去掉非当前项的圆点；数字卡字号收一档；审计页“对象”“说明”并为一列、账号与操作不折行，“草稿被拒绝 / 成功”这种读着矛盾的动作名改为“退回草稿”“签署并发布草稿”；总览图例里不是来源的条目不再借用来源标签。托盘与网站的状态标签、来源标签、边线取同一组值；卡片指纹固定排成整齐的两行，说明行合并；不可选的时长一眼可辨。

第三轮（负责人指出的三点，决定记在 ADR 0015）：托盘管理窗首页改为“设备”，每台电脑列出我可访问、可访问我的端口与期限，并有“申请访问”直接预选这台电脑；`qiaoctl peers` 在终端上给出同样内容。申请的默认时长改为永久，批准的默认选项在托盘与命令行统一为“对方申请的时长，超出可批准范围取范围内最长”；可批准范围与 `qiaod` 的期限裁剪没有变（`m1c/grants_lab.sh` 70 项照旧通过）。对话框与列表行的按钮改到右侧，主操作在最右。托盘界面冒烟增至 56 项、单元测试 26 项。

复测：`site_lab.sh` 56、`web_lab.sh` 62、`tray_lab.sh` 34、`local_lab.sh` 60 项通过；`make all`、`make race`、`make docs-check` 通过。截图已更新。仍未做、留给后续的：策略的表单式编辑（仍是 JSON 文本框）、管理窗里改已批准的时长（本机接口没有这个操作）。

### 2.3 回归

本卡完成后重跑了 M1-A、M1-B、M1-C 的实验网脚本（`m1a/install_lab.sh`、`m1b/paths_lab.sh`、`m1c/grants_lab.sh`），全部通过。期间发现并修复一处由成员目录默认开启带来的回归：`doctor` 的数据路径检查把“仅目录、没有规则”的条目算成了“无可用路径”，现在只统计有规则的对端（提交 `19c8370`，有单元测试）。

## 3. 已从源码核实

- 本机接口不监听任何网络端口；带 `Origin` 头的请求一律拒绝；权限按 `SO_PEERCRED` 给出的 uid 现查所属组，不看套接字文件权限（`internal/ipc/auth.go`、`server.go`）。
- 托盘不读状态目录、不接触任何密钥文件；全部数据来自 `GET /v1/status` 与 `GET /v1/events`，全部操作经 `POST /v1/ops` 与 `POST /v1/check`（`desktop/qiao_tray/ipc.py`）。以 root 启动图形界面会被拒绝（`__main__.py`）。
- 托盘的批准操作只在 `model.approve_op` 一处构造，必带 `expect_revision` 与 `expect_digest`；管理窗的行操作表里没有批准（`model.row_actions`）。
- 网站模板与样式里没有脚本、没有站外引用、没有内联样式；CSP 仍是 `default-src 'none'; style-src 'self'; img-src 'self' data:`。换肤只动了模板、样式与一个模板辅助函数，没有动处理逻辑与权限判定。
- `qiaoctl` 的新排版只在 `cli.StyleFor(os.Stdout).On` 为真时走；`--json` 分支在它之前返回。
- 安装器写托盘文件用 `O_EXCL` 新建，事先清理只删自己装过的固定路径；启动器里的解释器路径经过字符检查。
- 网站来源地址只取连接对端，不信任转发头；入网限速计数在内存。

## 4. 已知局限与遗留

- **画板中没有落地的三处**（见 dev/12 第 4 节）：管理窗入口行的“改时长”、规则未生效行的“重试”、策略草稿的表单式编辑器。本机接口没有对应操作，没有为界面新增接口。终端批准保留输入完整 `yes`，没有采用画板上的单键。
- 托盘没有接入 polkit：操作者必须是 `qiao-operator` 组成员（或 root）。是否需要桌面授权代理（临时提权弹窗）待负责人决定。
  - 后续（M3-A 第十八批核对）：负责人已决定不接入（2026-12-09），理由见 [ADR 0012](../../adr/0012-本机受限接口.md)。
- 托盘的“勿扰”只在本次运行内有效，不持久。锁屏时多条事件合并成一条提示。
- `AccessRequest` 没有“申请说明”字段：卡片上不显示申请理由。
- 没有单独的“指纹异常”本机事件（同一设备编号对应的身份发生变化时的提醒）：未接。
- 网站：登录成功的操作记录没有带角色；默认沿用控制服务的自签证书（浏览器会提示）；各设备的策略确认显示在策略页，不在审计记录里；连接审计页是空状态（M1-E）。
- 入网限速的计数在内存，网关重启清零。
- `qiaod --drill-fail-file` 是演练开关：文件存在期间把规则下发当作失败（全部阻断并签名上报未应用）。只会收紧；生产环境不要配置。
- 设备改名、名称冲突的处理流程：M2-A。
- `make lab-up` 的自检偶尔报“G↔S 首次 ping 失败”并返回非零，随后网络正常；原因未查，不影响各脚本（它们自己等待就绪）。
- 仍待负责人决定、本卡没有动：是否放开受保护文件 `third_party/nebula/relay_manager.go` 以“只加检查”（M1-B 遗留）。

## 5. 尚待内网真机验证

| 项 | 为什么模拟不了 |
|---|---|
| Ubuntu 24.04 桌面上的托盘图标与菜单（是否需要启用 AppIndicator 扩展）、没有宿主时退回管理窗 | 容器里没有桌面外壳与托盘宿主；只验证了经总线可读、无宿主时如实报告 |
| 气泡的实际显示、点击“查看详情”进入卡片 | 没有通知服务；只验证了内容生成与发送失败不出错 |
| 锁屏时气泡不露细节、锁屏状态判断（logind `LockedHint`、GNOME ScreenSaver） | 没有 logind 会话；只验证了脱敏逻辑与“问不到按已锁定” |
| 托盘随图形会话启动、注销后停止、崩溃后重启；经 SSH 安装后下次登录出现托盘 | 没有 systemd 用户实例 |
| 管理窗快捷键（Ctrl+F、Ctrl+N、Esc 等）在真实键盘与输入法下的表现 | 冒烟里是直接调用按键处理函数，没有经过真实的键盘事件与输入法 |
| 管理窗与卡片在真实显示器上的观感：深色主题、中文字体回退、高分屏 | 虚拟显示用的是 cairo 软件渲染与容器里的字体 |
| 网站在真实浏览器（Firefox、Chromium）里的字体回退与深浅色跟随系统 | 只用了无头 Chromium |
| 真实 SMTP 服务器（STARTTLS、认证、退信）与真实收件 | 实验网里是本地模拟 SMTP |
| 真实认证器应用扫描二维码开启 TOTP | 用脚本计算动态码 |
| `qiao-install client --ui auto` 在默认安装位置的整套流程（含 `/etc/systemd/user` 与 `/usr/local`） | 实验网装进暂存根，不改容器的系统目录 |

## 6. 复现

```bash
apt-get install -y iproute2 iputils-ping            # 实验网
apt-get install -y python3-gi gir1.2-gtk-4.0 xvfb dbus-x11 fonts-noto-cjk   # 可选：托盘界面冒烟
make lab-down; make lab-up
test/integration/m1d/local_lab.sh
test/integration/m1d/web_lab.sh
test/integration/m1d/site_lab.sh
test/integration/m1d/tray_lab.sh
make all race docs-check upstream-check
make tray-gui-test TRAY_PY=/usr/bin/python3.12       # 单独跑界面冒烟
```

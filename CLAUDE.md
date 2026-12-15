# qiao 开发约定（给 AI 开发轮次）

自托管端到端加密组网。Go 单仓库，复用 Nebula v1.12.0 的握手与数据面。文档与注释用中文，标识符用英文。

## 先读什么

- `docs/README.md`：文档索引
- `docs/spec/`：验收基线。v1.5 原文**禁止修改**（`make docs-check` 校验 SHA-256）；修订只写进 `docs/spec/补充与勘误.md`，且只收紧或澄清，不放宽安全要求
- `docs/reference/`：文档包 01～04 原文，是建议，不改动；有不同结论写 ADR
- `docs/dev/07-里程碑与任务卡.md`：一轮只做一张卡
- `docs/dev/09-安全开发要点.md`：写数据面、授权、持久化代码前必读
- `docs/dev/12-界面设计规范.md`：改网站、托盘、命令行输出前必读

## 命令

- `make all`：lint + test + build
- `make race`：带竞争检测的测试
- `make docs-check`：基线摘要与文档链接
- `make tray-test`：托盘的单元测试（已并入 `make all`）；`make tray-gui-test`：虚拟显示里的界面冒烟，需 GTK 4、xvfb、dbus
- `make upstream-check` / `upstream-test`：校验 `third_party/nebula` 与上游的关系 / 跑上游自带测试
- `make lab-up` / `lab-down`：netns 五节点实验网（G、S、A、B、C），需 root；容器里先 `apt-get install -y iproute2 iputils-ping`

## 验证策略

开发全程用模拟环境（单元测试、`scripts/lab` 实验网）验证并推进里程碑；项目完成后负责人在内网真机统一验收。模拟做不到的项如实登记“待内网真机验证”，不写成通过。部署环境相关的选择（签名器放哪、密钥保护方式、SMTP 等）做成可配置项，见 `docs/dev/10-部署参数与默认值.md`，不要为此停下来问。

## 工作方式

逐字读题看细节，不知道就说不知道，缺信息先指出，用户错了直接纠正，只做被要求的事。
如无必要，勿增实体。

## 规则

- 命令名用 `qiao-*`；规格里的 `meshctl`、`mesh-install` 对应 `qiaoctl`、`qiao-install`。
- 涉及授权的判定默认拒绝。不为通过测试放宽条件、跳过验签或延长租约。
- 不改写 Nebula 的握手消息、密钥派生、重放规则。上游按 ADR 0009 裁剪提取在 `third_party/nebula/`，只有 `internal/tunnel` 及其子包导入。改动提取代码后跑 `scripts/upstream/mkpatch.sh` 与 `make upstream-check`，并登记到 `third_party/nebula/CHANGES.md`；只允许删除不用的功能和加检查，不允许去掉或放宽上游已有检查。受保护文件除导入路径外，只接受经负责人同意、登记在 `third_party/nebula/patches/backport/` 的上游原文回移（ADR 0024），以及登记在 `patches/atomic/`、白名单字段内、只把指针读改为原子读的补丁（ADR 0025），和登记在 `patches/lock/`、白名单替换内、只把一处读换成持锁读辅助函数的补丁（ADR 0029）。`upstream-check` 报“受保护文件被改动”时停下。上游与规格的差距及处理方案见 `docs/upstream/README.md` 第 6 节。
- 特权操作只在 `internal/hostnet`；私钥只在 `internal/keystore`。
- 可调数值（租约、超时、配额）做成配置，默认取规格建议值并注明编号。
- 不新增会联系公共服务的依赖。新增依赖要说明用途、许可证、出站行为。
- 秘密不进日志、参数、URL、诊断包、证据文件。
- 提交信息带需求编号与 T 编号。接口变化同步改 `api/openapi/v1.yaml` 与 `docs/dev/06`。
- 必须改密码协议、放宽访问条件、合并签署角色、或与规格冲突时：停下，保留证据，把决策问题交给项目负责人。
- 文档包里标为“尚待验证”的说法（见 `docs/00-文档审阅与待确认事项.md` 第 3 节）在对应任务卡核实前不当作事实。
- 每张卡完成后在 `docs/evidence/<卡号>/README.md` 写交接记录，区分“已从源码核实 / 已运行验证 / 尚待验证”，netns 与真机结果分开。

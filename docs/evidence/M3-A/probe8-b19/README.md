# failover 第 8 步（探测频率）偶发不通过：原因与修正

关联：NET-01（回切冷却、限制探测频率）；T26；M3-A 第十九批。全部是 netns 实验网的结果，不是真机。

## 1. 现象

rc.5 全量回归里 failover 第 8 步第一遍未通过：直连断开 100 秒期间，转入中继后的直连测试包只在约 65、85 秒出现两轮；预期是冷却 30 秒之后约 30、35、45、65、85 秒五轮。同一候选包重跑通过。

## 2. 复现

`probe8_loop.sh.txt` 是临时脚本（没有入 `test/`）：照 failover 实验搭好环境后只重复第 8 步，并保留 A 的 qiaod 日志与抓包。

| 运行 | 程序 | 遍数 | 只有两轮的遍数 |
|---|---|---|---|
| [run1.txt](run1.txt) | 候选包 rc.5 | 12 | 1（第 10 遍） |
| [run3.txt](run3.txt) | 提交 `c8303e4` 的源码加两行调试日志（[debug.patch](debug.patch)，没有提交） | 4（复现后即停） | 1（第 4 遍） |
| [run4.txt](run4.txt) | 带修正的源码 | 30 | 0 |

中间另有一轮（带“A↔B、B↔C 同时断开又回切”的前序）刚启动就停掉了，没有数据。

## 3. 原因（已由调试日志确认）

[run3-a-debug.log](run3-a-debug.log) 里复现的那一遍（时刻相对断开）：

```
 8.7  closeTunnel evicts lighthouse cache  vpnAddrs=[10.77.0.3]
 9.0  数据路径变化 direct → relay
38.8  promote round  direct=false candidates=0
43.8  promote round  direct=false candidates=0
53.9  promote round  direct=false candidates=0
74.0  promote round  direct=false candidates=1
94.0  promote round  direct=false candidates=1
```

正常的一遍，五轮都是 `candidates=1`。

- 直连被判失效后，上游关闭旧会话时清掉该对端的地址缓存（`third_party/nebula/outside.go` 的 `closeTunnel` → `LightHouse.DeleteVpnAddrs`）。
- 转入中继的握手由本端发起时，握手过程会向灯塔查询，缓存随即补上；由对端发起并在清缓存之后完成时，本端的新会话拿到的是一张空的候选地址表，要等上游按包计数的周期重查（约 55～60 秒处）才有地址。
- 回切冷却与退避（`qiao_promote.go`，M2-B 加的）在“发测试包”之前判定，判定通过就把间隔翻倍。候选地址为空时测试包一个也发不出，间隔却照样从 5 秒翻到 20 秒。
- 所以冷却本身没有被违反（冷却期内 0 个测试包），少的是冷却之后的头三轮；回切直连因此从约 30 秒推迟到约 65 秒之后。不涉及授权与保密。
- 这段代码自 M2-B 起如此，与第十九批的其他改动（闸门扣住、TUN、显示）无关；rc.4 及之前的回归只是没有碰上，出现概率约十分之一。

## 4. 修正

`third_party/nebula/hostmap.go` 的 `TryPromoteBest`（不是受保护文件，只加检查）：会话经中继、候选地址为空时，不调用 `qiaoPromote.allow`（这一轮不算进退避）；冷却过后向自有网关重查该对端地址，仍受上游 `nextLHQuery` 的间隔约束。`qiao_promote.go` 加 `due`（只看时刻，不排下一次）。不向候选地址多发任何包，冷却期内不查；没有配置 `qiao.promote_*` 时这段不执行，与上游相同。登记在 `third_party/nebula/CHANGES.md` 第 7 节，`patches/qiao.patch` 已重新生成，`make upstream-check` 通过。单元测试 `TestQiaoPromoteDue`。

## 5. 修正后的验证

带修正的 30 遍全部是五轮（[run4.txt](run4.txt)）。

其中修正的路径是否被走到，产品日志里看不出来（上游日志只收警告及以上，修正不加日志）。从抓包推断：[run4-lighthouse.txt](run4-lighthouse.txt) 里第 2、29、30 遍在冷却结束时（29.3～29.7 秒）多出一条发往网关的灯塔消息，紧接着就是第一轮测试包，而这三遍没有平常约 55 秒处的那次周期重查。3/30 与修正前的出现比例相符。**这一条是推断，没有逐遍的调试日志佐证。**

## 6. 限度

- 30 遍没有再出现，不等于概率为零。
- 真实网络下握手由哪一端发起、灯塔应答多快都不同，**待内网真机验证**。

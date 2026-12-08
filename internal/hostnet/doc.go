// Package hostnet 是 Linux 主机集成的窄接口：TUN、rtnetlink 路由、nftables 出站保护与读回核验。
//
// 需求：CL-02、CL-04、OPS-05、NFR-06。约束：全部特权操作集中于此；保护规则寿命独立于守护进程。
package hostnet

package nebula

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mumusds/qiao/third_party/nebula/config"
)

// 本文件是 qiao 自写的，不来自上游。
//
// 回切冷却与直连探测频率上限（NET-01“设回切冷却时间以避免路径反复切换”；规格“直连探测……并限制探测频率”）。
//
// 上游对经中继的会话，每发出 counters.try_promote 个包就向对端的全部候选地址各发一个认证测试包
// （HostInfo.TryPromoteBest）；对端从直连地址回应，会话就切回直连。业务流量大时这等于每秒几十次探测，
// 直连时断时续时路径会来回切换。这里只在“发测试包”之前加一道检查：
//
//   - 直连会话被判失效、或被经中继的会话顶替之后，冷却 cooldown，期间不向候选地址发测试包；
//   - 之后（以及一开始就只走中继的会话）按 interval 起、每次翻倍、最多 max 的间隔探测；
//   - 会话回到直连就忘掉这个对端的记录，下一次失去直连重新开始。
//
// 不改握手、不改认证，也不改“收到一次经认证的直连应答即切回”（那在受保护的 outside.go 里）：
// 冷却约束的是本端发起的探测。对端也按同样的规则探测，两端都在冷却期内时路径不会被拉回直连。
// 三个值都为 0（配置里没有 qiao.promote_* 键）时不做任何限制，与上游行为相同。

type qiaoPromote struct {
	cooldown, interval, max atomic.Int64 // 纳秒
	n                       atomic.Int32 // peers 的条数；为 0 时直连会话的快路径不加锁
	mu                      sync.Mutex
	peers                   map[netip.Addr]*qiaoPromotePeer
}

type qiaoPromotePeer struct {
	lostAt time.Time     // 最近一次失去直连；零值表示一开始就只走中继
	next   time.Time     // 下一次允许探测的时刻
	every  time.Duration // 当前探测间隔
}

// qiaoReloadPromote 读 qiao.promote_cooldown、qiao.promote_interval、qiao.promote_interval_max。
func (f *Interface) qiaoReloadPromote(c *config.C) {
	f.qiaoPromote.cooldown.Store(int64(c.GetDuration("qiao.promote_cooldown", 0)))
	f.qiaoPromote.interval.Store(int64(c.GetDuration("qiao.promote_interval", 0)))
	f.qiaoPromote.max.Store(int64(c.GetDuration("qiao.promote_interval_max", 0)))
}

func (p *qiaoPromote) enabled() bool {
	return p.cooldown.Load() > 0 || p.interval.Load() > 0
}

// directLost 记下到 addr 的直连会话失效（或被中继会话顶替）：从现在起冷却。
func (p *qiaoPromote) directLost(addr netip.Addr, now time.Time) {
	if !p.enabled() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.peers == nil {
		p.peers = map[netip.Addr]*qiaoPromotePeer{}
	}
	p.peers[addr] = &qiaoPromotePeer{lostAt: now, next: now.Add(time.Duration(p.cooldown.Load()))}
	p.n.Store(int32(len(p.peers)))
}

// direct 说明到 addr 的会话已是直连：忘掉它的冷却与退避。
func (p *qiaoPromote) direct(addr netip.Addr) {
	if p.n.Load() == 0 {
		return
	}
	p.mu.Lock()
	delete(p.peers, addr)
	p.n.Store(int32(len(p.peers)))
	p.mu.Unlock()
}

// allow 报告此刻能否向 addr 的候选地址发测试包（会话经中继时调用）。允许时同时排好下一次。
func (p *qiaoPromote) allow(addr netip.Addr, now time.Time) bool {
	if !p.enabled() {
		return true
	}
	interval, max := time.Duration(p.interval.Load()), time.Duration(p.max.Load())
	if interval <= 0 {
		interval = time.Second
	}
	if max < interval {
		max = interval
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.peers == nil {
		p.peers = map[netip.Addr]*qiaoPromotePeer{}
	}
	s, ok := p.peers[addr]
	if !ok {
		s = &qiaoPromotePeer{next: now}
		p.peers[addr] = s
		p.n.Store(int32(len(p.peers)))
	}
	if now.Before(s.next) {
		return false
	}
	switch {
	case s.every <= 0:
		s.every = interval
	case s.every < max:
		s.every = min(2*s.every, max)
	}
	s.next = now.Add(s.every)
	return true
}

// qiaoHasAddrs 报告 r 里此刻有没有可以探测的候选地址（与 ForEach 遍历的是同一份）。
// TryPromoteBest 在向 qiaoPromote 要探测名额之前先问它：候选为空（例如经中继握手建起会话时
// 灯塔还没给过对端的地址）时不消耗名额，等有了候选，第一轮探测不会被白白推迟。
func (r *RemoteList) qiaoHasAddrs(preferredRanges []netip.Prefix) bool {
	if r == nil {
		return false
	}
	r.Rebuild(preferredRanges)
	r.RLock()
	defer r.RUnlock()
	return len(r.addrs) > 0
}

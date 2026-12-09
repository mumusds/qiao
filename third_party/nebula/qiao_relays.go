package nebula

import (
	"net/netip"
	"slices"
)

// qiao：RemoteList.relays 只在中继集合真的变了时才写，而且换成一个新切片，不原地改已经发布出去的那个。
//
// relay_manager.go 的 StartRelays 不加锁读 hostinfo.remotes.relays（受保护文件，不改）。上游每次 Rebuild
// （每次探测更好的路径都会调到）都原地去重、排序 relays，与那次读构成数据竞争；`make race` 在续证测试
// （internal/tunnel 的 TestSetCertRenewal）里抓到过。这里只是在写之前加一道“内容变了没有”的检查。
// 集合真变了时仍有一次切片头的替换与那次不加锁的读竞争；要彻底消除须在受保护文件里加锁，见 CHANGES.md 第 8 节。

// qiaoSortedUnique 报告 rs 是否已去重并按地址升序排好（与 unlockedSort 排出的顺序相同）。
func qiaoSortedUnique(rs []netip.Addr) bool {
	for i := 1; i < len(rs); i++ {
		if rs[i-1].Compare(rs[i]) >= 0 {
			return false
		}
	}
	return true
}

// qiaoSetRelays 把调用方新建的 rs 去重、排序后设为 r.relays；与现有的相同就不写。调用方持有写锁。
func (r *RemoteList) qiaoSetRelays(rs []netip.Addr) {
	slices.SortFunc(rs, func(a, b netip.Addr) int { return a.Compare(b) })
	rs = slices.Compact(rs)
	if !slices.Equal(rs, r.relays) {
		r.relays = rs
	}
}

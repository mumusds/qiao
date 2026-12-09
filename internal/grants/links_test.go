package grants

import (
	"testing"
	"time"
)

// 勘误 D1、D2：本机连接日志只记隧道的建立与断开；重启后不编造结束时间；写满覆盖最旧的。
func TestLinks(t *testing.T) {
	l := newLab(t)
	a := l.a
	t0 := l.clk.Now().Unix()
	noErr(t, a.book.LinkUp(bg, "dev-b", "direct", 0))
	l.clk.Advance(time.Minute)
	noErr(t, a.book.LinkUp(bg, "dev-b", "relay", 0)) // 直连换成中继：旧记录按“切换”结束
	noErr(t, a.book.LinkUp(bg, "dev-c", "direct", 0))
	l.clk.Advance(time.Minute)
	noErr(t, a.book.LinkDown(bg, "dev-b"))
	noErr(t, a.book.LinkDown(bg, "dev-b")) // 重复断开不改已结束的记录

	got, err := a.book.Links(bg, "dev-b", 0)
	noErr(t, err)
	if len(got) != 2 || got[0].Path != "relay" || got[0].Ended != LinkDown || got[0].Up != t0+60 || got[0].Down != t0+120 ||
		got[1].Path != "direct" || got[1].Ended != LinkChange || got[1].Down != t0+60 {
		t.Fatalf("dev-b 的记录 %+v", got)
	}

	// 重启：仍未结束的记录标为未知，不写结束时间。
	a.reopen()
	noErr(t, a.book.LinksCloseUnknown(bg))
	got, _ = a.book.Links(bg, "dev-c", 0)
	if len(got) != 1 || got[0].Ended != LinkUnknown || got[0].Down != 0 {
		t.Fatalf("重启后 dev-c 的记录 %+v", got)
	}
	if got, _ = a.book.Links(bg, "dev-b", 0); got[0].Ended != LinkDown {
		t.Fatal("已结束的记录不应被改动")
	}

	// 上限 3 条：超出时删最旧的，新的照常写入。
	for i := 0; i < 5; i++ {
		noErr(t, a.book.LinkUp(bg, "dev-c", "direct", 3))
	}
	all, _ := a.book.Links(bg, "", 0)
	if len(all) != 3 || all[0].Ended != LinkOpen || all[2].Ended != LinkChange {
		t.Fatalf("写满之后 %+v", all)
	}
	if one, _ := a.book.Links(bg, "", 1); len(one) != 1 || one[0].ID != all[0].ID {
		t.Fatalf("limit 不生效 %+v", one)
	}
}

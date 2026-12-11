package main

import (
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/core"
)

// TestUsageWarnings：八成以下不提醒；过了八成分别提醒成员与撤销，并估出还剩多少。
func TestUsageWarnings(t *testing.T) {
	if w := usageWarnings(admin.Usage{MembershipBytes: 3300, Members: 50, RevocationBytes: 1000, Revoked: 10}); len(w) != 0 {
		t.Fatalf("远没到上限也提醒：%q", w)
	}
	if w := usageWarnings(admin.Usage{}); len(w) != 0 {
		t.Fatalf("还没签过也提醒：%q", w)
	}
	// 每条 66 字节（成员）、96 字节（撤销）时的八成多。
	u := admin.Usage{MembershipBytes: 66 * 800, Members: 800, RevocationBytes: 96 * 560, Revoked: 560}
	w := usageWarnings(u)
	if len(w) != 2 || !strings.Contains(w[0], "800 台在网设备") || !strings.Contains(w[1], "已撤销 560 台") || !strings.Contains(w[1], "信任世代轮换") {
		t.Fatalf("提醒：%q", w)
	}
	if _, more, _ := headroom(66*800, 800); more != (core.MaxObjectSize-66*800)/66 {
		t.Fatalf("剩余估算 %d", more)
	}
	if _, more, near := headroom(core.MaxObjectSize, 973); more != 0 || !near {
		t.Fatalf("到顶时 剩余 %d 提醒 %v", more, near)
	}
}

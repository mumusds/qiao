package admin_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/freshness"
)

// benchNet 准备一个有 n 台设备、100 条具名规则（环形，NFR-05 的规模）的管理端。设备数超过 /24，用 /16。
// 大的一档取 900 台：成员快照到 973 台就超过签名对象上限（ErrMembershipFull）。
func benchNet(b *testing.B, n int) *fixture {
	b.Helper()
	f := newFixtureOn(b, netip.MustParsePrefix("10.64.0.0/16"))
	ids := make([]string, n)
	for i := range n {
		ids[i], _ = f.device(fmt.Sprintf("dev-%04d", i), fmt.Sprintf("10.64.%d.%d", 1+i/250, 2+i%250))
	}
	rules := make([]admin.PolicyRule, 0, 100)
	for i := 0; i < 100 && i < n; i++ {
		rules = append(rules, admin.PolicyRule{Src: ids[i], Dst: ids[(i+1)%n], Proto: "tcp", Port: 9000})
	}
	f.sign(rules...)
	return f
}

// BenchmarkSignerStateKey：签名器每次查看登记簿的开销（默认每 250 毫秒一次，NFR-03）。
func BenchmarkSignerStateKey(b *testing.B) {
	for _, n := range []int{50, 900} {
		b.Run(fmt.Sprintf("devices=%d", n), func(b *testing.B) {
			f := benchNet(b, n)
			sg := f.signer(freshness.DefaultMaxProofLifetime)
			b.ResetTimer()
			for b.Loop() {
				if _, err := sg.StateKey(ctx); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkSignerIssue：签名器一轮的签发（提交、全网证明、每台设备的视图证明），不含交给网关（NFR-05）。
func BenchmarkSignerIssue(b *testing.B) {
	for _, n := range []int{50, 900} {
		b.Run(fmt.Sprintf("devices=%d", n), func(b *testing.B) {
			f := benchNet(b, n)
			sg := f.signer(freshness.DefaultMaxProofLifetime)
			b.ResetTimer()
			for b.Loop() {
				f.now = f.now.Add(time.Second) // 每轮一个新时刻，与续签相同
				st, err := sg.Issue(ctx, freshness.DefaultMaxProofLifetime)
				if err != nil {
					b.Fatal(err)
				}
				if len(st.Views) != n || len(st.Missing) != 0 {
					b.Fatalf("视图 %d 份，缺 %d 台", len(st.Views), len(st.Missing))
				}
			}
		})
	}
}

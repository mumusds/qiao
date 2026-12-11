package sync_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/freshness"
)

// benchWorld 准备 n 台已在网关入网的设备、100 条具名规则（环形，NFR-05 的规模），并由签名器签出一组状态。
// 大的一档取 900 台：成员快照到 973 台就超过签名对象上限。
func benchWorld(b testing.TB, n int) (*world, []*device, control.StateBundle) {
	b.Helper()
	w := newWorldOn(b, netip.MustParsePrefix("10.64.0.0/16"))
	devs := make([]*device, n)
	for i := range n {
		devs[i] = w.enrollDevice(fmt.Sprintf("dev-%04d", i))
	}
	rules := make([]admin.PolicyRule, 0, 100)
	for i := 0; i < 100 && i < n; i++ {
		rules = append(rules, admin.PolicyRule{Src: devs[i].id, Dst: devs[(i+1)%n].id, Proto: "tcp", Port: 9000})
	}
	w.adminPolicy(rules...)
	sg, err := admin.OpenSigner(ctx, w.adminDir, secret, func() time.Time { return w.now }, 0)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { sg.Close() })
	return w, devs, w.issue(sg)
}

// BenchmarkPushState：网关收下签名器的一组状态：逐份验签、为每台设备重算视图并核对、入库、刷新（GW-03、NFR-05）。
// 同一组反复推送：同序号同签发时刻按幂等接受，每次都做完整的校验与写入。
func BenchmarkPushState(b *testing.B) {
	for _, n := range []int{50, 900} {
		b.Run(fmt.Sprintf("devices=%d", n), func(b *testing.B) {
			w, _, bundle := benchWorld(b, n)
			if len(bundle.Views) != n {
				b.Fatalf("视图 %d 份", len(bundle.Views))
			}
			b.ResetTimer()
			for b.Loop() {
				if _, err := w.syn.PushState(ctx, bundle); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkDeviceSync：网关答一次设备同步（验设备的调用凭据、取它的证明与视图、相关对端）。
// 每台设备每个同步周期（15 秒）一次，状态一变全体各一次；900 台约每秒 60 次。含测试里签请求的开销。
func BenchmarkDeviceSync(b *testing.B) {
	for _, n := range []int{50, 900} {
		b.Run(fmt.Sprintf("devices=%d", n), func(b *testing.B) {
			w, devs, bundle := benchWorld(b, n)
			if _, err := w.syn.PushState(ctx, bundle); err != nil {
				b.Fatal(err)
			}
			d := devs[n/2]
			b.ResetTimer()
			for b.Loop() {
				if resp := w.sync(d); resp.Proof == nil {
					b.Fatal("应答里没有证明")
				}
			}
		})
	}
}

// BenchmarkViewAccept：端点每次拿到新的一组时做的校验：验证明、自己的视图、成员快照、撤销状态，核对绑定（POL-05、POL-07）。
func BenchmarkViewAccept(b *testing.B) {
	for _, n := range []int{50, 900} {
		b.Run(fmt.Sprintf("devices=%d", n), func(b *testing.B) {
			w, devs, bundle := benchWorld(b, n)
			d := devs[n/2]
			var view control.StateView
			for _, v := range bundle.Views {
				if v.DeviceID == d.id {
					view = v
				}
			}
			cfg := freshness.Config{NetworkID: w.trust.NetworkID, Generation: w.trust.Generation, DeviceID: d.id, Keys: w.trust.Resolver(),
				Now: func() time.Time { return w.now }}
			b.ResetTimer()
			for b.Loop() {
				v, err := freshness.NewVerifier(cfg, freshness.HighWater{})
				if err != nil {
					b.Fatal(err)
				}
				if _, err := v.Accept(freshness.Bundle{Proof: view.Proof, Policy: view.Policy, Membership: bundle.Membership, Revocation: bundle.Revocation}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

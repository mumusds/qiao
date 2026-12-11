package core

import (
	"fmt"
	"math/rand"
	"testing"
)

// 随机策略（含 "*"、any、端口 0）下，任一对设备 (a, b) 的任一种访问，MatchRule 在全量、a 的视图、
// b 的视图上选出同一条规则；视图里没有与该设备无关的规则（POL-07、ADR 0026）。
func TestViewMatchesFull(t *testing.T) {
	devs := []string{"dev-a", "dev-b", "dev-c", "dev-d", "dev-e"}
	ends := append([]string{AnyDevice}, devs...)
	scopes := []struct {
		proto string
		port  uint16
	}{{"tcp", 22}, {"tcp", 80}, {"tcp", 0}, {"udp", 53}, {"udp", 0}, {ProtoAny, 0}}
	asks := []struct {
		proto string
		port  uint16
	}{{"tcp", 22}, {"tcp", 80}, {"tcp", 443}, {"udp", 53}, {"udp", 5000}, {ProtoAny, 0}}
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 400; round++ {
		var rules []Rule
		for i, n := 0, rng.Intn(12); i < n; i++ {
			sc := scopes[rng.Intn(len(scopes))]
			rules = append(rules, Rule{RuleID: fmt.Sprintf("r-%02d", i), GrantGeneration: uint64(1 + rng.Intn(3)),
				SrcDeviceID: ends[rng.Intn(len(ends))], DstDeviceID: ends[rng.Intn(len(ends))], Proto: sc.proto, DstPort: sc.port})
		}
		views := map[string][]Rule{}
		for _, d := range devs {
			views[d] = ViewRules(rules, d)
			for _, r := range views[d] {
				if r.SrcDeviceID != d && r.DstDeviceID != d && r.SrcDeviceID != AnyDevice && r.DstDeviceID != AnyDevice {
					t.Fatalf("第 %d 轮：%s 的视图里有无关规则 %+v", round, d, r)
				}
			}
		}
		for _, a := range devs {
			for _, b := range devs {
				for _, q := range asks {
					want := MatchRule(rules, a, b, q.proto, q.port)
					for _, side := range []string{a, b} {
						got := MatchRule(views[side], a, b, q.proto, q.port)
						if (want == nil) != (got == nil) || (want != nil && *want != *got) {
							t.Fatalf("第 %d 轮 %s→%s %s/%d：全量选 %+v，%s 的视图选 %+v", round, a, b, q.proto, q.port, want, side, got)
						}
					}
				}
			}
		}
	}
}

func TestNewPolicyViewAndSameView(t *testing.T) {
	full := PolicySnapshot{
		StateHeader:       StateHeader{NetworkID: "net", Generation: 2, Version: 7, ParentDigest: []byte{1, 2}, IssuedAt: 100, ExpiresAt: 0},
		MembershipVersion: 5,
		Rules: []Rule{
			{RuleID: "r-1", GrantGeneration: 1, SrcDeviceID: "dev-a", DstDeviceID: "dev-b", Proto: "tcp", DstPort: 22},
			{RuleID: "r-2", GrantGeneration: 3, SrcDeviceID: "dev-c", DstDeviceID: "dev-d", Proto: "tcp", DstPort: 22},
			{RuleID: "r-3", GrantGeneration: 1, SrcDeviceID: AnyDevice, DstDeviceID: "dev-d", Proto: ProtoAny},
		},
	}
	raw := []byte("full policy raw")
	v := NewPolicyView(&full, raw, "dev-a")
	if v.Version != 7 || v.Generation != 2 || v.MembershipVersion != 5 || v.ParentDigest != nil || v.DeviceID != "dev-a" {
		t.Fatalf("头部不对：%+v", v)
	}
	if d := Digest(raw); string(v.PolicyDigest) != string(d[:]) {
		t.Fatal("PolicyDigest 不是全量原文的摘要")
	}
	if len(v.Rules) != 2 || v.Rules[0].RuleID != "r-1" || v.Rules[1].RuleID != "r-3" {
		t.Fatalf("dev-a 的视图应是 r-1、r-3：%+v", v.Rules)
	}
	if !SameView(&v, &full, raw, "dev-a") {
		t.Fatal("同样构造的视图应相同")
	}
	for name, mut := range map[string]func(*PolicyView){
		"多一条规则":   func(x *PolicyView) { x.Rules = append(x.Rules, full.Rules[1]) },
		"少一条规则":   func(x *PolicyView) { x.Rules = x.Rules[:1] },
		"授权世代不同":  func(x *PolicyView) { x.Rules = append([]Rule{}, x.Rules...); x.Rules[0].GrantGeneration++ },
		"适用设备不同":  func(x *PolicyView) { x.DeviceID = "dev-b" },
		"全量摘要不同":  func(x *PolicyView) { x.PolicyDigest = make([]byte, 32) },
		"带了上一版摘要": func(x *PolicyView) { x.ParentDigest = []byte{1, 2} },
		"成员版本不同":  func(x *PolicyView) { x.MembershipVersion++ },
	} {
		w := NewPolicyView(&full, raw, "dev-a")
		mut(&w)
		if SameView(&w, &full, raw, "dev-a") {
			t.Errorf("%s：应判为不同", name)
		}
	}
}

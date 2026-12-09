package core

import (
	"encoding/json"
	"testing"
)

// 通配写法与匹配顺序（ADR 0016）：端口越具体越优先；“全部端口”的申请只有 any/0 的规则能覆盖。
func TestMatchRuleLayers(t *testing.T) {
	rule := func(id, src, dst, proto string, port uint16) Rule {
		return Rule{RuleID: id, SrcDeviceID: src, DstDeviceID: dst, Proto: proto, DstPort: port}
	}
	all := []Rule{
		rule("default", AnyDevice, AnyDevice, ProtoAny, 0),
		rule("tcp-any", AnyDevice, AnyDevice, "tcp", 0),
		rule("to-b-22", AnyDevice, "b", "tcp", 22),
		rule("a-b-22", "a", "b", "tcp", 22),
		rule("bad-any", "a", "b", ProtoAny, 22), // any 只能配端口 0：整条不算
		rule("bad-proto", "a", "b", "icmp", 0),
	}
	cases := []struct {
		rules           []Rule
		src, dst, proto string
		port            uint16
		want            string
	}{
		{all, "a", "b", "tcp", 22, "a-b-22"},
		{all, "c", "b", "tcp", 22, "to-b-22"},
		{all, "a", "b", "tcp", 23, "tcp-any"},
		{all, "a", "b", "udp", 53, "default"},
		{all, "a", "b", ProtoAny, 0, "default"},
		{all, "a", "a", "tcp", 22, ""},       // 自己到自己
		{all, "a", "b", "tcp", 0, ""},        // tcp/0 不是合法的申请范围
		{all, "a", "b", "icmp", 0, ""},       // 协议不认识
		{all[1:], "a", "b", ProtoAny, 0, ""}, // 没有 any/0：全部端口的申请没有规则覆盖
		{all[1:], "a", "b", "udp", 53, ""},
		{all[2:], "a", "c", "tcp", 22, ""},
		{nil, "a", "b", "tcp", 22, ""},
	}
	for i, c := range cases {
		got := ""
		if r := MatchRule(c.rules, c.src, c.dst, c.proto, c.port); r != nil {
			got = r.RuleID
		}
		if got != c.want {
			t.Errorf("第 %d 例 %s→%s %s/%d: 命中 %q，预期 %q", i, c.src, c.dst, c.proto, c.port, got, c.want)
		}
	}
}

func TestRuleRelates(t *testing.T) {
	cases := []struct {
		r    Rule
		a, b string
		want bool
	}{
		{Rule{SrcDeviceID: "a", DstDeviceID: "b", Proto: "tcp", DstPort: 22}, "b", "a", true},
		{Rule{SrcDeviceID: "a", DstDeviceID: "b", Proto: "tcp", DstPort: 22}, "a", "c", false},
		{Rule{SrcDeviceID: AnyDevice, DstDeviceID: "b", Proto: "tcp", DstPort: 0}, "c", "b", true},
		{Rule{SrcDeviceID: AnyDevice, DstDeviceID: "b", Proto: "tcp", DstPort: 0}, "c", "d", false},
		{Rule{SrcDeviceID: AnyDevice, DstDeviceID: AnyDevice, Proto: ProtoAny}, "c", "d", true},
		{Rule{SrcDeviceID: AnyDevice, DstDeviceID: AnyDevice, Proto: ProtoAny}, "c", "c", false},
		{Rule{SrcDeviceID: AnyDevice, DstDeviceID: AnyDevice, Proto: ProtoAny, DstPort: 1}, "c", "d", false},
		{Rule{SrcDeviceID: "a", DstDeviceID: "b", Proto: "icmp", DstPort: 1}, "a", "b", false},
	}
	for i, c := range cases {
		if got := c.r.Relates(c.a, c.b); got != c.want {
			t.Errorf("第 %d 例: 得到 %v", i, got)
		}
	}
}

// 授权对象只接受具体端口或 any/0；tcp/0 这种“任意单个端口”只是规则的写法。
func TestGrantScope(t *testing.T) {
	for _, c := range []struct {
		proto string
		port  uint16
		want  bool
	}{{"tcp", 22, true}, {"udp", 53, true}, {ProtoAny, 0, true}, {"tcp", 0, false}, {"udp", 0, false}, {ProtoAny, 22, false}, {"icmp", 0, false}, {"", 0, false}, {"*", 0, false}} {
		if got := ValidGrantScope(c.proto, c.port); got != c.want {
			t.Errorf("%s/%d: 得到 %v", c.proto, c.port, got)
		}
	}
}

// 漏写端口不会被当成任意端口：只有明确写 "*" 才是。
func TestRulePortJSON(t *testing.T) {
	type rule struct {
		Port RulePort `json:"port"`
	}
	var r rule
	if err := json.Unmarshal([]byte(`{}`), &r); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Port.Wire(); ok {
		t.Error("没写端口却被当成合法")
	}
	for in, want := range map[string]uint16{`{"port":22}`: 22, `{"port":"*"}`: 0, `{"port":65535}`: 65535} {
		var r rule
		if err := json.Unmarshal([]byte(in), &r); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got, ok := r.Port.Wire(); !ok || got != want {
			t.Errorf("%s: 得到 %d %v", in, got, ok)
		}
		if out, _ := json.Marshal(r); string(out) != in {
			t.Errorf("%s 写回成了 %s", in, out)
		}
	}
	for _, in := range []string{`{"port":0}`, `{"port":-1}`, `{"port":65536}`, `{"port":"22"}`, `{"port":"any"}`, `{"port":1.5}`, `{"port":null}`} {
		var r rule
		if err := json.Unmarshal([]byte(in), &r); err == nil {
			if _, ok := r.Port.Wire(); ok {
				t.Errorf("%s 应当不合法", in)
			}
		}
	}
}

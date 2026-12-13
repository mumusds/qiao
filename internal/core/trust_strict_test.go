package core

import "testing"

// 严格解析：第一个值之后只许空白。多余的括号、第二个值都拒绝。
func TestStrictJSONTail(t *testing.T) {
	for _, in := range []string{`{"a":1} }`, `{"a":1}]`, `{"a":1}]garbage`, `{"a":1}{"a":2}`, `{"a":1} x`} {
		var v struct {
			A int `json:"a"`
		}
		if err := strictJSON([]byte(in), &v); err == nil {
			t.Errorf("%q 被接受", in)
		}
	}
	var v struct {
		A int `json:"a"`
	}
	if err := strictJSON([]byte("{\"a\":1}\n \t"), &v); err != nil || v.A != 1 {
		t.Errorf("尾部只有空白应接受: %v", err)
	}
}

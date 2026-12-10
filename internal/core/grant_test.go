package core

import (
	"strings"
	"testing"
)

// 申请说明（UX-02）是可选字段：没有说明的申请编码与加这个字段之前逐字节相同，旧对象照常验签。
func TestAccessRequestNoteOptional(t *testing.T) {
	req := AccessRequest{NetworkID: "net-1", Generation: 1, RequestID: "req-1", Revision: 1, SrcDeviceID: "dev-a", DstDeviceID: "dev-b",
		Proto: "tcp", Port: 22, RuleID: "r1", GrantGeneration: 1, IssuedAt: 100, ExpiresAt: 200}
	keys := func(r AccessRequest) map[any]any {
		raw, err := encMode.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var m map[any]any
		if err := decMode.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := keys(req); len(m) != 14 || m[uint64(15)] != nil {
		t.Fatalf("没有说明时编码出了 %d 个键：%v", len(m), m)
	}
	req.Note = "部署新版本"
	if m := keys(req); m[uint64(15)] != "部署新版本" {
		t.Fatalf("说明没有编码进键 15：%v", m)
	}
	if err := req.Validate(); err != nil {
		t.Fatal(err)
	}
	req.Note = strings.Repeat("字", MaxNoteRunes+1)
	if req.Validate() == nil {
		t.Fatal("超过 200 个字符的说明通过了校验")
	}
	req.Note = "\xff"
	if req.Validate() == nil {
		t.Fatal("不是 UTF-8 的说明通过了校验")
	}
}

package main

import (
	"errors"
	"testing"

	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/ipc"
)

// TestExpectStaleCard：CLI 与托盘看着同一张卡片（修订号与卡片摘要）。卡片之后变了（来源端改了申请，或对端改了名），
// 按旧卡片的操作被拒（conflict），后到的一方须重新查看（OPS-02、T22）。
func TestExpectStaleCard(t *testing.T) {
	d := &daemon{names: map[string]string{"dev-a": "甲"}}
	r := &grants.Row{RequestID: "q-1", Peer: "dev-a", Revision: 2, Digest: "abcd"}
	seen := ipc.Op{ExpectRevision: 2, ExpectDigest: cardDigest(r, "甲")}
	if err := d.expect(r, seen, true); err != nil {
		t.Fatalf("与所见一致却被拒: %v", err)
	}
	conflict := func(name string, err error) {
		t.Helper()
		var e *ipc.Error
		if !errors.As(err, &e) || e.Code != ipc.CodeConflict {
			t.Errorf("%s：得到 %v，应为 conflict", name, err)
		}
	}
	conflict("来源端改了申请（修订号变了）", d.expect(r, ipc.Op{ExpectRevision: 1, ExpectDigest: seen.ExpectDigest}, true))
	d.names["dev-a"] = "乙"
	conflict("对端改了名（卡片摘要变了）", d.expect(r, seen, true))
	var e *ipc.Error
	if err := d.expect(r, ipc.Op{}, true); !errors.As(err, &e) || e.Code != ipc.CodeBadRequest {
		t.Errorf("批准不带所见卡片: %v", err)
	}
	if err := d.expect(r, ipc.Op{}, false); err != nil {
		t.Errorf("拒绝、撤回可以不带所见卡片: %v", err)
	}
}

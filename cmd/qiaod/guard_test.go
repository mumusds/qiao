package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/mumusds/qiao/internal/hostnet"
)

// fakeNft 模拟内核里的 qiao_guard 表：present 为真时 list 返回装入的那份规则对应的 JSON。
type fakeNft struct {
	present, failApply bool
	applies            int
}

func (f *fakeNft) run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "-f" {
		f.applies++
		if f.failApply {
			return nil, errors.New("nft: Operation not permitted")
		}
		f.present = strings.Contains(stdin, "drop")
		return nil, nil
	}
	if !f.present {
		return nil, errors.New("Error: No such file or directory")
	}
	rule := `{"rule":{"chain":"%s","expr":[{"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":"qiao0"}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"10.77.0.0","len":24}}}},{"counter":{}},{"drop":null}]}}`
	chain := `{"chain":{"name":"%s","hook":"%s","policy":"accept"}}`
	var parts []string
	for _, h := range []string{"output", "forward"} {
		parts = append(parts, strings.ReplaceAll(chain, "%s", h), strings.ReplaceAll(rule, "%s", h))
	}
	in := `{"rule":{"chain":"input","expr":[{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":{"set":["lo","qiao0"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"%s"}},"right":{"prefix":{"addr":"10.77.0.0","len":24}}}},{"counter":{}},{"drop":null}]}}`
	parts = append(parts, strings.ReplaceAll(chain, "%s", "input"), strings.ReplaceAll(in, "%s", "daddr"), strings.ReplaceAll(in, "%s", "saddr"))
	return []byte(`{"nftables":[` + strings.Join(parts, ",") + `]}`), nil
}

// CL-04、发布阻断项：出站保护在运行中被别的工具清掉时重装；装不回去就暂停全部业务，装回后自动放开。
func TestGuardRecheck(t *testing.T) {
	nft := &fakeNft{present: true}
	d := &daemon{log: slog.New(slog.NewTextHandler(io.Discard, nil)), nft: nft.run,
		guard: hostnet.GuardConfig{TunName: "qiao0", Overlay: netip.MustParsePrefix("10.77.0.0/24")}}
	ctx := context.Background()
	if d.checkGuard(ctx) || d.halt() != "" || nft.applies != 0 {
		t.Fatalf("保护完好时不应有动作：halt=%q applies=%d", d.halt(), nft.applies)
	}
	nft.present = false // nft flush ruleset
	if d.checkGuard(ctx) || d.halt() != "" || nft.applies != 1 || !nft.present {
		t.Fatalf("被清掉后应重装且不暂停业务：halt=%q applies=%d present=%v", d.halt(), nft.applies, nft.present)
	}
	nft.present, nft.failApply = false, true
	if !d.checkGuard(ctx) || d.halt() == "" {
		t.Fatal("装不回去时应暂停全部业务")
	}
	if d.checkGuard(ctx) {
		t.Fatal("状态没变时不应再报告变化")
	}
	nft.failApply = false
	if !d.checkGuard(ctx) || d.halt() != "" || !nft.present {
		t.Fatalf("装回后应恢复：halt=%q", d.halt())
	}
}

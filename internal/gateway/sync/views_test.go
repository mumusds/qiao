package sync_test

import (
	"bytes"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
)

func contains(list [][]byte, raw []byte) bool {
	for _, x := range list {
		if bytes.Equal(x, raw) {
			return true
		}
	}
	return false
}

func names(w *world, resp *control.SyncResponse) map[string]string {
	out := map[string]string{}
	for _, raw := range resp.Names {
		var n core.DeviceName
		if err := core.Verify(raw, w.trust.NetworkID, w.trust.Resolver(), &n); err != nil {
			w.t.Fatalf("下发的显示名对象验不过: %v", err)
		}
		out[n.DeviceID] = n.Name
	}
	return out
}

// ADR 0008、X05：目录开启时端点拿到全网成员的绑定与名称；关闭后只有与自己有规则的设备。
// 无论开关，目录都不含策略，候选地址仍只按规则给。
func TestDirectorySwitch(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enrollDevice("开发笔记本"), w.enrollDevice("推理机"), w.enrollDevice("财务终端")
	w.publish(1, rule(a, b, "tcp", 22))
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	w.sync(b)
	w.now = w.now.Add(time.Second)

	resp := w.sync(a)
	if !hasPeers(resp, b) || len(resp.Directory) != 1 || !contains(resp.Directory, c.raw) {
		t.Fatalf("目录开启: 对端 %d 目录 %d", len(resp.Peers), len(resp.Directory))
	}
	// 名称对象里也有本机自己的（UX-01：本机名取签名的名称对象）。
	if got := names(w, resp); got[b.id] != "推理机" || got[c.id] != "财务终端" || got[a.id] != "开发笔记本" || len(got) != 3 {
		t.Errorf("名称 %v", got)
	}
	seen := map[string]int64{}
	for _, p := range resp.Presence {
		seen[p.DeviceID] = p.LastSync
	}
	if seen[b.id] == 0 || seen[c.id] != 0 || len(seen) != 2 {
		t.Errorf("在线提示 %v：b 同步过，c 没有", seen)
	}
	// 没有交给同步服务隧道状态时不报；交了以后按网关隧道的已建立会话报 up / down。
	for _, p := range resp.Presence {
		if p.Tunnel != "" {
			t.Errorf("没有隧道状态来源时 %s 的 tunnel = %q", p.DeviceID, p.Tunnel)
		}
	}
	w.syn.SetEstablished(func() []netip.Addr { return []netip.Addr{b.ip} })
	tun := map[string]string{}
	for _, p := range w.sync(a).Presence {
		tun[p.DeviceID] = p.Tunnel
	}
	if tun[b.id] != control.PresenceTunnelUp || tun[c.id] != control.PresenceTunnelDown {
		t.Errorf("隧道状态 %v：b 应为 up，c 应为 down", tun)
	}
	if w.syn.Allowed(a.ip, c.ip) || w.syn.Allowed(c.ip, a.ip) {
		t.Error("目录让没有规则的设备拿到了彼此的候选地址")
	}

	w.syn.SetDirectory(false)
	w.now = w.now.Add(time.Second)
	resp = w.sync(a)
	if !hasPeers(resp, b) || len(resp.Directory) != 0 || len(resp.Presence) != 1 {
		t.Errorf("目录关闭: 对端 %d 目录 %d 在线提示 %d", len(resp.Peers), len(resp.Directory), len(resp.Presence))
	}
	if got := names(w, resp); len(got) != 2 || got[b.id] != "推理机" {
		t.Errorf("目录关闭后的名称 %v", got)
	}
	// c 与谁都没有规则：关闭后除了自己的名称，什么都看不到。
	w.now = w.now.Add(time.Second)
	if resp = w.sync(c); len(resp.Peers)+len(resp.Directory)+len(resp.Presence) != 0 || len(names(w, resp)) != 1 || names(w, resp)[c.id] == "" {
		t.Errorf("无关设备仍看到了别人: %+v", resp)
	}
}

// 网关不接受“签的是另一个名字”或别人签的显示名对象。
func TestIssueChecksNameObject(t *testing.T) {
	w := newWorld(t)
	d, e, raw := w.request("推理机")
	iss, err := w.adm.Approve(ctx, raw, e.VirtualIP, core.KeyFingerprint(d.auth.Public()))
	if err != nil {
		t.Fatal(err)
	}
	other, e2, raw2 := w.request("财务终端")
	iss2, err := w.adm.Approve(ctx, raw2, e2.VirtualIP, core.KeyFingerprint(other.auth.Public()))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.enr.Issue(ctx, e.ID, iss.Binding, iss.CertPEM, iss2.Name); err == nil {
		t.Fatal("接受了别的设备的显示名对象")
	}
	if err := w.enr.Issue(ctx, e.ID, iss.Binding, iss.CertPEM, flip(iss.Name, 3)); err == nil {
		t.Fatal("接受了被改动的显示名对象")
	}
	if err := w.enr.Issue(ctx, e.ID, iss.Binding, iss.CertPEM, iss.Name); err != nil {
		t.Fatal(err)
	}
}

// 在线状态：阈值内在线，超过为陈旧，从未同步为未知；没有“离线”。三态取自设备签名的确认。
func TestDevicesPresenceAndTriState(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.enrollDevice("甲"), w.enrollDevice("乙"), w.enrollDevice("丙")
	// 端点只经签名器的一组拿到自己的视图（ADR 0026）：策略由管理端签，签名器交给网关。
	ver := w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	if _, err := w.syn.PushState(ctx, w.issue(w.signer())); err != nil {
		t.Fatal(err)
	}
	w.syn.SetStaleAfter(30 * time.Second)
	w.sync(a)
	ack := func(d *device, applied bool, reason string) {
		raw, err := core.Sign(d.auth, core.PolicyAck{NetworkID: w.trust.NetworkID, DeviceID: d.id, PolicyVersion: ver, Applied: applied, Reason: reason, IssuedAt: w.now.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.syn.RecordAck(ctx, d.id, raw); err != nil {
			t.Fatal(err)
		}
	}
	ack(a, true, "")
	w.now = w.now.Add(40 * time.Second)
	w.sync(b)
	ack(b, false, "nftables 不可用")
	list, err := w.syn.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]gwsync.Device{}
	for _, d := range list {
		by[d.DeviceID] = d
	}
	if x := by[a.id]; x.Presence != gwsync.PresenceStale || !x.Effective() || x.Failed() || x.Name != "甲" || x.Delivered != ver {
		t.Errorf("甲: %+v", x)
	}
	if x := by[b.id]; x.Presence != gwsync.PresenceOnline || x.Effective() || !x.Failed() || x.AckReason != "nftables 不可用" {
		t.Errorf("乙: %+v", x)
	}
	if x := by[c.id]; x.Presence != gwsync.PresenceUnknown || x.Effective() || x.Failed() || x.Delivered != 0 || x.Published != ver {
		t.Errorf("丙: %+v", x)
	}
	if by[a.id].Fingerprint != core.KeyFingerprint(a.auth.Public()) || by[a.id].CertFingerprint == "" || by[a.id].CertFingerprint == by[a.id].Fingerprint {
		t.Errorf("指纹: %+v", by[a.id])
	}
	pv, err := w.syn.Policy(ctx)
	if err != nil || pv.Version != ver || len(pv.Rules) != 1 || pv.Rules[0].SrcName != "甲" || pv.Rules[0].DstName != "乙" {
		t.Errorf("策略视图 %+v %v", pv, err)
	}
}

func rulesJSON(s string) []byte { return []byte(`{"rules":[` + s + `]}`) }

// X03：草稿只是意图；基于同一状态并发提交只有一方成功，另一方得到冲突与对方的内容。
func TestDrafts(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.publish(1, rule(a, b, "tcp", 22))
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"未知设备": `{"src":"甲","dst":"没有这台","proto":"tcp","port":22}`, "自己到自己": `{"src":"甲","dst":"甲","proto":"tcp","port":22}`,
		"协议": `{"src":"甲","dst":"乙","proto":"icmp","port":22}`, "端口": `{"src":"甲","dst":"乙","proto":"tcp","port":0}`,
		"时长": `{"src":"甲","dst":"乙","proto":"tcp","port":22,"max":"forever"}`, "多余字段": `{"src":"甲","dst":"乙","proto":"tcp","port":22,"allow_all":true}`,
		"重复": `{"src":"甲","dst":"乙","proto":"tcp","port":22},{"src":"` + a.id + `","dst":"乙","proto":"tcp","port":22}`,
	} {
		if _, err := w.syn.ParseDraft(rulesJSON(body)); !errors.Is(err, gwsync.ErrDraftInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	rules, err := w.syn.ParseDraft(rulesJSON(`{"src":"` + a.id + `","dst":"乙","proto":"tcp","port":443,"max":"8h"}`))
	if err != nil || rules[0].Src != "甲" {
		t.Fatalf("解析: %+v %v", rules, err)
	}
	head, _ := w.syn.DraftHead(ctx)
	if head != (gwsync.Head{Version: 1}) {
		t.Fatalf("初始 Head %v", head)
	}

	// 两人基于同一个 Head 并发提交。
	other, _ := w.syn.ParseDraft(rulesJSON(`{"src":"乙","dst":"甲","proto":"udp","port":53}`))
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, rs := range [][]control.DraftRule{rules, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = w.syn.SubmitDraft(ctx, head, rs, "", []string{"p@x.test", "q@x.test"}[i])
		}()
	}
	wg.Wait()
	var ce *gwsync.ConflictError
	okN := 0
	for _, e := range errs {
		if e == nil {
			okN++
		} else if !errors.As(e, &ce) {
			t.Fatalf("意外的错误 %v", e)
		}
	}
	if okN != 1 || ce == nil || ce.Other == nil || len(ce.Lines) != 1 || ce.Head.DraftID != ce.Other.ID {
		t.Fatalf("并发提交: 成功 %d，冲突 %+v", okN, ce)
	}
	// 已发布的策略没有因为草稿而改变。
	if v, _ := w.syn.PublishedVersion(ctx); v != 1 {
		t.Errorf("草稿改变了已发布的版本: %d", v)
	}
	// 看过对方的草稿后，按新的 Head 重提可以成功。
	d2, err := w.syn.SubmitDraft(ctx, ce.Head, other, "合并后重提", "q@x.test")
	if err != nil {
		t.Fatal(err)
	}

	// 发布了新版本：基线落后的草稿过期；按旧 Head 提交得到冲突与当前已发布的规则。
	w.publish(2, rule(a, b, "tcp", 22), rule(a, b, "tcp", 443))
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := w.syn.Draft(ctx, d2.ID)
	if !got.Stale {
		t.Error("基线落后的草稿没有标为过期")
	}
	_, err = w.syn.SubmitDraft(ctx, gwsync.Head{Version: 1, DraftID: d2.ID}, rules, "", "p@x.test")
	if !errors.As(err, &ce) || ce.Other != nil || len(ce.Lines) != 2 || ce.Head.Version != 2 {
		t.Fatalf("版本变化后的冲突: %v %+v", err, ce)
	}

	// 处理：只在待处理时成功一次。
	if err := w.syn.ResolveDraft(ctx, d2.ID, gwsync.DraftRejected, "admin", "基线已过期", 0); err != nil {
		t.Fatal(err)
	}
	if err := w.syn.ResolveDraft(ctx, d2.ID, gwsync.DraftSigned, "admin", "", 3); !errors.Is(err, gwsync.ErrDraftState) {
		t.Errorf("重复处理: %v", err)
	}
	if err := w.syn.ResolveDraft(ctx, 9999, gwsync.DraftSigned, "admin", "", 3); !errors.Is(err, gwsync.ErrNoDraft) {
		t.Errorf("不存在的草稿: %v", err)
	}
	rm, add := gwsync.DiffLines([]string{"a", "b"}, []string{"b", "c"})
	if len(rm) != 1 || rm[0] != "a" || len(add) != 1 || add[0] != "c" {
		t.Errorf("差异 %v %v", rm, add)
	}
}

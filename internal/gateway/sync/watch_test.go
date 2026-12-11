package sync_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
)

// TestWatch：状态提示（GW-03“常规推送”，NFR-03）。网关序号更大时马上答；否则挂着，新的一组状态入库即答；
// 同一组重复上传不叫醒；被撤销的设备、别的动作的凭据不能挂；HTTP 接口答 JSON。
func TestWatch(t *testing.T) {
	w := newWorld(t)
	a, c := w.enrollDevice("甲"), w.enrollDevice("丙")
	w.adminPolicy(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	sg := w.signer()
	watchAuth := func(d *device) []byte {
		return w.auth(d, func(r *core.DeviceRequest) { r.Action = control.ActionWatch })
	}
	type result struct {
		seq uint64
		err error
	}
	// start 在协程里挂一次；凭据在调用方协程里签（测试的随机数计数器不加锁）。
	start := func(cctx context.Context, d *device, known uint64) chan result {
		raw := watchAuth(d)
		out := make(chan result, 1)
		go func() {
			seq, err := w.syn.Watch(cctx, raw, known)
			out <- result{seq, err}
		}()
		return out
	}
	pending := func(ch chan result, what string) {
		t.Helper()
		select {
		case r := <-ch:
			t.Fatalf("%s：不该答复，却答了 %d %v", what, r.seq, r.err)
		case <-time.After(300 * time.Millisecond):
		}
	}
	answered := func(ch chan result, what string) result {
		t.Helper()
		select {
		case r := <-ch:
			return r
		case <-time.After(5 * time.Second):
			t.Fatalf("%s：5 秒内没有答复", what)
			return result{}
		}
	}

	// 还没有任何状态：序号 0，挂着。
	cctx, cancel := context.WithCancel(ctx)
	ch := start(cctx, a, 0)
	pending(ch, "没有状态时")
	b1 := w.issue(sg)
	if _, err := w.syn.PushState(ctx, b1); err != nil {
		t.Fatal(err)
	}
	s1 := w.proofOf(b1).Sequence
	if r := answered(ch, "第一组入库后"); r.err != nil || r.seq != s1 {
		t.Fatalf("第一组入库后答 %d %v，预期 %d", r.seq, r.err, s1)
	}
	cancel()

	// 设备落后：马上答。
	if seq, err := w.syn.Watch(ctx, watchAuth(a), s1-1); err != nil || seq != s1 {
		t.Fatalf("落后的设备应马上得到 %d：%d %v", s1, seq, err)
	}

	// 已是最新：挂着；撤销丙、新的一组入库后马上答。
	cctx, cancel = context.WithCancel(ctx)
	defer cancel()
	ch = start(cctx, a, s1)
	pending(ch, "已是最新时")
	if err := w.adm.Revoke(ctx, c.id); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(time.Minute)
	b2 := w.issue(sg)
	t0 := time.Now()
	if _, err := w.syn.PushState(ctx, b2); err != nil {
		t.Fatal(err)
	}
	s2 := w.proofOf(b2).Sequence
	if r := answered(ch, "撤销入库后"); r.err != nil || r.seq != s2 || s2 <= s1 {
		t.Fatalf("撤销入库后答 %d %v，预期 %d（之前 %d）", r.seq, r.err, s2, s1)
	}
	if d := time.Since(t0); d > time.Second {
		t.Errorf("入库后 %v 才答复", d)
	}

	// 同一组重复上传：序号没涨，不叫醒；设备断开时返回。
	ch = start(cctx, a, s2)
	if _, err := w.syn.PushState(ctx, b2); err != nil {
		t.Fatal(err)
	}
	pending(ch, "同一组重复上传后")
	cancel()
	if r := answered(ch, "设备断开后"); !errors.Is(r.err, context.Canceled) {
		t.Errorf("设备断开后应返回取消：%d %v", r.seq, r.err)
	}

	// 被撤销的丙不能挂；同步用的凭据不能拿来挂。
	if _, err := w.syn.Watch(ctx, watchAuth(c), 0); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Errorf("被撤销的设备挂提示: %v", err)
	}
	if _, err := w.syn.Watch(ctx, w.auth(a, nil), 0); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Errorf("同步凭据挂提示: %v", err)
	}

	// HTTP：落后时马上答 JSON；凭据无效 401。
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := w.enr.Mux(log)
	w.syn.Register(mux, log, w.enr.CheckAdmin)
	post := func(req control.WatchRequest) (int, []byte) {
		body, _ := json.Marshal(req)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, control.PathWatch, bytes.NewReader(body)))
		return rec.Code, rec.Body.Bytes()
	}
	code, body := post(control.WatchRequest{Auth: watchAuth(a), Sequence: s1})
	var wr control.WatchResponse
	if code != http.StatusOK || json.Unmarshal(body, &wr) != nil || wr.Sequence != s2 {
		t.Errorf("HTTP 状态提示: %d %s", code, body)
	}
	if code, body := post(control.WatchRequest{Auth: watchAuth(c), Sequence: 0}); code != http.StatusUnauthorized {
		t.Errorf("被撤销设备经 HTTP 挂提示: %d %s", code, body)
	}

	// 关停时叫醒挂着的请求，各自答当前序号。
	ch = start(ctx, a, s2)
	pending(ch, "关停之前")
	w.syn.WakeWatchers()
	if r := answered(ch, "关停叫醒后"); r.err != nil || r.seq != s2 {
		t.Errorf("关停叫醒后答 %d %v", r.seq, r.err)
	}
}

package sync_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/keystore"
)

// 同一份全网证明再推一次（不带各设备的视图）不动网关已存的证明与视图：/v1/state 没有调用凭据，
// 拿到全网证明原文的人不能借此让设备取不到状态。更新的一轮照常整体替换。
func TestPushStateReplayKeepsViews(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	good := w.issue(sg)
	if _, err := w.syn.PushState(ctx, good); err != nil {
		t.Fatal(err)
	}
	bare := good
	bare.Views = nil
	if _, err := w.syn.PushState(ctx, bare); err != nil {
		t.Fatalf("重推同一份: %v", err)
	}
	for _, d := range []*device{a, b} {
		if resp := w.sync(d); !sameBundle(resp, good, d) {
			t.Fatalf("重推之后 %s 取不到自己的证明与视图", d.id)
		}
	}
	w.now = w.now.Add(time.Minute)
	next := w.issue(sg)
	if _, err := w.syn.PushState(ctx, next); err != nil {
		t.Fatal(err)
	}
	if resp := w.sync(a); !sameBundle(resp, next, a) {
		t.Fatal("更新的一轮没有替换视图")
	}
}

// 一台设备至多挂两个状态提示请求，占不满全部名额；别的设备不受影响。
func TestWatchPerDeviceCap(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	watch := func(d *device) []byte {
		return w.auth(d, func(r *core.DeviceRequest) { r.Action = control.ActionWatch })
	}
	c, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		auth := watch(a)
		go func() {
			defer wg.Done()
			if _, err := w.syn.Watch(c, auth, 0); !errors.Is(err, context.Canceled) {
				t.Errorf("挂起的请求: %v", err)
			}
		}()
	}
	// 等两个都挂上（探测的请求自己也占一个名额，所以先让出时间）：第三个被拒即说明名额已占。
	time.Sleep(300 * time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for {
		c3, cancel3 := context.WithTimeout(ctx, 50*time.Millisecond)
		_, err := w.syn.Watch(c3, watch(a), 0)
		cancel3()
		if errors.Is(err, gwsync.ErrBusy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("同一设备的第三个挂起请求没有被拒: %v", err)
		}
	}
	cb, cancelB := context.WithTimeout(ctx, 50*time.Millisecond)
	if _, err := w.syn.Watch(cb, watch(b), 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("另一台设备应能照常挂起: %v", err)
	}
	cancelB()
	cancel()
	wg.Wait()
	// 名额随请求结束归还。
	c4, cancel4 := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel4()
	if _, err := w.syn.Watch(c4, watch(a), 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("名额没有归还: %v", err)
	}
}

// 审计上传：每台设备按频率限速、按留存批数封顶；超出时不收也不记，别的设备不受影响（AUD-04、GW-06）。
func TestAuditUploadLimits(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	up := func(d *device, raw []byte) error {
		_, err := w.syn.AuditUpload(ctx, w.auth(d, func(r *core.DeviceRequest) { r.Action = control.ActionAuditUpload }), [][]byte{raw})
		return err
	}
	w.syn.SetAuditLimits(2, time.Minute, 0)
	var prev []byte
	for i := uint64(1); i <= 2; i++ {
		raw := w.batch(a, "qa", i, i, prev, nil, ev(core.AuditRequestSent, "out", fmt.Sprintf("r%d", i), b.id))
		if err := up(a, raw); err != nil {
			t.Fatalf("第 %d 次: %v", i, err)
		}
		prev = raw
	}
	third := w.batch(a, "qa", 3, 3, prev, nil, ev(core.AuditRequestSent, "out", "r3", b.id))
	if err := up(a, third); !errors.Is(err, gwsync.ErrAuditBusy) {
		t.Fatalf("超过频率: %v", err)
	}
	if err := up(b, w.batch(b, "qb", 1, 1, nil, nil, ev(core.AuditRequestReceived, "in", "r1", a.id))); err != nil {
		t.Fatalf("另一台设备: %v", err)
	}
	w.now = w.now.Add(2 * time.Minute)
	w.syn.SetAuditLimits(100, time.Minute, 2) // 留存上限 2 批：已有 2 批，再来不收
	if err := up(a, third); !errors.Is(err, gwsync.ErrAuditBusy) {
		t.Fatalf("超过留存上限: %v", err)
	}
	if rej, _ := w.syn.AuditRejects(ctx, 10); len(rej) != 0 {
		t.Errorf("超限不应留拒收记录: %+v", rej)
	}
	// 过了保留期清理之后又收得进。
	w.now = w.now.Add(31 * 24 * time.Hour)
	if err := w.syn.PruneAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := up(a, third); err != nil {
		t.Fatalf("清理之后: %v", err)
	}
}

// 乱填的设备凭据不能让网关一直重算成员视图：刷新没用之后，同类刷新至少隔一秒；刚签发的设备仍然一来就认得。
func TestAuthRefreshIsThrottled(t *testing.T) {
	w := newWorld(t)
	a := w.enrollDevice("甲")
	w.sync(a) // 刚签发、视图还没刷新：验不过时刷新一次即通过
	start := time.Now()
	for i := 0; i < 3; i++ {
		if _, _, err := w.syn.Sync(ctx, []byte("不是凭据")); !errors.Is(err, gwsync.ErrDeviceAuth) {
			t.Fatalf("乱填的凭据: %v", err)
		}
	}
	if d := time.Since(start); d < 1500*time.Millisecond {
		t.Errorf("三次乱填的凭据只用了 %v：后两次的刷新应各隔一秒", d)
	}
	b := w.enrollDevice("乙")
	w.sync(b)
	start = time.Now()
	c := w.enrollDevice("丙")
	w.sync(c)
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Errorf("上一次刷新有用之后，新设备不该再等：用了 %v", d)
	}
}

// 库写不进时，管理调用得到的是 503 存储故障，不是“管理凭据无效”：操作者该去看磁盘，而不是密钥与时钟（T12）。
func TestAdminCallStorageFaultIsNot401(t *testing.T) {
	w := newWorld(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := w.enr.Mux(log)
	w.syn.Register(mux, log, w.enr.CheckAdmin)
	call := func() (int, control.APIError) {
		payload := []byte(`{}`)
		body, _ := json.Marshal(control.AdminEnvelope{Auth: w.adminAuth(control.ActionDrafts, payload), Payload: payload})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, control.PathAdminDrafts, bytes.NewReader(body)))
		var ae control.APIError
		_ = json.Unmarshal(rec.Body.Bytes(), &ae)
		return rec.Code, ae
	}
	if code, ae := call(); code != http.StatusOK {
		t.Fatalf("正常时: %d %s", code, ae.Code)
	}
	if err := w.db.View(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, `pragma query_only = 1`); return err }); err != nil {
		t.Fatal(err)
	}
	if code, ae := call(); code != http.StatusServiceUnavailable || ae.Code != control.CodeStorage {
		t.Errorf("库写不进时管理调用: %d %s，预期 503 %s", code, ae.Code, control.CodeStorage)
	}
}

// 名称 "*" 在策略里是任意设备：不让设备叫这个名字。名称等于另一台设备编号的，草稿里按编号指代它。
func TestNamesThatReadAsSomethingElse(t *testing.T) {
	w := newWorld(t)
	a := w.enrollDevice("甲")
	auth, _ := keystore.Generate(core.PurposeDeviceAuth)
	audit, _ := keystore.Generate(core.PurposeDeviceAudit)
	tun, _ := keystore.GenerateTunnel()
	invite, _, err := w.enr.CreateInvite(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := core.Sign(auth, core.EnrollmentRequest{NetworkID: w.trust.NetworkID, Challenge: core.EnrollChallenge(invite),
		RequestedName: " * ", TunnelPublicKey: tun.Public(), AuthPublicKey: auth.Public(), AuditPublicKey: audit.Public(), CreatedAt: w.now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.enr.Enroll(ctx, invite, raw); !errors.Is(err, enroll.ErrBadRequest) {
		t.Fatalf("名称为 * 的入网申请: %v", err)
	}
	b := w.enrollDevice(a.id) // 乙的名称是甲的设备编号
	if err := w.syn.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	rules, err := w.syn.ParseDraft([]byte(fmt.Sprintf(`{"rules":[{"src":%q,"dst":%q,"proto":"tcp","port":22}]}`, b.id, a.id)))
	if err != nil {
		t.Fatal(err)
	}
	if rules[0].Src != b.id || rules[0].Dst != "甲" {
		t.Errorf("草稿里的指代 %q → %q，预期乙按编号、甲按名称", rules[0].Src, rules[0].Dst)
	}
	// 存下来的草稿再读一遍仍是同一对设备（预填、重新提交不改变规则指向）。
	body, _ := json.Marshal(control.DraftFile{Rules: rules})
	again, err := w.syn.ParseDraft(body)
	if err != nil || again[0].Src != b.id || again[0].Dst != "甲" {
		t.Errorf("再读一遍 %+v %v", again, err)
	}
}

// 按来源限速的键：IPv4 是整个地址，IPv6 归并到 /64。
func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7:1234":             "192.0.2.7",
		"[2001:db8:1:2:aaaa::1]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb::9]:5":   "2001:db8:1:2::/64",
		"[2001:db8:1:3::1]:5":        "2001:db8:1:3::/64",
		"[::ffff:192.0.2.7]:80":      "192.0.2.7",
		"[fe80::1%eth0]:80":          "fe80::/64",
		"不是地址":                       "不是地址",
	} {
		if got := enroll.SourceKey(in); got != want {
			t.Errorf("SourceKey(%q) = %q，预期 %q", in, got, want)
		}
	}
}

// 设备放弃申请或被拒后密钥是保留的：同一把授权公钥拿新邀请再申请，旧的未签发申请让位；已签发的不让。
func TestReEnrollWithNewInvite(t *testing.T) {
	w := newWorld(t)
	again := func(d *device, name string) (*enroll.Enrollment, error) {
		tun, err := keystore.GenerateTunnel()
		if err != nil {
			t.Fatal(err)
		}
		invite, _, err := w.enr.CreateInvite(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := core.Sign(d.auth, core.EnrollmentRequest{NetworkID: w.trust.NetworkID, Challenge: core.EnrollChallenge(invite),
			RequestedName: name, TunnelPublicKey: tun.Public(), AuthPublicKey: d.auth.Public(), AuditPublicKey: d.audit.Public(), CreatedAt: w.now.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return w.enr.Enroll(ctx, invite, raw)
	}
	// 被拒绝后重新申请：新申请待批准，名称与地址可沿用。
	d, e, _ := w.request("甲")
	if err := w.enr.Reject(ctx, e.ID, "指纹不符"); err != nil {
		t.Fatal(err)
	}
	e2, err := again(d, "甲")
	if err != nil || e2.State != enroll.StatePending || e2.ID == e.ID {
		t.Fatalf("被拒后重新申请：%+v %v", e2, err)
	}
	// 待批准时换邀请再申请（设备放弃过）：旧申请让位。
	e3, err := again(d, "甲")
	if err != nil || e3.State != enroll.StatePending || e3.ID == e2.ID {
		t.Fatalf("放弃后重新申请：%+v %v", e3, err)
	}
	if p, err := w.enr.Pending(ctx); err != nil || len(p) != 1 || p[0].ID != e3.ID {
		t.Fatalf("旧申请应已让位：%+v %v", p, err)
	}
	// 已签发的设备拿新邀请：不让位。
	issued := w.enrollDevice("乙")
	if _, err := again(issued, "乙二"); !errors.Is(err, enroll.ErrInviteInvalid) {
		t.Fatalf("已签发设备换邀请：%v", err)
	}
}

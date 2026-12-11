package sync_test

import (
	"bytes"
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

// 设备上报的程序版本与退网申请（L152、CL-06、L343；ADR 0028）：版本只收合规的写法、只记在册设备的；
// 退网申请须由该设备签署、动作是 device.leave；撤销之后不再列出，被撤销的设备不能再申请。
func TestLeaveAndVersion(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: "*", Dst: "*", Proto: "any", Port: core.RulePortAny})
	sg := w.signer()
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := w.enr.Mux(log)
	w.syn.Register(mux, log, w.enr.CheckAdmin)
	post := func(path string, v any) (int, []byte) {
		t.Helper()
		body, _ := json.Marshal(v)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
		return rec.Code, rec.Body.Bytes()
	}
	devs := func() map[string]gwsync.Device {
		t.Helper()
		list, err := w.syn.Devices(ctx)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]gwsync.Device{}
		for _, d := range list {
			m[d.DeviceID] = d
		}
		return m
	}

	// 版本：经同步上报；没报（回退到早于版本上报的程序）或写法不合规的记为未上报，不保留上一次的
	report := func(v string) {
		t.Helper()
		if code, body := post(control.PathSync, control.SyncRequest{Auth: w.auth(a, nil), Version: v}); code != http.StatusOK {
			t.Fatalf("同步：%d %s", code, body)
		}
	}
	report("v1.0.0-rc.1")
	if v := devs()[a.id].Version; v != "v1.0.0-rc.1" {
		t.Errorf("上报的版本：%q", v)
	}
	for _, bad := range []string{"", "v1 <b>", "-v1", string(make([]byte, 65))} {
		report(bad)
		if v := devs()[a.id].Version; v != "" {
			t.Errorf("上报 %q 之后版本应为未上报，却是 %q", bad, v)
		}
		report("v1.0.0-rc.1")
	}
	if v := devs()[b.id].Version; v != "" {
		t.Errorf("乙没有上报，版本却是 %q", v)
	}
	// 凭据不对的同步不记版本
	post(control.PathSync, control.SyncRequest{Auth: w.auth(b, func(r *core.DeviceRequest) { r.DeviceID = a.id }), Version: "v9.9.9"})
	if v := devs()[a.id].Version; v != "v1.0.0-rc.1" {
		t.Errorf("凭据不对的同步改了版本：%q", v)
	}
	if err := w.syn.RecordVersion(ctx, "no-such-device", "v1.0.0"); err != nil {
		t.Errorf("不在册的设备：%v", err)
	}

	// 退网：动作不对、别的设备签的都拒绝
	leaveAuth := func(d *device) []byte {
		return w.auth(d, func(r *core.DeviceRequest) { r.Action = control.ActionLeave })
	}
	if _, err := w.syn.Leave(ctx, w.auth(b, nil)); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Errorf("同步动作的凭据申请退网：%v", err)
	}
	if code, _ := post(control.PathLeave, control.LeaveRequest{Auth: w.auth(a, func(r *core.DeviceRequest) { r.Action = control.ActionLeave; r.DeviceID = b.id })}); code != http.StatusUnauthorized {
		t.Errorf("甲签署的乙的退网申请：%d", code)
	}
	if ls, _ := w.syn.Leaves(ctx); len(ls) != 0 {
		t.Fatalf("还没有合法申请，却列出了 %v", ls)
	}
	if code, body := post(control.PathLeave, control.LeaveRequest{Auth: leaveAuth(b)}); code != http.StatusOK {
		t.Fatalf("乙申请退网：%d %s", code, body)
	}
	first := w.now.Unix()
	w.now = w.now.Add(time.Minute)
	if _, err := w.syn.Leave(ctx, leaveAuth(b)); err != nil { // 重复申请只更新时刻
		t.Fatal(err)
	}
	ls, err := w.syn.Leaves(ctx)
	if err != nil || len(ls) != 1 || ls[0].DeviceID != b.id || ls[0].RequestedAt == first {
		t.Fatalf("退网申请：%v %v", ls, err)
	}
	if devs()[b.id].LeaveAt == 0 || devs()[a.id].LeaveAt != 0 {
		t.Error("设备列表里退网申请的标记不对")
	}
	// 签发端用的列表接口：只认签发端的凭据与本动作
	call := func(auth []byte) (int, []byte) {
		return post(control.PathAdminLeaves, control.AdminEnvelope{Auth: auth, Payload: []byte("{}")})
	}
	if code, _ := call(w.adminAuth(control.ActionStateExport, []byte("{}"))); code != http.StatusUnauthorized {
		t.Errorf("别的动作的凭据：%d", code)
	}
	code, body := call(w.adminAuth(control.ActionLeaves, []byte("{}")))
	var lr control.LeavesResponse
	if code != http.StatusOK || json.Unmarshal(body, &lr) != nil || len(lr.Items) != 1 || lr.Items[0].DeviceID != b.id {
		t.Fatalf("签发端取退网申请：%d %s", code, body)
	}

	// 签发端撤销乙之后：不再列出；乙不能再申请；乙上报的版本不记
	if err := w.adm.Revoke(ctx, b.id); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(time.Minute)
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if ls, _ := w.syn.Leaves(ctx); len(ls) != 0 {
		t.Errorf("撤销之后仍列出：%v", ls)
	}
	if _, err := w.syn.Leave(ctx, leaveAuth(b)); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Errorf("被撤销的乙申请退网：%v", err)
	}
	if err := w.syn.RecordVersion(ctx, b.id, "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	for _, d := range w.syn.RevokedDevices() {
		if d.DeviceID == b.id && d.Version == "v1.0.0" {
			t.Error("被撤销的乙上报的版本被记下")
		}
	}
}

// 最近一次备份只记一行，新的覆盖旧的；没做过时为空（L152）。
func TestBackupRecord(t *testing.T) {
	w := newWorld(t)
	if r, err := w.syn.LastBackup(ctx); r != nil || err != nil {
		t.Fatalf("还没有备份：%+v %v", r, err)
	}
	if err := gwsync.RecordBackup(ctx, w.db, gwsync.BackupRecord{MadeAt: 100, StateSeq: 3, Bytes: 4096, Detail: "解密：秘密不对"}); err != nil {
		t.Fatal(err)
	}
	want := gwsync.BackupRecord{MadeAt: 200, StateSeq: 4, Bytes: 5000, Verified: true}
	if err := gwsync.RecordBackup(ctx, w.db, want); err != nil {
		t.Fatal(err)
	}
	if r, err := w.syn.LastBackup(ctx); err != nil || r == nil || *r != want {
		t.Errorf("最近一次备份：%+v %v", r, err)
	}
}

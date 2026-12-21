package main

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/ipc"
	"github.com/mumusds/qiao/internal/tunnel"
)

func TestBackoff(t *testing.T) {
	for _, c := range []struct {
		base, max time.Duration
		want      []time.Duration
	}{
		{5 * time.Second, 8 * time.Second, []time.Duration{5, 8, 8, 8}},
		{time.Second, 8 * time.Second, []time.Duration{1, 2, 4, 8, 8}},
		{10 * time.Second, 8 * time.Second, []time.Duration{8, 8}},
	} {
		var every time.Duration
		for i, w := range c.want {
			every = backoff(every, c.base, c.max)
			if every != w*time.Second {
				t.Fatalf("base %s max %s 第 %d 次：%s，应为 %ds", c.base, c.max, i+1, every, w)
			}
		}
	}
}

// TestHealth 核对控制面、中继、签名器三项健康与“没有可用数据路径”的判定（NET-01，故障表 L385～391）。
func TestHealth(t *testing.T) {
	now := time.Unix(10_000, 0)
	const life = 900 // 证明寿命 15 分钟
	cases := []struct {
		name      string
		fails     int
		lastOK    int64
		gateway   string
		relayOff  bool
		issued    int64
		direct    bool
		control   string
		relay     string
		signer    string
		noDataPth bool
	}{
		{"刚启动还没同步过", 1, 0, "connected", false, 0, false, ipc.Unknown, ipc.RelayAvailable, ipc.Unknown, false},
		{"一切正常", 0, 9_990, "connected", false, 9_800, false, ipc.ControlOnline, ipc.RelayAvailable, ipc.SignerOK, false},
		{"网关没开中继", 0, 9_990, "connected", true, 9_800, true, ipc.ControlOnline, ipc.RelayOff, ipc.SignerOK, false},
		{"签名器错过续签", 0, 9_990, "connected", false, 10_000 - life/2 - 1, false, ipc.ControlOnline, ipc.RelayAvailable, ipc.SignerLate, false},
		{"签名器刚到一半", 0, 9_990, "connected", false, 10_000 - life/2, false, ipc.ControlOnline, ipc.RelayAvailable, ipc.SignerOK, false},
		{"控制面离线：签名器无从判断", 3, 9_000, "connected", false, 8_000, true, ipc.ControlOffline, ipc.RelayAvailable, ipc.Unknown, false},
		{"只通 HTTPS", 0, 9_990, "unreachable", false, 9_800, false, ipc.ControlOnline, ipc.RelayUnreachable, ipc.SignerOK, true},
		{"网关隧道不通但还有直连", 0, 9_990, "unreachable", false, 9_800, true, ipc.ControlOnline, ipc.RelayUnreachable, ipc.SignerOK, false},
		{"全断：报控制面离线，不报只通 HTTPS", 5, 9_000, "unreachable", false, 9_800, false, ipc.ControlOffline, ipc.RelayUnreachable, ipc.Unknown, false},
	}
	for _, c := range cases {
		d := &daemon{syncFails: c.fails, proofIssued: c.issued}
		if c.issued > 0 {
			d.proofExpires = c.issued + life
		}
		d.relayOff.Store(c.relayOff)
		st := ipc.Status{LastSyncOK: c.lastOK, Gateway: c.gateway}
		d.health(&st, now, c.direct)
		if st.Control != c.control || st.Relay != c.relay || st.Signer != c.signer || st.NoDataPath != c.noDataPth {
			t.Errorf("%s：control %s relay %s signer %s noDataPath %v；应为 %s %s %s %v", c.name,
				st.Control, st.Relay, st.Signer, st.NoDataPath, c.control, c.relay, c.signer, c.noDataPth)
		}
	}
}

// 存储故障与中央积压（T12；规格 L322）：同步失败是网关或本机存储造成的，控制面仍算在线，不报“控制面离线”，
// 也不对签名器下结论；同步正常而审计上传连续 3 轮没被收下才算中央积压。
func TestHealthStorageAndBacklog(t *testing.T) {
	now := time.Unix(10_000, 0)
	cases := []struct {
		name         string
		fails        int
		why          string
		auditFails   int32
		storage, ctl string
		signer       string
		backlog      bool
	}{
		{"网关存储故障", 1, ipc.StorageGateway, 0, ipc.StorageGateway, ipc.ControlOnline, ipc.Unknown, false},
		{"网关存储故障持续多轮：不说成控制面离线", 5, ipc.StorageGateway, 0, ipc.StorageGateway, ipc.ControlOnline, ipc.Unknown, false},
		{"本机库写不进", 1, ipc.StorageLocal, 0, ipc.StorageLocal, ipc.ControlOnline, ipc.Unknown, false},
		{"真断开：控制面离线，不是存储故障", 3, "", 0, "", ipc.ControlOffline, ipc.Unknown, false},
		{"网关答了、只是没有本机的视图：不说成控制面离线", 3, syncNoState, 0, "", ipc.ControlOnline, ipc.SignerOK, false},
		{"网关在恢复模式、答了“恢复中”：不说成控制面离线", 3, syncRecovering, 0, "", ipc.ControlOnline, ipc.SignerOK, false},
		{"同步正常、审计连续 3 轮没被收下：中央积压", 0, "", 3, "", ipc.ControlOnline, ipc.SignerOK, true},
		{"审计只失败 2 轮", 0, "", 2, "", ipc.ControlOnline, ipc.SignerOK, false},
		{"同步也失败：不算中央积压", 1, "", 5, "", ipc.Unknown, ipc.Unknown, false},
	}
	for _, c := range cases {
		d := &daemon{syncFails: c.fails, syncWhy: c.why, proofIssued: 9_800, proofExpires: 9_800 + 900}
		d.auditFails.Store(c.auditFails)
		st := ipc.Status{LastSyncOK: 9_990, Gateway: "connected"}
		if c.fails > 0 && c.why == "" && c.ctl == ipc.Unknown {
			st.LastSyncOK = 0
		}
		d.health(&st, now, true)
		if st.Storage != c.storage || st.Control != c.ctl || st.Signer != c.signer || d.auditBacklog() != c.backlog {
			t.Errorf("%s：storage %q control %s signer %s backlog %v；应为 %q %s %s %v", c.name,
				st.Storage, st.Control, st.Signer, d.auditBacklog(), c.storage, c.ctl, c.signer, c.backlog)
		}
	}
}

// 身份不符提醒（OPS-04）：会话证书不符时按设备与原因记下；拆除后到重新连上之间不算恢复；
// 以登记的证书连上、且 --alert-after 内没有再出现不符，才清掉这台设备的全部原因。
func TestNoteIdentity(t *testing.T) {
	d := &daemon{idBad: map[string]time.Time{}, o: options{alertAfter: time.Minute}}
	t0 := time.Unix(1_800_000_000, 0)
	un, nc := identityKey("dev-b", tunnel.MismatchUnregistered), identityKey("dev-b", tunnel.MismatchNonconforming)
	d.noteIdentity("dev-b", tunnel.PathInfo{State: tunnel.PathNone, Mismatch: tunnel.MismatchUnregistered}, t0)
	d.noteIdentity("dev-b", tunnel.PathInfo{State: tunnel.PathNone, Mismatch: tunnel.MismatchNonconforming}, t0)
	d.noteIdentity("dev-c", tunnel.PathInfo{State: tunnel.PathDirect, CertOK: true}, t0)
	if _, ok := d.idBad[un]; !ok || len(d.idBad) != 2 {
		t.Fatalf("不符没有按设备与原因记下: %v", d.idBad)
	}
	if _, ok := d.idBad[nc]; !ok {
		t.Fatalf("不符没有按设备与原因记下: %v", d.idBad)
	}
	d.noteIdentity("dev-b", tunnel.PathInfo{State: tunnel.PathNone, CertOK: true}, t0.Add(2*time.Minute))
	if len(d.idBad) != 2 {
		t.Fatalf("会话拆除后、还没重新连上就算恢复了: %v", d.idBad)
	}
	// 真设备在两次冒用之间连上：不算恢复，后一次冒用仍是同一件事。
	d.noteIdentity("dev-b", tunnel.PathInfo{State: tunnel.PathDirect, CertOK: true}, t0.Add(5*time.Second))
	d.noteIdentity("dev-b", tunnel.PathInfo{State: tunnel.PathNone, Mismatch: tunnel.MismatchUnregistered}, t0.Add(6*time.Second))
	d.noteIdentity("dev-b", tunnel.PathInfo{State: tunnel.PathRelay, CertOK: true}, t0.Add(61*time.Second))
	if len(d.idBad) != 1 {
		t.Fatalf("应只清掉一分钟内没再出现的原因: %v", d.idBad)
	}
	d.noteIdentity("dev-b", tunnel.PathInfo{State: tunnel.PathRelay, CertOK: true}, t0.Add(66*time.Second))
	if len(d.idBad) != 0 {
		t.Fatalf("以登记的证书连着、一分钟内没有再出现不符后没有清掉: %v", d.idBad)
	}
	if s := identityText("10.77.0.3", tunnel.MismatchUnregistered); !strings.Contains(s, "10.77.0.3") || !strings.Contains(s, "不是登记的那张") {
		t.Fatalf("说明: %q", s)
	}
}

// TestRejectText：网关拒收的原因来自网关，显示前只留可打印字符（去掉控制符与双向控制符）并限长。
func TestRejectText(t *testing.T) {
	if got := rejectText(3, "签发时间在将来（请检查设备时钟）"); got != "第 3 批：签发时间在将来（请检查设备时钟）" {
		t.Fatalf("%q", got)
	}
	if got := rejectText(1, "a\x1b[2J\u202eb\nc"); strings.ContainsAny(got, "\x1b\u202e\n") || !strings.HasSuffix(got, "a[2Jbc") {
		t.Fatalf("控制符：%q", got)
	}
	if got := rejectText(1, strings.Repeat("长", 500)); !strings.HasSuffix(got, "…") || len([]rune(got)) > 100 {
		t.Fatalf("限长：%d", len([]rune(got)))
	}
	if got := rejectText(2, "\x00\x01"); got != "第 2 批：没有给出原因" {
		t.Fatalf("%q", got)
	}
	d := &daemon{}
	if d.auditReject() != "" {
		t.Fatal("初始应为空")
	}
	why := rejectText(5, "签名不符")
	d.auditRejected.Store(&why)
	if d.auditReject() != "第 5 批：签名不符" {
		t.Fatal(d.auditReject())
	}
}

// 状态里的审计一项（AUD-04、X04）：库里的队列情况与本进程观察到的中央积压、网关拒收合在一起给出。
// 曾经是先填积压与拒收、再用库里读出的值整个覆盖，两项从没到过状态（M2 收口第二批实验网发现）。
func TestAuditState(t *testing.T) {
	ctx := context.Background()
	book, err := grants.Open(ctx, filepath.Join(t.TempDir(), "grants.db"), nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer book.Close()
	d := &daemon{book: book}
	a, err := d.auditState(ctx)
	if err != nil || a.Backlog || a.Rejected != "" {
		t.Fatalf("初始 %+v %v", a, err)
	}
	d.auditFails.Store(controlOfflineAfter)
	why := rejectText(4, "同一序号已有内容不同的批次")
	d.auditRejected.Store(&why)
	if a, err = d.auditState(ctx); err != nil || !a.Backlog || a.Rejected != "第 4 批：同一序号已有内容不同的批次" {
		t.Fatalf("积压与拒收没有进状态：%+v %v", a, err)
	}
	if got, _ := ipc.AuditText(&ipc.Status{Audit: a}); !strings.Contains(got, "第 4 批") {
		t.Fatalf("显示文字 %q", got)
	}
}

// 建中继卡死的兜底：卡满时长才重建，连续重建的间隔翻倍到 8 倍为止，没有卡住的对端或关闭时不重建并归零。
func TestGwResetDue(t *testing.T) {
	const after, slow = 30 * time.Second, 30 * time.Minute
	t0 := time.Unix(1_700_000_000, 0)
	var g gwReset
	if g.due(time.Time{}, t0, after, slow) {
		t.Fatal("没有卡住的对端也重建了")
	}
	if g.due(t0, t0.Add(29*time.Second), after, slow) {
		t.Fatal("没卡满时长就重建了")
	}
	if g.due(t0, t0.Add(time.Hour), 0, slow) {
		t.Fatal("关闭时也重建了")
	}
	// 每次重建后调用方把起点挪到当下；这里照做，看间隔。重建后的两秒里没有卡住的对端（到网关的会话在重新握手），
	// 退避不能因此归零。
	now, since := t0.Add(after), t0
	var gaps []time.Duration
	last := now
	for i := 0; i < 7; i++ {
		for !g.due(since, now, after, slow) {
			now = now.Add(time.Second)
		}
		gaps = append(gaps, now.Sub(last))
		last, since = now, now
		for j := 0; j < 2; j++ {
			if g.due(time.Time{}, now.Add(time.Duration(j)*time.Second), after, slow) {
				t.Fatal("没有卡住的对端也重建了")
			}
		}
	}
	want := []time.Duration{0, 30 * time.Second, 60 * time.Second, 120 * time.Second, 240 * time.Second, slow, slow}
	if !slices.Equal(gaps, want) {
		t.Fatalf("重建间隔 = %v，应为 %v", gaps, want)
	}
	if !g.slowed() {
		t.Fatal("连续重建无效后没有降频")
	}
	// 没有卡住的对端满 after 之后才归零。
	g.due(time.Time{}, now, after, slow)
	if g.due(time.Time{}, now.Add(after-time.Second), after, slow); g.every == 0 {
		t.Fatal("平静没满时长就归零了")
	}
	if g.due(time.Time{}, now.Add(after), after, slow); g.every != 0 || !g.next.IsZero() || g.n != 0 {
		t.Fatal("对端恢复后间隔没有归零")
	}
}

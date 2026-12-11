package sync_test

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/admin"
	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/recovery"
)

// 网关的高水位、恢复模式与检查点通道（T10、T13、GW-05、AUD-03；ADR 0020）。

// 同一提交序号出现不同内容：网关拒收（ErrFork），转发的仍是原来那一组。
func TestPushStateRejectsFork(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	b1 := w.issue(sg)
	w.now = w.now.Add(time.Minute)
	w.adminPolicy() // 收回规则：下一组的序号更高、内容不同
	b2 := w.issue(sg)
	if _, err := w.syn.PushState(ctx, b1); err != nil {
		t.Fatal(err)
	}
	// 用状态签名密钥把下一组的证明改成与已有一组同一个序号。
	forged := w.reproof(b2, w.freshnessKey(), func(p *core.FreshnessProof) { p.Sequence = w.proofOf(b1).Sequence })
	if _, err := w.syn.PushState(ctx, forged); !errors.Is(err, gwsync.ErrFork) {
		t.Fatalf("同一序号不同内容: 得到 %v，预期 ErrFork", err)
	}
	if resp := w.sync(a); !sameBundle(resp, b1, a) || !w.syn.Allowed(a.ip, b.ip) {
		t.Fatal("被拒的一组改动了网关状态")
	}
	// 正常的下一组照收。
	if _, err := w.syn.PushState(ctx, b2); err != nil {
		t.Fatalf("下一组: %v", err)
	}
}

// restore 模拟从备份恢复：在同一事务里进入恢复模式并作废会话、邀请与恢复材料。
func (w *world) restore(backupAt time.Time) recovery.Voided {
	w.t.Helper()
	var v recovery.Voided
	if err := w.db.Update(ctx, func(tx *sql.Tx) error {
		if err := recovery.Enter(ctx, tx, w.now, backupAt, 0); err != nil {
			return err
		}
		var err error
		v, err = recovery.Void(ctx, tx, w.now)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	if err := w.syn.Refresh(ctx); err != nil {
		w.t.Fatal(err)
	}
	return v
}

// requestFor 用邀请码 invite 签一份新设备的入网申请（不提交）。
func (w *world) requestFor(invite, name string) []byte {
	w.t.Helper()
	auth, _ := keystore.Generate(core.PurposeDeviceAuth)
	audit, _ := keystore.Generate(core.PurposeDeviceAudit)
	tun, _ := keystore.GenerateTunnel()
	raw, err := core.Sign(auth, core.EnrollmentRequest{NetworkID: w.trust.NetworkID, Challenge: core.EnrollChallenge(invite),
		RequestedName: name, TunnelPublicKey: tun.Public(), AuthPublicKey: auth.Public(), AuditPublicKey: audit.Public(), CreatedAt: w.now.Unix()})
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

func (w *world) adminAuth(action string, body []byte) []byte {
	w.t.Helper()
	sum := sha256.Sum256(body)
	raw, err := core.Sign(w.issuerKey(), core.IssuerRequest{NetworkID: w.trust.NetworkID, Action: action, BodyDigest: sum[:], Nonce: nonce(w.t), IssuedAt: w.now.Unix()})
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

func TestRecoveryMode(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if !w.syn.Allowed(a.ip, b.ip) || len(w.sync(a).Peers) != 1 {
		t.Fatal("前提：恢复之前 A 能发现 B")
	}
	pendingDev, pending, pendingRaw := w.request("丙") // 恢复前提交、尚未签发的申请
	unused, _, err := w.enr.CreateInvite(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	unusedReq := w.requestFor(unused, "丁")

	w.now = w.now.Add(time.Minute)
	voided := w.restore(w.now.Add(-time.Hour))
	if voided.Invites != 1 {
		t.Errorf("作废的邀请 %d，预期 1", voided.Invites)
	}
	if !w.syn.Recovery().Active {
		t.Fatal("没有进入恢复模式")
	}

	// 恢复时刻（含那一秒）签的设备凭据一律拒收。
	if _, _, err := w.syn.Sync(ctx, w.auth(a, nil)); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Fatalf("恢复时刻签的凭据: %v", err)
	}
	w.now = w.now.Add(time.Second)
	// 谁也发现不了谁；同步只说“恢复中”：没有状态包、对端、目录、名称与本机证书（端点据此不改动本机）。
	if w.syn.Allowed(a.ip, b.ip) {
		t.Error("恢复模式期间仍允许发现")
	}
	resp := w.sync(a)
	if !resp.Recovering || len(resp.Peers) != 0 || resp.Directory != nil || resp.Names != nil || resp.SelfBinding != nil || resp.Proof != nil || resp.Policy != nil {
		t.Errorf("恢复模式期间的同步数据: 标志 %v 对端 %d 目录 %d 名称 %d 本机绑定 %v 证明 %v 策略 %v", resp.Recovering, len(resp.Peers), len(resp.Directory), len(resp.Names), resp.SelfBinding != nil, resp.Proof != nil, resp.Policy != nil)
	}

	// 入网、签发、续证、改名一律拒绝。
	if _, err := w.enr.Enroll(ctx, unused, unusedReq); !errors.Is(err, recovery.ErrActive) {
		t.Errorf("入网: %v", err)
	}
	iss, err := w.adm.Approve(ctx, pendingRaw, pending.VirtualIP, core.KeyFingerprint(pendingDev.auth.Public()))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.enr.Issue(ctx, pending.ID, iss.Binding, iss.CertPEM, iss.Name); !errors.Is(err, recovery.ErrActive) {
		t.Errorf("签发: %v", err)
	}
	ren, err := w.adm.Renew(ctx, a.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.enr.Renew(ctx, ren.Binding, ren.CertPEM); !errors.Is(err, recovery.ErrActive) {
		t.Errorf("续证: %v", err)
	}
	// 恢复之前签的管理凭据拒收；之后签的照常（凭据本身没问题，操作再按恢复模式判定）。
	w.now = w.now.Add(-time.Second)
	if err := w.enr.CheckAdmin(ctx, w.adminAuth(control.ActionPending, nil), control.ActionPending, nil); !errors.Is(err, enroll.ErrAdminAuth) {
		t.Errorf("恢复时刻签的管理凭据: %v", err)
	}
	w.now = w.now.Add(time.Second)
	if err := w.enr.CheckAdmin(ctx, w.adminAuth(control.ActionPending, nil), control.ActionPending, nil); err != nil {
		t.Errorf("恢复之后签的管理凭据: %v", err)
	}

	// 签名器在恢复时刻之前（含）签的证明不解除恢复模式；之后签的解除。
	rec := w.syn.Recovery()
	sameSecond := w.now
	w.now = time.Unix(rec.RestoredAt, 0)
	early := w.issue(sg)
	w.now = sameSecond
	if _, err := w.syn.PushState(ctx, early); err != nil {
		t.Fatal(err)
	}
	if !w.syn.Recovery().Active {
		t.Fatal("恢复时刻签的证明解除了恢复模式")
	}
	w.now = w.now.Add(time.Second)
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if st := w.syn.Recovery(); st.Active || st.EndedAt == 0 {
		t.Fatalf("恢复之后签的证明没有解除恢复模式: %+v", st)
	}
	if !w.syn.Allowed(a.ip, b.ip) || len(w.sync(a).Peers) != 1 {
		t.Error("解除后 A 仍发现不了 B")
	}
	// 解除之后恢复前的邀请仍然作废；凭据的时间界限仍在。
	if _, err := w.enr.Enroll(ctx, unused, unusedReq); !errors.Is(err, enroll.ErrInviteInvalid) {
		t.Error("恢复前未用的邀请在解除后仍可用")
	}
	w.now = time.Unix(rec.RestoredAt, 0)
	if _, _, err := w.syn.Sync(ctx, w.auth(a, nil)); !errors.Is(err, gwsync.ErrDeviceAuth) {
		t.Errorf("解除后，恢复时刻签的凭据: %v", err)
	}
}

// 恢复时作废网页会话、登录挑战、恢复码、恢复凭据与待发邮件，动态码的已用时间步推到恢复时刻之后。
func TestRecoveryVoidsWebSecrets(t *testing.T) {
	w := newWorld(t)
	now := w.now.Unix()
	if err := w.db.Update(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`insert into accounts(email, role, totp_state, totp_last_step, created_at, updated_at) values('a@example.test', 'admin', 2, 5, 0, 0)`,
			`insert into web_sessions(id, account_id, stage, csrf, created_at, last_seen_at, max_until) values(x'01', 1, 'full', 'c', 0, 0, 0)`,
			`insert into login_challenges(id, account_id, purpose, browser, email_mac, code_mac, expires_at, attempts_left, last_sent_at, created_at) values('c1', 1, 'login', x'00', x'00', x'00', 0, 5, 0, 0)`,
			`insert into recovery_codes(account_id, code_mac) values(1, x'01'), (1, x'02')`,
			`insert into recovery_codes(account_id, code_mac, used_at) values(1, x'03', 1)`,
			`insert into recovery_credential(id, mac, created_at) values(1, x'01', 0)`,
			`insert into mail_queue(sealed, expires_at, next_at, created_at) values(x'00', 0, 0, 0)`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	v := w.restore(w.now.Add(-time.Hour))
	want := recovery.Voided{Sessions: 1, Challenges: 1, RecoveryCodes: 2, Mail: 1, Credential: true}
	if v != want {
		t.Errorf("作废 %+v，预期 %+v", v, want)
	}
	var step int64
	var used int
	if err := w.db.View(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `select totp_last_step from accounts where id = 1`).Scan(&step); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `select count(*) from recovery_codes where used_at != 0`).Scan(&used)
	}); err != nil {
		t.Fatal(err)
	}
	if step != now/30+1 {
		t.Errorf("动态码已用时间步 %d，预期 %d", step, now/30+1)
	}
	if used != 1 {
		t.Errorf("已用的恢复码记录 %d，预期保留 1", used)
	}
}

// 检查点通道：只有带标志、且证明严格新于网关已有的一份时，才给出各审计链的最新批次。
// 同步数据告诉设备网关收到了它每条链的哪一批。
func TestAuditHeadsForCheckpoint(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	x1 := w.batch(a, "q1", 1, 1, nil, nil, ev(core.AuditRequestSent, "out", "r1", b.id))
	x2 := w.batch(a, "q1", 2, 2, x1, nil, ev(core.AuditRequestDelivered, "out", "r1", b.id))
	y1 := w.batch(b, "q2", 1, 1, nil, nil, ev(core.AuditRequestReceived, "in", "r1", a.id))
	w.upload(a, x1, x2)
	w.upload(b, y1)
	sg := w.signer()
	w.adminPolicy()
	first := w.issue(sg)
	first.AuditHeads = true
	res, err := w.syn.PushState(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.AuditHeads) != 2 || !(bytes.Equal(res.AuditHeads[0], x2) || bytes.Equal(res.AuditHeads[1], x2)) {
		t.Fatalf("各链最新批次: %d 份", len(res.AuditHeads))
	}
	// 重放同一份证明拿不到。
	if res, err := w.syn.PushState(ctx, first); err != nil || len(res.AuditHeads) != 0 {
		t.Errorf("重放同一份证明: %v，%d 份", err, len(res.AuditHeads))
	}
	// 不带标志时不给。
	w.now = w.now.Add(time.Second)
	if res, err := w.syn.PushState(ctx, w.issue(sg)); err != nil || len(res.AuditHeads) != 0 {
		t.Errorf("不带标志: %v，%d 份", err, len(res.AuditHeads))
	}
	got := w.sync(a).AuditReceived
	if len(got) != 1 || got[0] != (control.AuditHead{QueueID: "q1", BatchSeq: 2}) {
		t.Errorf("A 的链头 %+v", got)
	}
}

// 检查点：签名器拿到链头写成文件，验签后核对网关库。一致时通过；网关丢了批次、状态落后时报出来；
// 检查点里任何一份签名对象被改都不用。
func TestCheckpointCheck(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	x1 := w.batch(a, "q1", 1, 1, nil, nil, ev(core.AuditRequestSent, "out", "r1", b.id))
	x2 := w.batch(a, "q1", 2, 2, x1, nil, ev(core.AuditRequestDelivered, "out", "r1", b.id))
	x3 := w.batch(a, "q1", 3, 3, x2, nil, ev(core.AuditGrantActive, "out", "r1", b.id))
	w.upload(a, x1, x2, x3)
	sg := w.signer()
	w.adminPolicy()
	bd := w.issue(sg)
	bd.AuditHeads = true
	res, err := w.syn.PushState(ctx, bd)
	if err != nil {
		t.Fatal(err)
	}
	bindings, _, _, err := sg.Devices(ctx)
	if err != nil || len(bindings) != 2 {
		t.Fatalf("绑定 %d: %v", len(bindings), err)
	}
	f := checkpoint.File{Version: 1, NetworkID: w.trust.NetworkID, Generation: w.trust.Generation, CreatedAt: w.now.Unix(),
		Proof: bd.Proof, Policy: bd.Policy, Membership: bd.Membership, Revocation: bd.Revocation, Bindings: bindings, AuditHeads: res.AuditHeads}
	dir := t.TempDir()
	path, err := checkpoint.Write(dir, &f, 2)
	if err != nil {
		t.Fatal(err)
	}
	read, err := checkpoint.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := checkpoint.Verify(read, w.trust)
	if err != nil {
		t.Fatal(err)
	}
	r, err := w.syn.CheckCheckpoint(ctx, v)
	if err != nil || !r.OK() || r.State != gwsync.StateSame || len(r.Chains) != 1 || r.Chains[0].Status != gwsync.ChainOK {
		t.Fatalf("一致时: %+v %v", r, err)
	}

	// 改动检查点里的任何一份签名对象：整份不用。
	for name, mutate := range map[string]func(*checkpoint.File){
		"证明":   func(f *checkpoint.File) { f.Proof = flip(f.Proof, 1) },
		"链头":   func(f *checkpoint.File) { f.AuditHeads = [][]byte{flip(f.AuditHeads[0], 1)} },
		"绑定":   func(f *checkpoint.File) { f.Bindings = [][]byte{flip(f.Bindings[0], 1), f.Bindings[1]} },
		"别的内容": func(f *checkpoint.File) { f.Policy = f.Membership },
	} {
		bad := *read
		mutate(&bad)
		if _, err := checkpoint.Verify(&bad, w.trust); !errors.Is(err, checkpoint.ErrInvalid) {
			t.Errorf("%s被改: %v", name, err)
		}
	}

	// 网关丢了链头那一批与中间一批（比如从更早的备份恢复）：报缺失与缺口，不通过。
	if err := w.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `delete from audit_batches where batch_seq in (2, 3)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r, err = w.syn.CheckCheckpoint(ctx, v)
	if err != nil || r.OK() || r.Chains[0].Status != gwsync.ChainMissing || r.Chains[0].Gaps != 2 || r.Chains[0].Have != 1 {
		t.Fatalf("丢了批次: %+v %v", r.Chains, err)
	}
	// 端点补传后一致。
	w.upload(a, x2, x3)
	if r, _ := w.syn.CheckCheckpoint(ctx, v); !r.OK() {
		t.Fatalf("补传后: %+v", r.Chains)
	}
	// 之后的检查点序号更高：网关落后于它时不通过。
	w.now = w.now.Add(time.Minute)
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	later := w.issue(sg)
	f2 := f
	f2.Proof, f2.Policy, f2.Membership, f2.Revocation = later.Proof, later.Policy, later.Membership, later.Revocation
	v2, err := checkpoint.Verify(&f2, w.trust)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := w.syn.CheckCheckpoint(ctx, v2); r.OK() || r.State != gwsync.StateBehind {
		t.Fatalf("网关落后: %+v", r)
	}
	// 保留份数。
	for i := 1; i <= 3; i++ {
		g := f
		g.CreatedAt += int64(i)
		if _, err := checkpoint.Write(dir, &g, 2); err != nil {
			t.Fatal(err)
		}
	}
	if all, _ := checkpoint.List(dir); len(all) != 2 || checkpoint.Latest(dir).Unix() != f.CreatedAt+3 {
		t.Errorf("保留 %d 份，最新 %v", len(all), checkpoint.Latest(dir))
	}
}

// 状态导出（签发端核对的证据）：签名器推来的那组对象与全部已签发设备的绑定、证书、显示名；只认管理凭据。
func TestExportState(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	f, err := w.syn.ExportState(ctx)
	if err != nil || f.Proof != nil || len(f.Bindings) != 2 || len(f.Certs) != 2 {
		t.Fatalf("没有状态时: 证明 %v 绑定 %d 证书 %d %v", f.Proof != nil, len(f.Bindings), len(f.Certs), err)
	}
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	bd := w.issue(sg)
	if _, err := w.syn.PushState(ctx, bd); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := w.enr.Mux(log)
	w.syn.Register(mux, log, w.enr.CheckAdmin)
	call := func(auth []byte) (int, []byte) {
		body, _ := json.Marshal(control.AdminEnvelope{Auth: auth, Payload: []byte("{}")})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, control.PathAdminStateExport, bytes.NewReader(body)))
		return rec.Code, rec.Body.Bytes()
	}
	if code, _ := call(w.adminAuth(control.ActionSync, []byte("{}"))); code != http.StatusUnauthorized {
		t.Errorf("别的动作的凭据: %d", code)
	}
	code, body := call(w.adminAuth(control.ActionStateExport, []byte("{}")))
	if code != http.StatusOK {
		t.Fatalf("导出: %d %s", code, body)
	}
	var got checkpoint.File
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Proof, bd.Proof) || !bytes.Equal(got.Membership, bd.Membership) || len(got.Bindings) != 2 || len(got.Certs) != 2 {
		t.Errorf("导出内容: 绑定 %d 证书 %d", len(got.Bindings), len(got.Certs))
	}
	if _, err := checkpoint.VerifyBundle(w.trust, got.Proof, got.Policy, got.Membership, got.Revocation); err != nil {
		t.Errorf("导出的状态验不过: %v", err)
	}
}

// 补登（ADR 0020）：网关恢复后缺了备份之后入网的设备、落后于续证。签发端对照导出列出差异，
// 网关按签发时的规则验证后补登；同一份重复交来幂等；改过的不收；恢复模式中拒绝。
func TestRedeliver(t *testing.T) {
	w := newWorld(t)
	a, b := w.enrollDevice("甲"), w.enrollDevice("乙")
	w.adminPolicy(admin.PolicyRule{Src: a.id, Dst: b.id, Proto: "tcp", Port: 22})
	sg := w.signer()
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	// 网关丢了乙的登记（备份之后入网的），甲在备份之后续过证。
	if err := w.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `delete from enrollments where auth_key = ?`, b.auth.Public())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.adm.Renew(ctx, a.id); err != nil {
		t.Fatal(err)
	}
	export := func() *checkpoint.File {
		f, err := w.syn.ExportState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	list, err := w.adm.Redeliveries(ctx, export())
	if err != nil {
		t.Fatal(err)
	}
	// 列表按入网时间、再按设备编号排；两台在同一秒入网，先后不定，这里按编号排成甲、乙。
	if len(list) == 2 && list[0].DeviceID == b.id {
		list[0], list[1] = list[1], list[0]
	}
	if len(list) != 2 || list[0].DeviceID != a.id || !list[0].Binding || list[0].Missing || list[1].DeviceID != b.id || !list[1].Missing {
		t.Fatalf("差异: %+v", list)
	}
	// 恢复模式中拒绝。
	w.restore(w.now.Add(-time.Hour))
	if err := w.enr.Redeliver(ctx, list[1].BindingRaw, []byte(list[1].CertPEM), list[1].NameRaw); !errors.Is(err, recovery.ErrActive) {
		t.Errorf("恢复模式中补登: %v", err)
	}
	w.now = w.now.Add(time.Second)
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if w.syn.Recovery().Active {
		t.Fatal("签名器推送后仍在恢复模式")
	}
	// 改过的绑定、别的设备的显示名都不收。
	if err := w.enr.Redeliver(ctx, flip(list[1].BindingRaw, 1), []byte(list[1].CertPEM), list[1].NameRaw); err == nil {
		t.Error("改过的绑定被补登")
	}
	if err := w.enr.Redeliver(ctx, list[1].BindingRaw, []byte(list[1].CertPEM), list[0].NameRaw); err == nil {
		t.Error("别的设备的显示名被补登")
	}
	if err := w.enr.Redeliver(ctx, list[1].BindingRaw, []byte(list[1].CertPEM), list[1].NameRaw); err != nil {
		t.Fatalf("补登: %v", err)
	}
	if err := w.enr.Redeliver(ctx, list[1].BindingRaw, []byte(list[1].CertPEM), list[1].NameRaw); err != nil {
		t.Errorf("重复补登: %v", err)
	}
	if err := w.enr.Renew(ctx, list[0].BindingRaw, []byte(list[0].CertPEM)); err != nil {
		t.Fatalf("交去续证结果: %v", err)
	}
	if list, err := w.adm.Redeliveries(ctx, export()); err != nil || len(list) != 0 {
		t.Errorf("补交之后仍有差异: %+v %v", list, err)
	}
	// 已有登记的设备不能经补登改动：甲续证前的那一份被拒。
	if err := w.enr.Redeliver(ctx, a.raw, nil, nil); err == nil {
		t.Error("补登改动了已有的登记")
	}
	// 补登的设备照常同步。
	w.now = w.now.Add(time.Second)
	if _, err := w.syn.PushState(ctx, w.issue(sg)); err != nil {
		t.Fatal(err)
	}
	if resp := w.sync(b); resp.Proof == nil || len(resp.Peers) != 1 {
		t.Errorf("补登后乙同步: 证明 %v 对端 %d", resp.Proof != nil, len(resp.Peers))
	}
}

package grants

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
)

// auditFixture：A 有三批已签名的授权事件和若干还没封批的事件；返回 A 的日志密钥与另一台设备的日志密钥。
func auditFixture(t *testing.T) (*lab, *keystore.Key, *keystore.Key) {
	l := newLab(t)
	a, b := l.a, l.b
	ka, err := keystore.Generate(core.PurposeDeviceAudit)
	noErr(t, err)
	kb, err := keystore.Generate(core.PurposeDeviceAudit)
	noErr(t, err)
	l.establish(a, b, "tcp", 22, h8, h1)
	a.seal(ka)
	id, _ := l.establish(a, b, "udp", 53, h8, h8)
	a.seal(ka)
	row, err := b.book.InRow(bg, id)
	noErr(t, err)
	noErr(t, b.book.Refuse(bg, b.w, id, row.Revision)) // B 撤回，A 收到后记 grant.withdrawn
	l.deliver(b, a)
	a.seal(ka)
	l.request(a, b, "tcp", 443, h1) // 还没封批
	return l, ka, kb
}

func ident(d *dev) AuditIdent {
	return AuditIdent{NetworkID: tNet, Generation: tGen, DeviceID: d.id, BootID: "boot-1"}
}

// TestAuditList：本机日志含已签名的与还没封批的；筛选、只取最新、网关已收的标记；库里的批次被改动时如实标出。
func TestAuditList(t *testing.T) {
	l, ka, kb := auditFixture(t)
	a := l.a
	all, err := a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{})
	noErr(t, err)
	if all.Batches != 3 || all.FirstBatch != 1 || all.Unsealed == 0 || len(all.Bad) != 0 || all.Matched != len(all.Entries) {
		t.Fatalf("%+v", all)
	}
	for i, e := range all.Entries {
		if i > 0 && e.Seq != all.Entries[i-1].Seq+1 {
			t.Fatalf("事件序号应连续从旧到新：%+v", all.Entries)
		}
		if (e.Batch == 0) != (i >= len(all.Entries)-all.Unsealed) {
			t.Fatalf("已签名的在前、待签的在后：%+v", e)
		}
	}
	var kinds []string
	for _, e := range all.Entries {
		kinds = append(kinds, e.Direction+"/"+e.Kind)
	}
	joined := strings.Join(kinds, " ")
	for _, want := range []string{"out/request.sent", "out/grant.active", "out/grant.withdrawn"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("缺少 %s：%s", want, joined)
		}
	}
	// 筛选
	got, err := a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{Kind: "grant."})
	noErr(t, err)
	for _, e := range got.Entries {
		if !strings.HasPrefix(e.Kind, "grant.") {
			t.Fatalf("按类筛选混进了 %s", e.Kind)
		}
	}
	got, err = a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{Kind: core.AuditGrantWithdrawn, Peer: l.b.id})
	noErr(t, err)
	if got.Matched != 1 || got.Entries[0].Proto != "udp" || got.Entries[0].Port != 53 {
		t.Fatalf("%+v", got)
	}
	if got, _ := a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{Peer: "dev-nobody"}); got.Matched != 0 {
		t.Fatalf("别的对端：%+v", got)
	}
	last := all.Entries[len(all.Entries)-1].At
	if got, _ := a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{Since: last + 1}); got.Matched != 0 {
		t.Fatalf("时间筛选：%+v", got)
	}
	got, err = a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{Limit: 2})
	noErr(t, err)
	if got.Matched != len(all.Entries) || len(got.Entries) != 2 || got.Entries[1].Seq != all.Entries[len(all.Entries)-1].Seq {
		t.Fatalf("只取最新 2 条：%+v", got)
	}
	// 网关收下第 1 批
	noErr(t, a.book.AuditAck(bg, 1))
	got, _ = a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{})
	if !got.Entries[0].Acked || got.Entries[len(got.Entries)-1].Acked {
		t.Fatalf("网关已收的标记：%+v", got.Entries)
	}
	// 别的日志密钥：每一批都核对不过，事件不列出
	got, _ = a.book.AuditList(bg, tNet, a.id, kb.Public(), AuditFilter{})
	if len(got.Bad) != 3 || len(got.Entries) != got.Unsealed {
		t.Fatalf("别的密钥：%+v", got)
	}
	// 改动库里第 2 批的一个字节：第 2 批验签不过；第 3 批仍然列出
	noErr(t, a.book.db.Update(bg, func(tx *sql.Tx) error {
		var raw []byte
		if err := tx.QueryRow(`SELECT raw FROM audit_batches WHERE batch_seq = 2`).Scan(&raw); err != nil {
			return err
		}
		raw[len(raw)/2] ^= 1
		_, err := tx.Exec(`UPDATE audit_batches SET raw = ? WHERE batch_seq = 2`, raw)
		return err
	}))
	got, _ = a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{})
	if len(got.Bad) != 1 || got.Bad[0] != 2 {
		t.Fatalf("改动后：%+v", got.Bad)
	}
	for _, e := range got.Entries {
		if e.Batch == 2 {
			t.Fatal("核对不过的批次里的事件不应列出")
		}
	}
	// 用另一批的原文冒充第 2 批（签名本身有效）：首尾核对不过
	noErr(t, a.book.db.Update(bg, func(tx *sql.Tx) error {
		var raw []byte
		if err := tx.QueryRow(`SELECT raw FROM audit_batches WHERE batch_seq = 1`).Scan(&raw); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE audit_batches SET raw = ? WHERE batch_seq = 2`, raw)
		return err
	}))
	got, _ = a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{})
	if len(got.Bad) != 1 || got.Bad[0] != 2 {
		t.Fatalf("只标出冒充的那一批：%+v", got.Bad)
	}
	// 第 3 批的原文放在第 2 批的位置（签名有效，序号对不上）：同样只标出第 2 批，第 3 批照常列出。
	noErr(t, a.book.db.Update(bg, func(tx *sql.Tx) error {
		var raw []byte
		if err := tx.QueryRow(`SELECT raw FROM audit_batches WHERE batch_seq = 3`).Scan(&raw); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE audit_batches SET raw = ? WHERE batch_seq = 2`, raw)
		return err
	}))
	got, _ = a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{})
	if len(got.Bad) != 1 || got.Bad[0] != 2 {
		t.Fatalf("第 3 批的原文放在第 2 批的位置：%+v", got.Bad)
	}
}

type exportKit struct {
	trust   core.TrustBundle
	binding []byte
}

// newExportKit 造一个信任根，并由它的签发密钥签一份带 auditPub 的设备绑定。
func newExportKit(t *testing.T, deviceID string, auditPub []byte, gen uint64) exportKit {
	t.Helper()
	keys := map[core.Purpose]*keystore.Key{}
	for _, p := range []core.Purpose{core.PurposeIdentityIssue, core.PurposePolicy, core.PurposeFreshness} {
		k, err := keystore.Generate(p)
		noErr(t, err)
		keys[p] = k
	}
	trust := core.TrustBundle{NetworkID: tNet, Generation: gen, Overlay: "10.77.0.0/16", IssuerKey: keys[core.PurposeIdentityIssue].Public(),
		PolicyKey: keys[core.PurposePolicy].Public(), FreshnessKey: keys[core.PurposeFreshness].Public(), CACertPEM: "-----BEGIN NEBULA CERTIFICATE-----"}
	noErr(t, trust.Validate())
	raw, err := core.Sign(keys[core.PurposeIdentityIssue], core.DeviceBinding{NetworkID: tNet, DeviceID: deviceID, VirtualIP: "10.77.0.2",
		TunnelPublicKey: make([]byte, 32), AuthPublicKey: make([]byte, 32), AuditPublicKey: auditPub, CertFingerprint: strings.Repeat("a", 64),
		BindingVersion: 2, NameVersion: 1, NotBefore: 1, NotAfter: 2})
	noErr(t, err)
	return exportKit{trust: trust, binding: raw}
}

func (k exportKit) write(t *testing.T, batches [][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	head := &AuditExport{Format: AuditExportFormat, ExportedAt: 1700000000, Note: AuditExportNote, Trust: k.trust, Binding: k.binding}
	noErr(t, WriteAuditExport(&buf, head, func(fn func([]byte) error) error {
		for _, b := range batches {
			if err := fn(b); err != nil {
				return err
			}
		}
		return nil
	}))
	return buf.Bytes()
}

// TestAuditExportVerify：导出可离线验证；改动、缺批、换序、换密钥、换信任根、换世代、不完整都被拒，并指出哪一批。
func TestAuditExportVerify(t *testing.T) {
	l, ka, kb := auditFixture(t)
	a := l.a
	if _, err := a.book.AuditSeal(bg, ka, ident(a)); err != nil { // 导出前先封批
		t.Fatal(err)
	}
	var raws [][]byte
	noErr(t, a.book.AuditEach(bg, func(r []byte) error { raws = append(raws, r); return nil }))
	if len(raws) != 4 {
		t.Fatalf("应有 4 批：%d", len(raws))
	}
	kit := newExportKit(t, a.id, ka.Public(), tGen)
	fp := kit.trust.Fingerprint()
	file := kit.write(t, raws)
	if !json.Valid(file) {
		t.Fatalf("导出文件不是合法 JSON：%s", file)
	}
	var round AuditExport
	noErr(t, json.Unmarshal(file, &round))
	if len(round.Batches) != 4 || round.Format != AuditExportFormat {
		t.Fatalf("按普通 JSON 读回：%d 批", len(round.Batches))
	}
	r, err := VerifyAuditExport(bytes.NewReader(file), strings.ToLower(fp))
	noErr(t, err)
	list, _ := a.book.AuditList(bg, tNet, a.id, ka.Public(), AuditFilter{})
	if r.Batches != 4 || r.FirstBatch != 1 || r.LastBatch != 4 || r.Events != list.Matched || r.DeviceID != a.id || r.BindingVersion != 2 || r.FirstEvent != 1 {
		t.Fatalf("%+v（本机共 %d 条）", r, list.Matched)
	}
	// 更早的批次已过保留期删除：从第 2 批开始的导出照样能验，并报告起点
	r, err = VerifyAuditExport(bytes.NewReader(kit.write(t, raws[1:])), fp)
	noErr(t, err)
	if r.FirstBatch != 2 || r.Batches != 3 {
		t.Fatalf("%+v", r)
	}

	flip := append([]byte(nil), raws[1]...)
	flip[len(flip)/2] ^= 1
	other := newExportKit(t, a.id, ka.Public(), tGen)
	gen2 := newExportKit(t, a.id, ka.Public(), tGen+1)
	kbBind := newExportKit(t, a.id, kb.Public(), tGen)
	cases := []struct {
		name, want string
		data       []byte
		fp         string
	}{
		{"指纹不是独立得到的那个", "不一致", file, other.trust.Fingerprint()},
		{"空指纹", "不一致", file, ""},
		{"改动第 2 批的一个字节", "第 2 份批次验签不过", kit.write(t, [][]byte{raws[0], flip, raws[2]}), fp},
		{"缺了第 2 批", "批次序号不连续：第 1 批之后是第 3 批", kit.write(t, [][]byte{raws[0], raws[2], raws[3]}), fp},
		{"第 2、3 批换序", "批次序号不连续", kit.write(t, [][]byte{raws[0], raws[2], raws[1]}), fp},
		{"同一批出现两次", "批次序号不连续", kit.write(t, [][]byte{raws[0], raws[0]}), fp},
		{"绑定里是别的日志公钥", "第 1 份批次验签不过", kbBind.write(t, raws), kbBind.trust.Fingerprint()},
		{"绑定不是这个信任根签的", "设备绑定不是这个信任根签发的", exportKit{trust: kit.trust, binding: other.binding}.write(t, raws), fp},
		{"另一代组网", "不属于这台设备或这一代组网", gen2.write(t, raws), gen2.trust.Fingerprint()},
		{"没有批次", "没有批次", kit.write(t, nil), fp},
		{"文件不完整", "不完整", file[:len(file)*2/3], fp},
		{"文件后面多了东西", "不完整", append(append([]byte(nil), file...), []byte(`{"x":1}`)...), fp},
		{"不认识的字段", "不认识的字段", bytes.Replace(file, []byte(`"note":`), []byte(`"extra":1,"note":`), 1), fp},
		{"格式名不对", "不认识", bytes.Replace(file, []byte(AuditExportFormat), []byte("qiao.audit-export.v9"), 1), fp},
		{"批次排在信任根前面", "不完整", []byte(`{"format":"` + AuditExportFormat + `","batches":[]}`), fp},
	}
	for _, c := range cases {
		_, err := VerifyAuditExport(bytes.NewReader(c.data), c.fp)
		if !errors.Is(err, ErrAuditExport) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：%v", c.name, err)
		}
	}
	// 拼接：前一半是这台设备的批次，后一半换成另一台设备同序号的批次（另一把日志密钥签的）
	b := l.b
	if _, err := b.book.AuditSeal(bg, kb, ident(b)); err != nil {
		t.Fatal(err)
	}
	var braws [][]byte
	noErr(t, b.book.AuditEach(bg, func(r []byte) error { braws = append(braws, r); return nil }))
	if _, err := VerifyAuditExport(bytes.NewReader(kit.write(t, [][]byte{raws[0], braws[0]})), fp); err == nil || !strings.Contains(err.Error(), "第 2 份批次验签不过") {
		t.Errorf("混入别的设备的批次：%v", err)
	}
}

// TestAuditEachDoesNotHoldTheDB：导出逐批交出原文时不能占着库（库只有一个连接，主循环的判定也用它）。
// fn 里再读一次库：占着连接的写法会在这里卡到超时。
func TestAuditEachDoesNotHoldTheDB(t *testing.T) {
	l, _, _ := auditFixture(t)
	a := l.a
	n := 0
	ctx, cancel := context.WithTimeout(bg, 5*time.Second)
	defer cancel()
	err := a.book.AuditEach(ctx, func([]byte) error {
		n++
		_, err := a.book.Inbound(ctx)
		return err
	})
	if err != nil || n == 0 {
		t.Fatalf("导出中途读库：%v（批次 %d）", err, n)
	}
}

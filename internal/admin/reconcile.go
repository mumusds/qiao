package admin

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/recovery"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
)

// 签发端从备份恢复后的核对（T10、T13、POL-03；ADR 0020）。
//
// 备份之后，真实的权威状态可能已经前进了好几版：新设备、撤销、续证、改名、策略。恢复出来的登记簿对此一无所知；
// 直接接着签，会签出与已发出的版本同号不同内容的一份（端点据此隔离），或签出漏掉撤销的一份（撤销复活）。
// 所以恢复后先进入恢复模式，什么都不签；Reconcile 收集证据——网关当前转发的状态与全部登记、端点导出的状态、
// 独立检查点——逐份验签，取提交序号最高的一组为基准重建登记簿，然后把三份对象与提交序号各跳一个余量重签一版：
// 证据里没见到、但可能已被某个端点见过的版本号，不会被新的一版撞上。
//
// 证据不必可信：每一份都是签名对象，验签不过的不用。但签名只证明“签过”，不证明“没有更新的”：备份之后的一次撤销
// 若不在任何证据里，按证据重建就会让它复活（规格第 8 节、T10）。所以至少要有一份“最新确认记录”：状态签名器每次提交
// 新状态时写在独立盘上的最新提交记录，或不在恢复模式的网关手里的当前状态（各端只经网关拿到状态，网关拒收回退，
// 它手里的就是签名器推出过的最高一组）。两者都没有时无法证明完整，保持恢复模式。
// 证据不全时（成员快照或撤销名单里有设备找不到绑定）也不核对，保持恢复模式：补齐证据（例如在那台设备上
// qiaoctl export-state），或建立新信任世代。

// DefaultReconcileMargin 是核对后版本与提交序号跳过的余量。见 docs/dev/10。
const DefaultReconcileMargin = 100

var (
	ErrNotRecovering   = errors.New("admin: 签发端不在恢复模式，不需要核对")
	ErrNoEvidence      = errors.New("admin: 没有一份验得过的状态证据")
	ErrEvidenceFork    = errors.New("admin: 证据里同一提交序号有两份不同的内容：须人工处理（建立新信任世代）")
	ErrEvidenceMissing = errors.New("admin: 证据不全：有设备找不到绑定，保持恢复模式")
	ErrNotCurrent      = errors.New("admin: 缺少最新确认记录（签名器的最新提交记录，或不在恢复模式的网关的当前状态）：无法证明证据完整，保持恢复模式")
	ErrNoFullPolicy    = errors.New("admin: 提交序号最高的证据只有端点的策略视图，缺少全网策略原文：请给出签名器的 latest.json 或检查点，保持恢复模式")
)

// Evidence 是一份证据，格式与独立检查点相同（网关导出、端点导出、检查点、最新提交记录）：一组状态对象（可缺）、
// 设备绑定、隧道证书与显示名对象。来源只用于报告。Current 表示它是最新确认记录（见上），由调用方按来源判定。
//
// 端点导出里的是这台设备的策略视图与按设备的证明（ADR 0026）：它能证明提交序号、成员与撤销，提供绑定，
// 但不含全网策略原文，不能作为重建的基准。基准只取全网证据（网关、检查点、最新提交记录）。
type Evidence struct {
	Source  string
	File    *checkpoint.File
	Current bool
}

// ReconcileReport 是核对的结果。
type ReconcileReport struct {
	Base                            string    // 基准取自哪份证据；“本机”表示本机登记簿已是最新
	BaseSeq                         uint64    // 基准的提交序号
	BaseVersions                    [3]uint64 // 基准的策略、成员、撤销版本
	NewSeq                          uint64
	NewVersions                     [3]uint64
	Active, Revoked, Updated, Added int
	Missing                         []string // 找不到绑定的设备
	// KeptRevoked 是本机登记簿里已撤销、基准成员里却还有的设备：撤销不可逆，保持撤销，随核对后的第一版状态发布。
	KeptRevoked    []string
	Used, Rejected []string // 验签通过 / 不通过的证据
	Current        []string // 验签通过的最新确认记录
}

type evBundle struct {
	src string
	b   *checkpoint.Bundle
	raw [4][]byte // 证明、策略、成员、撤销
}

// Reconcile 按证据核对并解除恢复模式。margin 是版本与序号跳过的余量。
func (a *Admin) Reconcile(ctx context.Context, evs []Evidence, margin uint64) (*ReconcileReport, error) {
	if margin == 0 {
		margin = DefaultReconcileMargin
	}
	r := &ReconcileReport{}
	// 1. 逐份验签。top 是提交序号最高的一组（不论适用范围），base 是序号最高的全网一组。
	// 同一序号内容不同：分叉，不能自动处理。比较按策略版本、全量策略摘要、成员与撤销引用，所以视图与全量可比。
	var base, top *evBundle
	for _, ev := range evs {
		f := ev.File
		if f == nil || f.NetworkID != a.Trust.NetworkID || f.Generation != a.Trust.Generation {
			r.Rejected = append(r.Rejected, ev.Source)
			continue
		}
		if f.Proof == nil {
			continue
		}
		// 证明的适用范围不论：全网的与单台端点的都由状态签名密钥签署，都是权威状态（VerifyBundle 按范围验策略或视图）。
		b, err := checkpoint.VerifyBundle(a.Trust, f.Proof, f.Policy, f.Membership, f.Revocation)
		if err != nil {
			r.Rejected = append(r.Rejected, ev.Source)
			continue
		}
		r.Used = append(r.Used, ev.Source)
		if ev.Current {
			r.Current = append(r.Current, ev.Source)
		}
		cand := &evBundle{src: ev.Source, b: b, raw: [4][]byte{f.Proof, f.Policy, f.Membership, f.Revocation}}
		switch {
		case top == nil || b.Proof.Sequence > top.b.Proof.Sequence:
			top = cand
		case b.Proof.Sequence == top.b.Proof.Sequence && !sameState(b, top.b):
			return r, fmt.Errorf("%w（序号 %d：%s 与 %s）", ErrEvidenceFork, b.Proof.Sequence, ev.Source, top.src)
		}
		if b.View == nil && (base == nil || b.Proof.Sequence > base.b.Proof.Sequence) {
			base = cand
		}
	}
	if top == nil {
		return r, ErrNoEvidence
	}
	if len(r.Current) == 0 {
		return r, ErrNotCurrent
	}
	// 序号最高的只有视图：除非本机登记簿更新（事务里核对），否则缺少重建所需的全网策略原文。
	needFull := base == nil || base.b.Proof.Sequence < top.b.Proof.Sequence
	// 2. 证据里的绑定、证书与显示名：验签，绑定按摘要与设备索引，证书按指纹配给绑定。
	certs := map[string]string{} // 证书指纹 → PEM
	certInfo := map[string]*nebcert.Info{}
	for _, ev := range evs {
		if ev.File == nil {
			continue
		}
		for _, pem := range ev.File.Certs {
			if info, err := nebcert.InspectDevice([]byte(a.Trust.CACertPEM), []byte(pem)); err == nil {
				certs[info.Fingerprint], certInfo[info.Fingerprint] = pem, info
			}
		}
	}
	pool := map[[32]byte]poolBinding{}
	byDevice := map[string][]poolBinding{}
	names := map[string]nameObj{}
	for _, ev := range evs {
		if ev.File == nil {
			continue
		}
		for _, raw := range ev.File.Bindings {
			var b core.DeviceBinding
			if core.Verify(raw, a.Trust.NetworkID, a.Trust.Resolver(), &b) != nil || b.NetworkID != a.Trust.NetworkID {
				continue
			}
			d := core.Digest(raw)
			if _, seen := pool[d]; seen {
				continue
			}
			pb := poolBinding{raw: raw, b: b}
			if info := certInfo[b.CertFingerprint]; info != nil && info.DeviceID == b.DeviceID && bytes.Equal(info.TunnelPublicKey, b.TunnelPublicKey) {
				pb.cert = certs[b.CertFingerprint]
			}
			pool[d] = pb
			byDevice[b.DeviceID] = append(byDevice[b.DeviceID], pb)
		}
		for _, raw := range ev.File.Names {
			var n core.DeviceName
			if core.Verify(raw, a.Trust.NetworkID, a.Trust.Resolver(), &n) != nil {
				continue
			}
			if cur, ok := names[n.DeviceID]; !ok || n.NameVersion > cur.n.NameVersion {
				names[n.DeviceID] = nameObj{raw: raw, n: n}
			}
		}
	}
	tp := top.b.Proof
	r.Base, r.BaseSeq = top.src, tp.Sequence
	r.BaseVersions = [3]uint64{tp.Policy.Version, tp.Membership.Version, tp.Revocation.Version}

	err := a.db.Update(ctx, func(tx *sql.Tx) error {
		rec, err := recovery.Load(ctx, tx)
		if err != nil {
			return err
		}
		if !rec.Active {
			return ErrNotRecovering
		}
		saved, err := loadSaved(ctx, tx)
		if err != nil {
			return err
		}
		switch {
		case saved.Sequence > tp.Sequence:
			// 本机登记簿比全部证据都新：证据里没有更新的状态，本机即基准，不重建。
			r.Base, r.BaseSeq = "本机", saved.Sequence
			r.BaseVersions = saved.Versions
		case saved.Sequence == tp.Sequence && saved.Committed && !savedSame(saved, top.b):
			return fmt.Errorf("%w（序号 %d：本机与 %s）", ErrEvidenceFork, tp.Sequence, top.src)
		case needFull:
			return fmt.Errorf("%w（序号 %d：%s）", ErrNoFullPolicy, tp.Sequence, top.src)
		default:
			r.Base = base.src
			if err := a.rebuild(ctx, tx, base, pool, byDevice, names, margin, r); err != nil {
				return err
			}
			saved = freshness.Saved{Sequence: tp.Sequence, Committed: true, Versions: r.BaseVersions}
			for i := range saved.Digests {
				d := core.Digest(base.raw[i+1])
				saved.Digests[i] = d[:]
			}
		}
		// 3. 三份对象各跳 margin 重签一版；提交序号同样跳过 margin（签名器提交这一版时再加一）。
		saved.Sequence += margin - 1
		enc, err := cbor.Marshal(saved)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `insert into signer_state(id, state) values(1, ?) on conflict(id) do update set state = excluded.state`, enc); err != nil {
			return err
		}
		if _, _, err := a.signStateStep(ctx, tx, nil, margin); err != nil {
			return err
		}
		r.NewSeq = saved.Sequence + 1
		for i, kind := range []string{"", "membership", "revocation"} {
			if i == 0 {
				if err := tx.QueryRowContext(ctx, `select version from policies order by version desc limit 1`).Scan(&r.NewVersions[0]); err != nil {
					return err
				}
				continue
			}
			if r.NewVersions[i], _, err = latestState(ctx, tx, kind); err != nil {
				return err
			}
		}
		if err := tx.QueryRowContext(ctx, `select count(*) filter (where state = 'active'), count(*) filter (where state = 'revoked') from devices`).Scan(&r.Active, &r.Revoked); err != nil {
			return err
		}
		return recovery.Exit(ctx, tx, a.now())
	})
	return r, err
}

type poolBinding struct {
	raw  []byte
	b    core.DeviceBinding
	cert string
}

type nameObj struct {
	raw []byte
	n   core.DeviceName
}

// sameState 比较同一提交序号的两组证据是否是同一状态：策略版本与全量策略摘要（视图取它写的 PolicyDigest）、
// 成员与撤销引用。视图与全量、两台设备的视图之间都可比。
func sameState(x, y *checkpoint.Bundle) bool {
	eq := func(a, b core.ContentRef) bool { return a.Version == b.Version && bytes.Equal(a.Digest, b.Digest) }
	return x.Proof.Policy.Version == y.Proof.Policy.Version && x.PolicyBasis == y.PolicyBasis &&
		eq(x.Proof.Membership, y.Proof.Membership) && eq(x.Proof.Revocation, y.Proof.Revocation)
}

// savedSame 比较本机登记簿记下的已提交状态（全量策略摘要）与一组证据。
func savedSame(s freshness.Saved, b *checkpoint.Bundle) bool {
	p := b.Proof
	if s.Versions[0] != p.Policy.Version || !bytes.Equal(s.Digests[0], b.PolicyBasis[:]) {
		return false
	}
	for i, ref := range []core.ContentRef{p.Membership, p.Revocation} {
		if s.Versions[i+1] != ref.Version || !bytes.Equal(s.Digests[i+1], ref.Digest) {
			return false
		}
	}
	return true
}

func loadSaved(ctx context.Context, tx *sql.Tx) (freshness.Saved, error) {
	var s freshness.Saved
	var enc []byte
	e := tx.QueryRowContext(ctx, `select state from signer_state where id = 1`).Scan(&enc)
	if errors.Is(e, sql.ErrNoRows) {
		return s, nil
	}
	if e != nil {
		return s, e
	}
	return s, cbor.Unmarshal(enc, &s)
}

// rebuild 按基准那一组重建登记簿：成员快照里的设备为活跃（取摘要相符的那份绑定），撤销名单上的与不在成员里的为已撤销；
// 记下全部见过的公钥；存入基准的三份对象；想要的规则取基准策略；不在基准策略里的规则授权世代跳过 margin。
func (a *Admin) rebuild(ctx context.Context, tx *sql.Tx, base *evBundle, pool map[[32]byte]poolBinding, byDevice map[string][]poolBinding,
	names map[string]nameObj, margin uint64, r *ReconcileReport) error {
	now := a.now()
	// 本机登记簿里的绑定（含历史）也算证据：它们由签发密钥签署。
	own := map[string]ownDevice{}
	rows, err := tx.QueryContext(ctx, `select device_id, state, binding, cert_pem, name, name_obj from devices`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var d ownDevice
		if err := rows.Scan(&d.id, &d.state, &d.binding, &d.cert, &d.name, &d.nameObj); err != nil {
			rows.Close()
			return err
		}
		own[d.id] = d
	}
	if err := rows.Close(); err != nil {
		return err
	}
	find := func(id string, digest []byte) (poolBinding, bool) {
		var want [32]byte
		copy(want[:], digest)
		if pb, ok := pool[want]; ok && pb.b.DeviceID == id {
			return pb, true
		}
		if d, ok := own[id]; ok && core.Digest(d.binding) == want {
			var b core.DeviceBinding
			if core.Verify(d.binding, a.Trust.NetworkID, a.Trust.Resolver(), &b) == nil {
				return poolBinding{raw: d.binding, b: b, cert: d.cert}, true
			}
		}
		return poolBinding{}, false
	}
	anyBinding := func(id string) (poolBinding, bool) {
		if d, ok := own[id]; ok {
			var b core.DeviceBinding
			if core.Verify(d.binding, a.Trust.NetworkID, a.Trust.Resolver(), &b) == nil {
				return poolBinding{raw: d.binding, b: b, cert: d.cert}, true
			}
		}
		var best poolBinding
		for _, pb := range byDevice[id] {
			if pb.b.BindingVersion >= best.b.BindingVersion {
				best = pb
			}
		}
		return best, best.raw != nil
	}

	mem, rev := base.b.Membership, base.b.Revocation
	active := map[string]poolBinding{}
	for _, m := range mem.Members {
		pb, ok := find(m.DeviceID, m.BindingDigest)
		if !ok {
			r.Missing = append(r.Missing, m.DeviceID)
			continue
		}
		active[m.DeviceID] = pb
	}
	revoked := map[string]poolBinding{}
	for _, id := range rev.RevokedDeviceIDs {
		pb, ok := anyBinding(id)
		if !ok {
			r.Missing = append(r.Missing, id)
			continue
		}
		revoked[id] = pb
	}
	if len(r.Missing) > 0 {
		sort.Strings(r.Missing)
		return ErrEvidenceMissing
	}

	// 撤销不可逆：本机登记为已撤销的设备，即使基准成员里还有它（管理员撤销之后签名器还没提交就做了备份），
	// 也保持撤销，不因证据改回活跃。随后的 signStateStep 把它签进撤销名单。
	for id := range active {
		if d, ok := own[id]; ok && d.state != "active" {
			delete(active, id)
			r.KeptRevoked = append(r.KeptRevoked, id)
		}
	}
	sort.Strings(r.KeptRevoked)

	// 先撤销：撤销名单上的、以及本机登记为活跃却不在基准成员里的（成员只因撤销而减少）。
	for id, d := range own {
		if _, ok := active[id]; ok || d.state != "active" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `update devices set state = 'revoked', revoked_at = ? where device_id = ?`, now.Unix(), id); err != nil {
			return err
		}
	}
	for id, pb := range revoked {
		if _, ok := own[id]; ok {
			if _, err := tx.ExecContext(ctx, `update devices set state = 'revoked', revoked_at = coalesce(revoked_at, ?) where device_id = ?`, now.Unix(), id); err != nil {
				return err
			}
			continue
		}
		if err := a.insertDevice(ctx, tx, pb, "revoked", names, now); err != nil {
			return err
		}
		r.Added++
	}
	// 再把基准成员登记为活跃，取摘要相符的那份绑定（备份之后续过证、改过名的，换成新的一份）。
	for id, pb := range active {
		d, ok := own[id]
		if !ok {
			if err := a.insertDevice(ctx, tx, pb, "active", names, now); err != nil {
				return err
			}
			r.Added++
			continue
		}
		if !bytes.Equal(d.binding, pb.raw) {
			cert := pb.cert
			if cert == "" {
				cert = d.cert // 证据里没有证书：留着旧的，下次续证换新
			}
			if _, err := tx.ExecContext(ctx, `update devices set binding = ?, cert_pem = ?, virtual_ip = ? where device_id = ?`,
				pb.raw, cert, pb.b.VirtualIP, id); err != nil {
				return err
			}
			r.Updated++
		}
		if n, ok := names[id]; ok && n.n.NameVersion >= pb.b.NameVersion && !bytes.Equal(n.raw, d.nameObj) {
			if _, err := tx.ExecContext(ctx, `update devices set name = ?, name_obj = ? where device_id = ?`, n.n.Name, n.raw, id); err != nil {
				return err
			}
		}
	}
	// 见过的公钥全部记下：撤销的设备不能带着旧密钥回来。
	for _, pb := range pool {
		if err := useKeys(ctx, tx, pb.b); err != nil {
			return err
		}
	}
	// 基准的三份对象。
	for i, kind := range []string{"membership", "revocation"} {
		raw := base.raw[2+i]
		ver := []uint64{mem.Version, rev.Version}[i]
		if err := putObject(ctx, tx, `select raw from state_objects where kind = ? and version = ?`, `insert into state_objects(kind, version, raw, created_at) values(?,?,?,?)`,
			[]any{kind, ver}, []any{kind, ver, raw, now.Unix()}, raw); err != nil {
			return err
		}
	}
	pol := base.b.Policy
	if err := putObject(ctx, tx, `select raw from policies where version = ?`, `insert into policies(version, raw, created_at) values(?,?,?)`,
		[]any{pol.Version}, []any{pol.Version, base.raw[1], now.Unix()}, base.raw[1]); err != nil {
		return err
	}
	// 想要的规则取基准策略；授权世代不低于基准里的；不在基准里的规则世代跳过 margin，
	// 以免日后重建时用上备份之后已用过的世代号（旧的本地同意不能复用，POL-03）。
	enc, err := cbor.Marshal(pol.Rules)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `insert into policy_rules(id, rules) values(1, ?) on conflict(id) do update set rules = excluded.rules`, enc); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `update rule_gens set gen = gen + ?, present = 0`, margin); err != nil {
		return err
	}
	floor := margin
	for _, rl := range pol.Rules {
		if _, err := tx.ExecContext(ctx, `insert into rule_gens(rule_id, gen, present) values(?,?,1)
			on conflict(rule_id) do update set gen = max(excluded.gen, rule_gens.gen - ?), present = 1`, rl.RuleID, rl.GrantGeneration, margin); err != nil {
			return err
		}
		floor = max(floor, rl.GrantGeneration+margin)
	}
	// 本机与基准都没见过的规则编号（备份之后新建又删除的）：日后再建时世代从这个下限之上起，
	// 不回到 1。下限取本机与基准里见过的最大世代再加 margin，只升不降。
	var seen sql.NullInt64
	if err := tx.QueryRowContext(ctx, `select max(gen) from rule_gens`).Scan(&seen); err != nil {
		return err
	}
	floor = max(floor, uint64(seen.Int64)+margin)
	_, err = tx.ExecContext(ctx, `insert into rule_gens(rule_id, gen, present) values(?,?,0)
		on conflict(rule_id) do update set gen = max(excluded.gen, rule_gens.gen)`, genFloorKey, floor)
	return err
}

type ownDevice struct {
	id, state, cert, name string
	binding, nameObj      []byte
}

func (a *Admin) insertDevice(ctx context.Context, tx *sql.Tx, pb poolBinding, state string, names map[string]nameObj, now time.Time) error {
	name, nameRaw := pb.b.DeviceID, []byte(nil)
	if n, ok := names[pb.b.DeviceID]; ok {
		name, nameRaw = n.n.Name, n.raw
	}
	var revokedAt any
	if state == "revoked" {
		revokedAt = now.Unix()
	}
	_, err := tx.ExecContext(ctx, `insert into devices(device_id, auth_key, virtual_ip, name, state, binding, cert_pem, created_at, revoked_at, name_obj) values(?,?,?,?,?,?,?,?,?,?)`,
		pb.b.DeviceID, pb.b.AuthPublicKey, pb.b.VirtualIP, name, state, pb.raw, pb.cert, now.Unix(), revokedAt, nameRaw)
	return err
}

func useKeys(ctx context.Context, tx *sql.Tx, b core.DeviceBinding) error {
	for _, k := range [][]byte{b.TunnelPublicKey, b.AuthPublicKey, b.AuditPublicKey} {
		var owner string
		err := tx.QueryRowContext(ctx, `select device_id from used_keys where pubkey = ?`, k).Scan(&owner)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := tx.ExecContext(ctx, `insert into used_keys(pubkey, device_id) values(?,?)`, k, b.DeviceID); err != nil {
				return err
			}
		case err != nil:
			return err
		case owner != b.DeviceID:
			return fmt.Errorf("admin: 证据里一把公钥属于两台设备（%s、%s）", owner, b.DeviceID)
		}
	}
	return nil
}

// putObject 存入一份基准对象。同一版本已有不同内容时是分叉。
func putObject(ctx context.Context, tx *sql.Tx, sel, ins string, selArgs, insArgs []any, raw []byte) error {
	var have []byte
	err := tx.QueryRowContext(ctx, sel, selArgs...).Scan(&have)
	switch {
	case err == nil && bytes.Equal(have, raw):
		return nil
	case err == nil:
		return fmt.Errorf("%w：本机登记簿里同一版本是另一份内容", ErrEvidenceFork)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	_, err = tx.ExecContext(ctx, ins, insArgs...)
	return err
}

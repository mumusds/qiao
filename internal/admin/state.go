package admin

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/recovery"
	"github.com/mumusds/qiao/internal/store"
)

// 本文件维护“权威状态”的三份签名对象——策略、成员、撤销（POL-03、POL-07），
// 以及为它们签发短期证明的状态签名器（POL-05）。
//
// 三份对象由策略密钥签署，在登记簿每次变化（签发设备、撤销设备、改策略）时于同一事务里重算：
// 成员或撤销变了就出新版本；策略在规则变了或成员版本变了时出新版本（策略绑定成员版本）。
// 状态签名器是另一个进程、另一把密钥（freshness），只读取这里已提交的对象，不接受外部给的摘要。

// genFloorKey 是 rule_gens 里记“没见过的规则的世代下限”的那一行的键（规则编号不会是空串）。
// 只有 reconcile 写它：恢复出的登记簿不知道备份之后新建又删除过哪些规则，它们再建时不能回到世代 1。
const genFloorKey = ""

var migrationsV3 = `
create table state_objects(
  kind       text not null check(kind in ('membership','revocation')),
  version    integer not null,
  raw        blob not null,
  created_at integer not null,
  primary key(kind, version)
) strict;
-- 每条规则的授权世代。规则从策略里消失后再出现，世代加一：旧的本地同意不能复用（POL-03、T30）。
create table rule_gens(rule_id text primary key, gen integer not null, present integer not null) strict;
-- 管理员想要的规则（已解析为设备编号）。成员变化时据此重签策略。
create table policy_rules(id integer primary key check(id = 1), rules blob not null) strict;
-- 状态签名器的提交序号与已提交内容，重启后恢复。
create table signer_state(id integer primary key check(id = 1), state blob not null) strict;
`

// migrationViews：每台设备的策略视图（POL-07、ADR 0026）。与全量策略在同一事务里由策略密钥签出，
// 每个（版本，设备）只签一次、只插不改：同一版本出两份不同视图，端点会当作分叉而隔离。
var migrationViews = `
create table policy_views(
  version   integer not null,
  device_id text not null,
  raw       blob not null,
  primary key(version, device_id)
) strict;
`

func latestState(ctx context.Context, tx *sql.Tx, kind string) (ver uint64, raw []byte, err error) {
	err = tx.QueryRowContext(ctx, `select version, raw from state_objects where kind = ? order by version desc limit 1`, kind).Scan(&ver, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	return
}

func parentOf(raw []byte) []byte {
	if raw == nil {
		return nil
	}
	d := core.Digest(raw)
	return d[:]
}

// signState 在事务里把三份对象更新到与登记簿一致。desired 非 nil 时先把它记为管理员想要的规则。
// 返回当前策略的原文与版本。
func (a *Admin) signState(ctx context.Context, tx *sql.Tx, desired *[]core.Rule) (polRaw []byte, polVer uint64, err error) {
	return a.signStateStep(ctx, tx, desired, 0)
}

// signStateStep 同 signState。bump 大于 0 时三份对象无论变没变都重签一版，版本各跳 bump
// （从备份恢复后核对用，ADR 0020：跳过可能已被别处见过的版本号，不与它们撞号）。
func (a *Admin) signStateStep(ctx context.Context, tx *sql.Tx, desired *[]core.Rule, bump uint64) (polRaw []byte, polVer uint64, err error) {
	step := uint64(1)
	if bump > 0 {
		step = bump
	}
	if a.policy == nil {
		return nil, 0, errors.New("admin: 策略密钥未载入")
	}
	now := a.now().Unix()
	hdr := func(ver uint64, parent []byte) core.StateHeader {
		return core.StateHeader{NetworkID: a.Trust.NetworkID, Generation: a.Trust.Generation, Version: ver, ParentDigest: parent, IssuedAt: now}
	}

	// 1. 管理员想要的规则。
	var want []core.Rule
	if desired != nil {
		want = *desired
		enc, err := cbor.Marshal(want)
		if err != nil {
			return nil, 0, err
		}
		if _, err := tx.ExecContext(ctx, `insert into policy_rules(id, rules) values(1, ?) on conflict(id) do update set rules = excluded.rules`, enc); err != nil {
			return nil, 0, err
		}
	} else {
		var enc []byte
		e := tx.QueryRowContext(ctx, `select rules from policy_rules where id = 1`).Scan(&enc)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return nil, 0, e
		}
		if enc != nil {
			if err := cbor.Unmarshal(enc, &want); err != nil {
				return nil, 0, fmt.Errorf("admin: 保存的规则损坏: %w", err)
			}
		} else if a.DefaultOpen {
			// 从未签过策略的新网络：签入默认规则（ADR 0016）。已经签过任何一版策略的网络不动。
			var signedBefore int
			if err := tx.QueryRowContext(ctx, `select count(*) from policies`).Scan(&signedBefore); err != nil {
				return nil, 0, err
			}
			if signedBefore == 0 {
				want = []core.Rule{DefaultRule()}
				enc, err := cbor.Marshal(want)
				if err != nil {
					return nil, 0, err
				}
				if _, err := tx.ExecContext(ctx, `insert into policy_rules(id, rules) values(1, ?)`, enc); err != nil {
					return nil, 0, err
				}
			}
		}
	}

	// 2. 登记簿：活跃成员与撤销名单。
	rows, err := tx.QueryContext(ctx, `select device_id, state, binding from devices order by device_id`)
	if err != nil {
		return nil, 0, err
	}
	var members []core.MemberRef
	revIDs, revFPs := []string{}, []string{}
	active := map[string]bool{}
	for rows.Next() {
		var id, state string
		var binding []byte
		if err := rows.Scan(&id, &state, &binding); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if state == "active" {
			d := core.Digest(binding)
			members = append(members, core.MemberRef{DeviceID: id, BindingDigest: d[:]})
			active[id] = true
			continue
		}
		var b core.DeviceBinding
		if err := core.Verify(binding, a.Trust.NetworkID, a.Trust.Resolver(), &b); err != nil {
			rows.Close()
			return nil, 0, fmt.Errorf("admin: 登记簿里的绑定验证失败: %w", err)
		}
		revIDs, revFPs = append(revIDs, id), append(revFPs, b.CertFingerprint)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	// 被撤销设备续证之前的证书：隧道密钥续证不换，旧证书到期前仍是根证书签过的有效证书，设备拿它照样能完成握手。
	// 把还没到期的一并列入（到期后多留 revokedCertGrace，容忍各端时钟偏差）；到期的不列，免得名单只增不减地占签名对象的上限。
	seenFP := map[string]bool{}
	for _, fp := range revFPs {
		seenFP[fp] = true
	}
	for _, id := range revIDs {
		old, err := tx.QueryContext(ctx, `select binding from device_history where device_id = ? and change = 'renew'`, id)
		if err != nil {
			return nil, 0, err
		}
		for old.Next() {
			var raw []byte
			if err := old.Scan(&raw); err != nil {
				old.Close()
				return nil, 0, err
			}
			var b core.DeviceBinding
			if err := core.Verify(raw, a.Trust.NetworkID, a.Trust.Resolver(), &b); err != nil {
				old.Close()
				return nil, 0, fmt.Errorf("admin: 设备历史里的绑定验证失败: %w", err)
			}
			if b.DeviceID == id && !seenFP[b.CertFingerprint] && now < b.NotAfter+int64(revokedCertGrace/time.Second) {
				seenFP[b.CertFingerprint] = true
				revFPs = append(revFPs, b.CertFingerprint)
			}
		}
		if err := old.Close(); err != nil {
			return nil, 0, err
		}
	}
	sort.Strings(revFPs)

	// 3. 成员快照。
	memVer, memRaw, err := latestState(ctx, tx, "membership")
	if err != nil {
		return nil, 0, err
	}
	same := false
	if memRaw != nil {
		var cur core.MembershipSnapshot
		if err := core.Verify(memRaw, a.Trust.NetworkID, a.Trust.Resolver(), &cur); err != nil {
			return nil, 0, fmt.Errorf("admin: 本地保存的成员快照验证失败: %w", err)
		}
		same = len(cur.Members) == len(members)
		for i := 0; same && i < len(members); i++ {
			same = cur.Members[i].DeviceID == members[i].DeviceID && bytes.Equal(cur.Members[i].BindingDigest, members[i].BindingDigest)
		}
	}
	if !same || bump > 0 {
		memVer += step
		signed, err := core.Sign(a.policy, core.MembershipSnapshot{StateHeader: hdr(memVer, parentOf(memRaw)), Members: members})
		if errors.Is(err, core.ErrTooLarge) {
			return nil, 0, fmt.Errorf("%w（%d 台在网设备）", ErrMembershipFull, len(members))
		}
		if err != nil {
			return nil, 0, err
		}
		if _, err := tx.ExecContext(ctx, `insert into state_objects(kind, version, raw, created_at) values('membership',?,?,?)`, memVer, signed, now); err != nil {
			return nil, 0, err
		}
	}

	// 4. 撤销状态。
	revVer, revRaw, err := latestState(ctx, tx, "revocation")
	if err != nil {
		return nil, 0, err
	}
	same = false
	if revRaw != nil {
		var cur core.RevocationState
		if err := core.Verify(revRaw, a.Trust.NetworkID, a.Trust.Resolver(), &cur); err != nil {
			return nil, 0, fmt.Errorf("admin: 本地保存的撤销状态验证失败: %w", err)
		}
		same = fmt.Sprint(cur.RevokedDeviceIDs) == fmt.Sprint(revIDs) && fmt.Sprint(cur.RevokedCertFingerprints) == fmt.Sprint(revFPs)
	}
	if !same || bump > 0 {
		revVer += step
		signed, err := core.Sign(a.policy, core.RevocationState{StateHeader: hdr(revVer, parentOf(revRaw)), RevokedCertFingerprints: revFPs, RevokedDeviceIDs: revIDs})
		if errors.Is(err, core.ErrTooLarge) {
			return nil, 0, fmt.Errorf("%w（已撤销 %d 台）", ErrRevocationFull, len(revIDs))
		}
		if err != nil {
			return nil, 0, err
		}
		if _, err := tx.ExecContext(ctx, `insert into state_objects(kind, version, raw, created_at) values('revocation',?,?,?)`, revVer, signed, now); err != nil {
			return nil, 0, err
		}
	}

	// 5. 策略：只保留两端都是活跃成员的规则，并定出每条规则的授权世代。
	var rules []core.Rule
	if _, err := tx.ExecContext(ctx, `create temp table if not exists keep_rules(rule_id text primary key)`); err != nil {
		return nil, 0, err
	}
	if _, err := tx.ExecContext(ctx, `delete from keep_rules`); err != nil {
		return nil, 0, err
	}
	for _, r := range want {
		if (r.SrcDeviceID != core.AnyDevice && !active[r.SrcDeviceID]) || (r.DstDeviceID != core.AnyDevice && !active[r.DstDeviceID]) {
			continue
		}
		var gen uint64
		var present int
		e := tx.QueryRowContext(ctx, `select gen, present from rule_gens where rule_id = ?`, r.RuleID).Scan(&gen, &present)
		switch {
		case errors.Is(e, sql.ErrNoRows):
			// 没见过的规则：从 1 起；核对（reconcile）之后从记下的下限之上起。
			var floor uint64
			if fe := tx.QueryRowContext(ctx, `select gen from rule_gens where rule_id = ?`, genFloorKey).Scan(&floor); fe != nil && !errors.Is(fe, sql.ErrNoRows) {
				return nil, 0, fe
			}
			gen = floor + 1
		case e != nil:
			return nil, 0, e
		case present == 0:
			gen++ // 删除后重建
		}
		if _, err := tx.ExecContext(ctx, `insert into rule_gens(rule_id, gen, present) values(?,?,1)
			on conflict(rule_id) do update set gen = excluded.gen, present = 1`, r.RuleID, gen); err != nil {
			return nil, 0, err
		}
		if _, err := tx.ExecContext(ctx, `insert or ignore into keep_rules(rule_id) values(?)`, r.RuleID); err != nil {
			return nil, 0, err
		}
		r.GrantGeneration = gen
		rules = append(rules, r)
	}
	if _, err := tx.ExecContext(ctx, `update rule_gens set present = 0 where rule_id not in (select rule_id from keep_rules)`); err != nil {
		return nil, 0, err
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].RuleID < rules[j].RuleID })

	var cur []byte
	e := tx.QueryRowContext(ctx, `select version, raw from policies order by version desc limit 1`).Scan(&polVer, &cur)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return nil, 0, e
	}
	if cur != nil {
		var p core.PolicySnapshot
		if err := core.Verify(cur, a.Trust.NetworkID, a.Trust.Resolver(), &p); err != nil {
			return nil, 0, fmt.Errorf("admin: 本地保存的当前策略验证失败: %w", err)
		}
		if bump == 0 && rulesEqual(p.Rules, rules) && p.MembershipVersion == memVer {
			// 没有新版本；补签缺的视图（这一版签出时还没有视图表的库）。
			return cur, polVer, a.signViews(ctx, tx, &p, cur, now)
		}
	}
	polVer += step
	full := core.PolicySnapshot{StateHeader: hdr(polVer, parentOf(cur)), MembershipVersion: memVer, Rules: rules}
	signed, err := core.Sign(a.policy, full)
	if err != nil {
		return nil, 0, err
	}
	if _, err := tx.ExecContext(ctx, `insert into policies(version, raw, created_at) values(?,?,?)`, polVer, signed, now); err != nil {
		return nil, 0, err
	}
	return signed, polVer, a.signViews(ctx, tx, &full, signed, now)
}

// signViews 为登记簿里每台设备（在用的与已撤销的）签这一版策略的视图，已有的不重签（ADR 0026）。
// 已撤销的设备也有：它靠自己的视图与证明及时得知被撤销；它的具名规则已不在策略里。
func (a *Admin) signViews(ctx context.Context, tx *sql.Tx, full *core.PolicySnapshot, fullRaw []byte, now int64) error {
	rows, err := tx.QueryContext(ctx, `select d.device_id from devices d
		where not exists (select 1 from policy_views v where v.version = ? and v.device_id = d.device_id)
		order by d.device_id`, full.Version)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range ids {
		raw, err := core.Sign(a.policy, core.NewPolicyView(full, fullRaw, id))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `insert into policy_views(version, device_id, raw) values(?,?,?)`, full.Version, id, raw); err != nil {
			return err
		}
	}
	// 签名器只读当前版本的视图；旧版本的随之删去，表的大小只随设备数变化。全量策略的历史仍在 policies 里。
	_, err = tx.ExecContext(ctx, `delete from policy_views where version < ?`, full.Version)
	return err
}

// RefreshState 在登记簿变化之后把三份对象更新到一致。
func (a *Admin) RefreshState(ctx context.Context) error {
	return a.db.Update(ctx, func(tx *sql.Tx) error {
		if err := notRecovering(ctx, tx); err != nil {
			return err
		}
		_, _, err := a.signState(ctx, tx, nil)
		return err
	})
}

// State 是当前权威状态的三份签名对象原文。
type State struct {
	Policy, Membership, Revocation []byte
}

func currentState(ctx context.Context, db *store.DB) (*State, error) {
	var st *State
	err := db.View(ctx, func(tx *sql.Tx) (err error) {
		st, err = currentStateTx(ctx, tx)
		return err
	})
	return st, err
}

func currentStateTx(ctx context.Context, tx *sql.Tx) (*State, error) {
	st := &State{}
	e := tx.QueryRowContext(ctx, `select raw from policies order by version desc limit 1`).Scan(&st.Policy)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	var err error
	if _, st.Membership, err = latestState(ctx, tx, "membership"); err != nil {
		return nil, err
	}
	_, st.Revocation, err = latestState(ctx, tx, "revocation")
	return st, err
}

// CurrentState 返回当前的三份对象；尚未签过时各项为 nil。
func (a *Admin) CurrentState(ctx context.Context) (*State, error) { return currentState(ctx, a.db) }

// revokedCertGrace：被撤销设备的旧证书到期之后，还在撤销名单里多留这么久。
const revokedCertGrace = 24 * time.Hour

// 成员快照与撤销状态都是单个签名对象，受 core.MaxObjectSize（64 KiB）限制：
// 成员快照每台在网设备一条，约 973 台到顶；撤销状态记着本信任世代撤销过的全部设备，只增不减，
// 约 680 台到顶，之后不能再撤销，只能做信任世代轮换（dev/13）。条目大小固定，见 M3-A 第十二批交接。
var (
	ErrMembershipFull = errors.New("admin: 成员快照已到签名对象上限（64 KiB），不能再增加在网设备")
	ErrRevocationFull = errors.New("admin: 撤销状态已到签名对象上限（64 KiB），本信任世代不能再撤销设备；须做信任世代轮换（docs/dev/13）")
)

// Usage 是成员快照与撤销状态两份签名对象的大小（字节）与条目数，用来在到顶之前提醒管理员。
type Usage struct {
	MembershipBytes, Members int
	RevocationBytes, Revoked int
}

// Usage 读出当前两份对象的大小与条目数；还没签过的一项为零。
func (a *Admin) Usage(ctx context.Context) (Usage, error) {
	st, err := currentState(ctx, a.db)
	if err != nil {
		return Usage{}, err
	}
	var u Usage
	if st.Membership != nil {
		var m core.MembershipSnapshot
		if err := core.Verify(st.Membership, a.Trust.NetworkID, a.Trust.Resolver(), &m); err != nil {
			return Usage{}, fmt.Errorf("admin: 本地保存的成员快照验证失败: %w", err)
		}
		u.MembershipBytes, u.Members = len(st.Membership), len(m.Members)
	}
	if st.Revocation != nil {
		var r core.RevocationState
		if err := core.Verify(st.Revocation, a.Trust.NetworkID, a.Trust.Resolver(), &r); err != nil {
			return Usage{}, fmt.Errorf("admin: 本地保存的撤销状态验证失败: %w", err)
		}
		u.RevocationBytes, u.Revoked = len(st.Revocation), len(r.RevokedDeviceIDs)
	}
	return u, nil
}

// ---------- 状态签名器 ----------

// ErrNoState 表示登记簿里还没有完整的权威状态可供证明。
var ErrNoState = errors.New("admin: 还没有可证明的权威状态（先运行 qiao-admin policy）")

// Signer 是状态签名器（POL-05）。它只持有 freshness 密钥，只为登记簿里已提交、
// 自己重新验过签的状态签发短期证明。读不到权威状态时不签（“停止续租”）。
type Signer struct {
	Trust *core.TrustBundle
	db    *store.DB
	auth  *freshness.Authority
	// persisted 是这个进程最后一次读到或写进登记簿的签名器状态。落盘失败（磁盘满）时内存里的提交已前进、
	// 登记簿没有：下一轮按它核对登记簿，不误判为“被别人改动”，重新落盘成功后才签（序号不回退，也不跳签）。
	persisted freshness.Saved
}

// Devices 返回签发端登记过的全部设备（含已撤销的）的绑定、隧道证书与显示名对象，写进独立检查点：
// 网关据此验审计批次的签名（AUD-03），签发端从备份恢复后据此核对（ADR 0020）。
func (s *Signer) Devices(ctx context.Context) (bindings [][]byte, certs []string, names [][]byte, err error) {
	bindings, certs, names = [][]byte{}, []string{}, [][]byte{}
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `select binding, cert_pem, name_obj from devices order by device_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw, name []byte
			var cert string
			if err := rows.Scan(&raw, &cert, &name); err != nil {
				return err
			}
			bindings = append(bindings, raw)
			if cert != "" {
				certs = append(certs, cert)
			}
			if name != nil {
				names = append(names, name)
			}
		}
		return rows.Err()
	})
	return
}

// OpenSigner 打开签名器。dir 是管理端的状态目录。
func OpenSigner(ctx context.Context, dir string, secret []byte, now func() time.Time, maxLife time.Duration) (*Signer, error) {
	data, err := os.ReadFile(filepath.Join(dir, fileTrust))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotInit
	}
	if err != nil {
		return nil, err
	}
	t, err := core.ParseTrustBundle(data)
	if err != nil {
		return nil, err
	}
	key, err := keystore.Load(filepath.Join(dir, fileFreshness), secret, core.PurposeFreshness)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(key.Public(), t.FreshnessKey) {
		return nil, fmt.Errorf("admin: 状态签名密钥文件与信任根不符")
	}
	db, err := store.Open(ctx, filepath.Join(dir, fileDB), migrations)
	if err != nil {
		return nil, err
	}
	auth, err := freshness.NewAuthority(t.NetworkID, t.Generation, key, t.Resolver(), now, maxLife)
	if err != nil {
		db.Close()
		return nil, err
	}
	var enc []byte
	err = db.View(ctx, func(tx *sql.Tx) error {
		e := tx.QueryRowContext(ctx, `select state from signer_state where id = 1`).Scan(&enc)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		return e
	})
	if err == nil && enc != nil {
		var s freshness.Saved
		if err = cbor.Unmarshal(enc, &s); err == nil {
			err = auth.Restore(s)
		}
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("admin: 恢复签名器状态: %w", err)
	}
	return &Signer{Trust: t, db: db, auth: auth, persisted: auth.Saved()}, nil
}

func (s *Signer) Close() error { return s.db.Close() }

// ErrSignerStale 表示登记簿里的签名器状态与这个进程内存里的不同：核对（reconcile）改过它，或有另一个签名器在用同一目录。
// 再签只会造出回退或分叉的证明，停下，重启签名器。
var ErrSignerStale = errors.New("admin: 登记簿里的签名器状态已被改动（核对之后，或另一个签名器在用同一目录）：重启签名器")

// Halt 在网关报告回退或分叉时置恢复模式：本机的权威状态不可信，签署、批准、撤销、发布一律停下，等 qiao-admin reconcile。
// 已在恢复模式时不改动原来的记录。
func (s *Signer) Halt(ctx context.Context) error {
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		rec, err := recovery.Load(ctx, tx)
		if err != nil || rec.Active {
			return err
		}
		saved, err := loadSaved(ctx, tx)
		if err != nil {
			return err
		}
		return recovery.Enter(ctx, tx, time.Now(), time.Unix(0, 0), saved.Sequence)
	})
}

// StateKey 返回当前三份对象的摘要串。签名器用它发现登记簿有了新状态（新策略、新成员、新撤销），
// 以便立刻签发，而不是等到下一个周期：撤销与收回权限不应被续签间隔拖住。
func (s *Signer) StateKey(ctx context.Context) (string, error) {
	st, err := currentState(ctx, s.db)
	if err != nil {
		return "", err
	}
	p, m, r := core.Digest(st.Policy), core.Digest(st.Membership), core.Digest(st.Revocation)
	return fmt.Sprintf("%x/%x/%x", p[:8], m[:8], r[:8]), nil
}

// catchUp 用在登记簿两轮之间出了不止一个新版本时（例如接连批准两台设备、批量续证）：按版本顺序逐个提交
// 已提交版本之后的每一份对象。每一步仍由 Commit 核对签名、世代、父摘要与策略—成员一致，不跳过任何版本，
// 也不放宽链条：中间缺了一份或被改过，照样拒绝。中间版本只提交、不签证明。
func (s *Signer) catchUp(ctx context.Context) error {
	sv := s.auth.Saved()
	var pols, mems, revs [][]byte
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql string
			ver uint64
			out *[][]byte
		}{
			{`select raw from policies where version >= ? order by version`, sv.Versions[0], &pols},
			{`select raw from state_objects where kind = 'membership' and version >= ? order by version`, sv.Versions[1], &mems},
			{`select raw from state_objects where kind = 'revocation' and version >= ? order by version`, sv.Versions[2], &revs},
		} {
			rows, err := tx.QueryContext(ctx, q.sql, q.ver)
			if err != nil {
				return err
			}
			for rows.Next() {
				var raw []byte
				if err := rows.Scan(&raw); err != nil {
					rows.Close()
					return err
				}
				*q.out = append(*q.out, raw)
			}
			if err := rows.Close(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(pols) == 0 || len(mems) == 0 || len(revs) == 0 {
		return fmt.Errorf("%w: 登记簿里找不到已提交的那一版", freshness.ErrBrokenChain)
	}
	// 第一份是已提交的那一版（Commit 会核对它的摘要没变）。撤销对象与另两份互不约束，先逐个追上；
	// 策略绑定成员版本：每出一版策略，若与当前成员版本对不上，就把成员推进一版再试。
	p, m, r := pols[0], mems[0], revs[0]
	for _, next := range revs[1:] {
		if err := s.auth.Commit(p, m, next); err != nil {
			return err
		}
		r = next
	}
	j := 1
	for _, next := range pols[1:] {
		err := s.auth.Commit(next, m, r)
		if errors.Is(err, freshness.ErrInconsistent) && j < len(mems) {
			m, j = mems[j], j+1
			err = s.auth.Commit(next, m, r)
		}
		if err != nil {
			return err
		}
		p = next
	}
	if j < len(mems) {
		return fmt.Errorf("%w: 成员版本之后没有与之对应的策略", freshness.ErrBrokenChain)
	}
	return nil
}

// IssuedState 是签名器一轮签出的全部内容：全网的一组（网关、最新提交记录与检查点用），
// 与每台设备的证明及其策略视图（网关转给各设备，ADR 0026）。
type IssuedState struct {
	freshness.Bundle
	Views []freshness.ViewProof
	// Missing 是登记簿里有、但当前策略版本没有视图的设备：不给它们签证明，由调用方报告。
	Missing []string
}

// Issue 读取登记簿里的当前状态，核验并提交，把提交序号落盘，然后签发一份全网证明，
// 并为每台设备核对它的策略视图、签一份只适用于它的证明。
// 两轮之间有多个新版本时先按顺序逐个提交（catchUp）。
// 返回可直接交给网关转发的整组对象。
func (s *Signer) Issue(ctx context.Context, lifetime time.Duration) (*IssuedState, error) {
	before := s.persisted
	inStep := func(tx *sql.Tx) error {
		if err := notRecovering(ctx, tx); err != nil {
			return err
		}
		saved, err := loadSaved(ctx, tx)
		if err != nil {
			return err
		}
		if saved.Sequence != before.Sequence || saved.Committed != before.Committed {
			return ErrSignerStale
		}
		return nil
	}
	if err := s.db.View(ctx, inStep); err != nil {
		return nil, err
	}
	var st *State
	var views []freshness.ViewProof
	var missing []string
	for try := 0; ; try++ {
		// 三份对象与各设备的视图在同一个只读事务里读：分两次读，其间管理端签了新策略（旧版本的视图随之删去），
		// 这一轮所有设备就都拿不到证明。
		err := s.db.View(ctx, func(tx *sql.Tx) (err error) {
			if st, err = currentStateTx(ctx, tx); err != nil || st.Policy == nil {
				return err
			}
			views, missing, err = s.views(ctx, tx, st.Policy)
			return err
		})
		if err != nil {
			return nil, err
		}
		if st.Policy == nil || st.Membership == nil || st.Revocation == nil {
			return nil, ErrNoState
		}
		err = s.auth.Commit(st.Policy, st.Membership, st.Revocation)
		if err == nil {
			break
		}
		if !errors.Is(err, freshness.ErrBrokenChain) || try == 2 {
			return nil, err
		}
		if err := s.catchUp(ctx); err != nil {
			return nil, err
		}
	}
	sv := s.auth.Saved()
	enc, err := cbor.Marshal(sv)
	if err != nil {
		return nil, err
	}
	if err := s.db.Update(ctx, func(tx *sql.Tx) error {
		if err := inStep(tx); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `insert into signer_state(id, state) values(1, ?) on conflict(id) do update set state = excluded.state`, enc)
		return err
	}); err != nil {
		return nil, err // 没落盘就不签；存储故障时 store.IsStorage(err) 为真
	}
	s.persisted = sv
	proof, err := s.auth.Issue(lifetime)
	if err != nil {
		return nil, err
	}
	out := &IssuedState{Bundle: freshness.Bundle{Proof: proof, Policy: st.Policy, Membership: st.Membership, Revocation: st.Revocation}}
	out.Missing = missing
	for _, v := range views {
		// 签名器重算每份视图、逐字节比较之后才签；对不上的说明登记簿被改过，整轮不发（只紧不松）。
		p, err := s.auth.IssueView(v.DeviceID, v.Policy, lifetime)
		if err != nil {
			return nil, err
		}
		v.Proof = p
		out.Views = append(out.Views, v)
	}
	return out, nil
}

// views 读出当前策略版本的全部视图，以及登记簿里有、却没有视图的设备。
func (s *Signer) views(ctx context.Context, tx *sql.Tx, polRaw []byte) (views []freshness.ViewProof, missing []string, err error) {
	var pol core.PolicySnapshot
	if err := core.Verify(polRaw, s.Trust.NetworkID, s.Trust.Resolver(), &pol); err != nil {
		return nil, nil, err
	}
	err = func() error {
		rows, err := tx.QueryContext(ctx, `select d.device_id, v.raw from devices d
			left join policy_views v on v.device_id = d.device_id and v.version = ? order by d.device_id`, pol.Version)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				return err
			}
			if raw == nil {
				missing = append(missing, id)
				continue
			}
			views = append(views, freshness.ViewProof{DeviceID: id, Policy: raw})
		}
		return rows.Err()
	}()
	return views, missing, err
}

// Package sync 是网关的同步服务：保存经验证的策略快照，按设备分发，并回答“谁可以得知谁的候选地址”（GW-02、GW-03）。
//
// 网关没有任何签名密钥。这里保存和转交的都是签名对象的原文，设备收到后自己验证。
package sync

import (
	"sort"

	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mumusds/qiao/internal/freshness"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/store"
)

// Migrations 是网关库的全部迁移：入网的表加上本包的表。
var Migrations = append(append([]store.Migration{}, enroll.Migrations...), store.Migration{Version: 2, SQL: `
-- 当前策略快照。网关只保存、转交，验证过才入库；它没有策略密钥，改不了内容。
create table policy(
  id      integer primary key check(id = 1),
  version integer not null,
  raw     blob not null
) strict;
create table device_nonces(nonce blob primary key, seen_at integer not null) strict;
`}, store.Migration{Version: 3, SQL: `
-- 状态签名器最近交来的一组对象。网关只存转；它没有任何一把签名密钥。
create table state_bundle(
  id         integer primary key check(id = 1),
  sequence   integer not null,
  issued_at  integer not null,
  proof      blob not null,
  policy     blob not null,
  membership blob not null,
  revocation blob not null
) strict;
-- 每台设备的策略送达与应用情况（GW-03 三态）。“已生效”只取自设备签名的确认。
create table policy_status(
  device_id         text primary key,
  delivered_version integer not null default 0,
  delivered_at      integer not null default 0,
  ack_version       integer not null default 0,
  ack_applied       integer not null default 0,
  ack_reason        text not null default '',
  ack_at            integer not null default 0,
  ack_raw           blob
) strict;
`}, auth.Migration)

var (
	ErrStale      = errors.New("sync: 策略版本不高于网关已有的版本")
	ErrDeviceAuth = errors.New("sync: 设备凭据无效")
	ErrBadPolicy  = errors.New("sync: 策略快照未通过验证")
)

// RequestSkew 是设备调用凭据允许的时间偏差。默认值见 docs/dev/10。
const RequestSkew = 2 * time.Minute

type member struct {
	deviceID string
	ip       netip.Addr
	authKey  []byte
	binding  []byte
}

// view 是从库里算出的只读快照：成员表与“谁和谁之间有规则”。
type view struct {
	byID    map[string]*member
	byKeyID map[string]*member // 授权公钥的密钥 ID → 成员
	pairs   map[[2]netip.Addr]struct{}
	policy  []byte
	version uint64
}

// Service 是网关的同步服务（GW-02、GW-03 的分发部分）。
type Service struct {
	db    *store.DB
	trust *core.TrustBundle
	now   func() time.Time
	cur   atomic.Pointer[view]
}

// NewService 打开同步服务并算出初始视图。
func NewService(ctx context.Context, db *store.DB, trust *core.TrustBundle, now func() time.Time) (*Service, error) {
	if now == nil {
		now = time.Now
	}
	s := &Service{db: db, trust: trust, now: now}
	s.cur.Store(&view{})
	return s, s.Refresh(ctx)
}

// Refresh 重新从库里算出视图。发布策略后、以及定期（新设备签发后）调用。
func (s *Service) Refresh(ctx context.Context) error {
	v := &view{byID: map[string]*member{}, byKeyID: map[string]*member{}, pairs: map[[2]netip.Addr]struct{}{}}
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `select binding from enrollments where state = 'issued'`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var b core.DeviceBinding
			// 入库时验过一次；这里再验，库文件被改动的绑定不会进入视图。
			if err := core.Verify(raw, s.trust.NetworkID, s.trust.Resolver(), &b); err != nil {
				continue
			}
			if identity.CheckBinding(s.trust.NetworkID, s.trust.Prefix(), b) != nil || s.now().Unix() >= b.NotAfter {
				continue
			}
			ip, err := netip.ParseAddr(b.VirtualIP)
			if err != nil {
				continue
			}
			m := &member{deviceID: b.DeviceID, ip: ip, authKey: b.AuthPublicKey, binding: raw}
			v.byID[b.DeviceID] = m
			v.byKeyID[string(core.KeyID(core.PurposeDeviceAuth, b.AuthPublicKey))] = m
		}
		if err := rows.Err(); err != nil {
			return err
		}
		e := tx.QueryRowContext(ctx, `select version, raw from policy where id = 1`).Scan(&v.version, &v.policy)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		return e
	})
	if err != nil {
		return err
	}
	if v.policy != nil {
		var p core.PolicySnapshot
		if err := core.Verify(v.policy, s.trust.NetworkID, s.trust.Resolver(), &p); err != nil {
			// 库里的策略验不过：当作没有策略，谁也发现不了谁。
			v.policy, v.version = nil, 0
		} else {
			for _, r := range p.Rules {
				a, b := v.byID[r.SrcDeviceID], v.byID[r.DstDeviceID]
				if a == nil || b == nil {
					continue
				}
				v.pairs[[2]netip.Addr{a.ip, b.ip}] = struct{}{}
				v.pairs[[2]netip.Addr{b.ip, a.ip}] = struct{}{}
			}
		}
	}
	s.cur.Store(v)
	return nil
}

// Allowed 判定 querier 能否得知 target 的候选地址：两者之间存在策略规则才行。
// 它在数据面收包路径上被调用，只读一个原子指针。
func (s *Service) Allowed(querier, target netip.Addr) bool {
	_, ok := s.cur.Load().pairs[[2]netip.Addr{querier, target}]
	return ok
}

// Publish 保存一份新的策略快照。必须是策略密钥签署、属于本网络与当前信任世代、版本高于已有版本。
// 同一版本同一内容重复发布是幂等的；同一版本不同内容拒绝。
func (s *Service) Publish(ctx context.Context, raw []byte) error {
	var p core.PolicySnapshot
	if err := core.Verify(raw, s.trust.NetworkID, s.trust.Resolver(), &p); err != nil {
		return fmt.Errorf("%w: %v", ErrBadPolicy, err)
	}
	if p.Generation != s.trust.Generation || p.Version == 0 {
		return fmt.Errorf("%w: 信任世代或版本", ErrBadPolicy)
	}
	err := s.db.Update(ctx, func(tx *sql.Tx) error {
		var ver uint64
		var cur []byte
		e := tx.QueryRowContext(ctx, `select version, raw from policy where id = 1`).Scan(&ver, &cur)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if cur != nil {
			if p.Version == ver && bytes.Equal(cur, raw) {
				return nil
			}
			if p.Version <= ver {
				return fmt.Errorf("%w: 已有 %d，收到 %d", ErrStale, ver, p.Version)
			}
		}
		_, e = tx.ExecContext(ctx, `insert into policy(id, version, raw) values(1,?,?)
			on conflict(id) do update set version=excluded.version, raw=excluded.raw`, p.Version, raw)
		return e
	})
	if err != nil {
		return err
	}
	return s.Refresh(ctx)
}

// Sync 验证设备凭据并返回它需要的数据：当前策略原文，以及与它之间存在规则的对端的绑定。
func (s *Service) Sync(ctx context.Context, rawAuth []byte) (*control.SyncResponse, string, error) {
	v := s.cur.Load()
	var who *member
	resolver := func(id []byte) (core.TrustedKey, bool) {
		m := v.byKeyID[string(id)]
		if m == nil {
			return core.TrustedKey{}, false
		}
		who = m
		return core.TrustedKey{Public: m.authKey, Purpose: core.PurposeDeviceAuth}, true
	}
	var r core.DeviceRequest
	if err := core.Verify(rawAuth, s.trust.NetworkID, resolver, &r); err != nil {
		// 可能是刚签发、视图还没刷新的设备：刷新一次再试。
		if s.Refresh(ctx) != nil {
			return nil, "", ErrDeviceAuth
		}
		v = s.cur.Load()
		if err := core.Verify(rawAuth, s.trust.NetworkID, resolver, &r); err != nil {
			return nil, "", ErrDeviceAuth
		}
	}
	now := s.now()
	if who == nil || r.DeviceID != who.deviceID || r.Action != control.ActionSync || len(r.Nonce) < 16 {
		return nil, "", ErrDeviceAuth
	}
	if d := now.Sub(time.Unix(r.IssuedAt, 0)); d > RequestSkew || d < -RequestSkew {
		return nil, "", fmt.Errorf("%w: 不在有效时间窗口内（请检查本机时钟）", ErrDeviceAuth)
	}
	if err := s.db.Update(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `delete from device_nonces where seen_at < ?`, now.Add(-2*RequestSkew).Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `insert into device_nonces(nonce, seen_at) values(?,?)`, r.Nonce, now.Unix()); err != nil {
			return ErrDeviceAuth
		}
		return nil
	}); err != nil {
		return nil, "", err
	}
	resp := &control.SyncResponse{Policy: v.policy, Peers: [][]byte{}}
	for _, m := range v.byID {
		if _, ok := v.pairs[[2]netip.Addr{who.ip, m.ip}]; ok {
			resp.Peers = append(resp.Peers, m.binding)
		}
	}
	// 有签名器的证明时，四份对象取自同一组，保证设备拿到的是互相匹配的一套。
	b, err := s.bundle(ctx)
	if err != nil {
		return nil, "", err
	}
	delivered := v.version
	if b != nil {
		resp.Policy, resp.Proof, resp.Membership, resp.Revocation = b.Policy, b.Proof, b.Membership, b.Revocation
		var p core.PolicySnapshot
		if core.Verify(b.Policy, s.trust.NetworkID, s.trust.Resolver(), &p) == nil {
			delivered = p.Version
		}
	}
	if err := s.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `insert into policy_status(device_id, delivered_version, delivered_at) values(?,?,?)
			on conflict(device_id) do update set delivered_version=excluded.delivered_version, delivered_at=excluded.delivered_at`,
			who.deviceID, delivered, now.Unix())
		return err
	}); err != nil {
		return nil, "", err
	}
	return resp, who.deviceID, nil
}

// Register 把本包的接口挂到 mux 上。checkAdmin 是入网服务的管理凭据校验。
// PushState 接收状态签名器的一组对象。逐份验签、核对证明与内容的绑定；提交序号不回退。
// 策略随之成为网关用于发现过滤的当前策略。
func (s *Service) PushState(ctx context.Context, b control.StateBundle) error {
	v, err := freshness.NewVerifier(freshness.Config{NetworkID: s.trust.NetworkID, Generation: s.trust.Generation,
		DeviceID: "gateway", Keys: s.trust.Resolver(), Now: s.now}, freshness.HighWater{})
	if err != nil {
		return err
	}
	st, err := v.Accept(freshness.Bundle{Proof: b.Proof, Policy: b.Policy, Membership: b.Membership, Revocation: b.Revocation})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadPolicy, err)
	}
	if st.Proof.Scope != "*" {
		return fmt.Errorf("%w: 只转发全网证明", ErrBadPolicy)
	}
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		var seq uint64
		var issued int64
		e := tx.QueryRowContext(ctx, `select sequence, issued_at from state_bundle where id = 1`).Scan(&seq, &issued)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if e == nil && (st.Proof.Sequence < seq || (st.Proof.Sequence == seq && st.Proof.IssuedAt < issued)) {
			return fmt.Errorf("%w: 证明比网关已有的旧", ErrStale)
		}
		_, e = tx.ExecContext(ctx, `insert into state_bundle(id, sequence, issued_at, proof, policy, membership, revocation) values(1,?,?,?,?,?,?)
			on conflict(id) do update set sequence=excluded.sequence, issued_at=excluded.issued_at, proof=excluded.proof,
			policy=excluded.policy, membership=excluded.membership, revocation=excluded.revocation`,
			st.Proof.Sequence, st.Proof.IssuedAt, b.Proof, b.Policy, b.Membership, b.Revocation)
		return e
	})
	if err != nil {
		return err
	}
	if err := s.Publish(ctx, b.Policy); err != nil && !errors.Is(err, ErrStale) {
		return err
	}
	return nil
}

// bundle 取出签名器最近交来的一组对象；没有时返回 nil。
func (s *Service) bundle(ctx context.Context) (*control.StateBundle, error) {
	var b control.StateBundle
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `select proof, policy, membership, revocation from state_bundle where id = 1`).
			Scan(&b.Proof, &b.Policy, &b.Membership, &b.Revocation)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// RecordAck 保存一台设备的策略应用确认。确认必须由该设备的授权密钥签署。
func (s *Service) RecordAck(ctx context.Context, deviceID string, raw []byte) error {
	m := s.cur.Load().byID[deviceID]
	if m == nil {
		return ErrDeviceAuth
	}
	var ack core.PolicyAck
	keys := func(id []byte) (core.TrustedKey, bool) {
		if string(core.KeyID(core.PurposeDeviceAuth, m.authKey)) != string(id) {
			return core.TrustedKey{}, false
		}
		return core.TrustedKey{Public: m.authKey, Purpose: core.PurposeDeviceAuth}, true
	}
	if err := core.Verify(raw, s.trust.NetworkID, keys, &ack); err != nil || ack.DeviceID != deviceID {
		return ErrDeviceAuth
	}
	reason := core.TruncateReason(ack.Reason, 200)
	applied := 0
	if ack.Applied {
		applied = 1
	}
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `insert into policy_status(device_id, ack_version, ack_applied, ack_reason, ack_at, ack_raw) values(?,?,?,?,?,?)
			on conflict(device_id) do update set ack_version=excluded.ack_version, ack_applied=excluded.ack_applied,
			ack_reason=excluded.ack_reason, ack_at=excluded.ack_at, ack_raw=excluded.ack_raw
			where excluded.ack_at >= policy_status.ack_at`, deviceID, ack.PolicyVersion, applied, reason, ack.IssuedAt, raw)
		return err
	})
}

// DeviceStatus 是一台设备的策略三态（GW-03）：已发布的版本、已送达的版本、设备确认已在本机生效的版本。
type DeviceStatus struct {
	DeviceID           string `json:"device_id"`
	Published          uint64 `json:"published"`
	Delivered          uint64 `json:"delivered"`
	AckVersion         uint64 `json:"ack_version"`
	AckApplied         bool   `json:"ack_applied"`
	AckReason          string `json:"ack_reason,omitempty"`
	DeliveredAt, AckAt int64  `json:"-"`
}

// Status 列出每台已入网设备的策略三态。
func (s *Service) Status(ctx context.Context) ([]DeviceStatus, error) {
	v := s.cur.Load()
	out := []DeviceStatus{}
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		for id := range v.byID {
			d := DeviceStatus{DeviceID: id, Published: v.version}
			var ap int
			e := tx.QueryRowContext(ctx, `select delivered_version, delivered_at, ack_version, ack_applied, ack_reason, ack_at from policy_status where device_id = ?`, id).
				Scan(&d.Delivered, &d.DeliveredAt, &d.AckVersion, &ap, &d.AckReason, &d.AckAt)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return e
			}
			d.AckApplied = ap != 0
			out = append(out, d)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out, err
}

func (s *Service) Register(mux *http.ServeMux, l *slog.Logger, checkAdmin func(ctx context.Context, rawAuth []byte, action string, body []byte) error) {
	fail := func(w http.ResponseWriter, status int, code, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(control.APIError{Code: code, Message: msg})
	}
	read := func(w http.ResponseWriter, r *http.Request, v any) bool {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, control.MaxBody))
		if err != nil || json.Unmarshal(data, v) != nil {
			fail(w, http.StatusBadRequest, control.CodeBadRequest, "请求体无法解析或过大")
			return false
		}
		return true
	}
	mux.HandleFunc("POST "+control.PathAdminPolicy, func(w http.ResponseWriter, r *http.Request) {
		var env control.AdminEnvelope
		if !read(w, r, &env) {
			return
		}
		if err := checkAdmin(r.Context(), env.Auth, control.ActionPolicy, env.Payload); err != nil {
			l.Warn("管理调用凭据无效", "action", control.ActionPolicy)
			fail(w, http.StatusUnauthorized, control.CodeAdminAuth, "管理凭据无效")
			return
		}
		var p control.PolicyPayload
		if json.Unmarshal(env.Payload, &p) != nil {
			fail(w, http.StatusBadRequest, control.CodeBadRequest, "正文无法解析")
			return
		}
		switch err := s.Publish(r.Context(), p.Policy); {
		case err == nil:
			l.Info("策略已更新", "version", s.cur.Load().version)
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("{}"))
		case errors.Is(err, ErrStale):
			fail(w, http.StatusConflict, control.CodeStale, err.Error())
		case errors.Is(err, ErrBadPolicy):
			fail(w, http.StatusBadRequest, control.CodeBadRequest, err.Error())
		default:
			l.Error("保存策略失败", "error", err)
			fail(w, http.StatusInternalServerError, control.CodeInternal, "网关内部错误")
		}
	})
	mux.HandleFunc("POST "+control.PathState, func(w http.ResponseWriter, r *http.Request) {
		var b control.StateBundle
		if !read(w, r, &b) {
			return
		}
		switch err := s.PushState(r.Context(), b); {
		case err == nil:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("{}"))
		case errors.Is(err, ErrStale):
			fail(w, http.StatusConflict, control.CodeStale, err.Error())
		case errors.Is(err, ErrBadPolicy):
			fail(w, http.StatusBadRequest, control.CodeBadRequest, "状态对象未通过验证")
		default:
			l.Error("保存状态失败", "error", err)
			fail(w, http.StatusInternalServerError, control.CodeInternal, "网关内部错误")
		}
	})
	mux.HandleFunc("POST "+control.PathSync, func(w http.ResponseWriter, r *http.Request) {
		var req control.SyncRequest
		if !read(w, r, &req) {
			return
		}
		resp, dev, err := s.Sync(r.Context(), req.Auth)
		if err == nil && req.Ack != nil {
			if aerr := s.RecordAck(r.Context(), dev, req.Ack); aerr != nil {
				l.Warn("设备的策略确认无效，已忽略", "device", dev)
			}
		}
		if err != nil {
			if errors.Is(err, ErrDeviceAuth) {
				fail(w, http.StatusUnauthorized, control.CodeDeviceAuth, err.Error())
				return
			}
			l.Error("同步失败", "error", err)
			fail(w, http.StatusInternalServerError, control.CodeInternal, "网关内部错误")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})
}

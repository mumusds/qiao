// Package sync 是网关的同步服务：保存经验证的策略快照，按设备分发，并回答“谁可以得知谁的候选地址”（GW-02、GW-03）。
//
// 网关没有任何签名密钥。这里保存和转交的都是签名对象的原文，设备收到后自己验证。
package sync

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
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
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
`})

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
	return resp, who.deviceID, nil
}

// Register 把本包的接口挂到 mux 上。checkAdmin 是入网服务的管理凭据校验。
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
	mux.HandleFunc("POST "+control.PathSync, func(w http.ResponseWriter, r *http.Request) {
		var req control.SyncRequest
		if !read(w, r, &req) {
			return
		}
		resp, _, err := s.Sync(r.Context(), req.Auth)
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

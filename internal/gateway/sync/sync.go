// Package sync 是网关的同步服务：保存经验证的策略快照，按设备分发，并回答“谁可以得知谁的候选地址”（GW-02、GW-03）。
//
// 网关没有任何签名密钥。这里保存和转交的都是签名对象的原文，设备收到后自己验证。
package sync

import (
	"net"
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/auth"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/ratelimit"
	"github.com/mumusds/qiao/internal/recovery"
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
`}, auth.Migration, store.Migration{Version: 5, SQL: enroll.MigrationNames + `
-- 网站提交的策略草稿：只是意图。签署与发布在 qiao-admin；网关没有策略密钥（GW-03、POL-07）。
-- base_version 是提交时网站上已发布的策略版本；已发布版本前进后，未处理的草稿即为过期。
create table policy_drafts(
  id             integer primary key autoincrement,
  base_version   integer not null,
  body           text not null,
  note           text not null default '',
  author         text not null,
  state          text not null check(state in ('pending','signed','rejected')),
  result_version integer not null default 0,
  resolved_by    text not null default '',
  reason         text not null default '',
  created_at     integer not null,
  resolved_at    integer not null default 0
) strict;
`}, migrationAudit, store.Migration{Version: 7, SQL: enroll.MigrationRenew}, store.Migration{Version: 8, SQL: recovery.Migration}, auth.MigrationRecover,
	// 设备签名确认的撤销名单版本（T07：网站标出还没确认撤销的设备）。
	store.Migration{Version: 10, SQL: `alter table policy_status add column ack_revocation integer not null default 0;`},
	store.Migration{Version: 11, SQL: `
-- 签名器最近一组里每台设备的证明与策略视图（POL-07、ADR 0026）。与 state_bundle 在同一事务里整体替换；
-- 同步时只把设备自己的那一份给它，网关不再把全量策略发给端点。
create table state_views(
  device_id text primary key,
  proof     blob not null,
  policy    blob not null
) strict;
`}, store.Migration{Version: 12, SQL: migrationLeave}, store.Migration{Version: 13, SQL: migrationBackup}, migrationAuditIndex)

var (
	ErrStale = errors.New("sync: 策略版本不高于网关已有的版本")
	// ErrFork：同一提交序号或同一版本出现了与网关已有的不同的内容。签名方出了两份（或从旧备份恢复后重签），须人工核对。
	ErrFork       = errors.New("sync: 同一版本出现了与网关已有的不同的内容")
	ErrDeviceAuth = errors.New("sync: 设备凭据无效")
	ErrBadPolicy  = errors.New("sync: 策略快照未通过验证")
	// ErrAckRevoked：被撤销的设备送来的策略确认。它仍会来同步（据此得知自己已被撤销），确认不记，也不当作无效凭据报警。
	ErrAckRevoked = errors.New("sync: 设备已被撤销，确认不记")
)

// RequestSkew 是设备调用凭据允许的时间偏差。默认值见 docs/dev/10。
const RequestSkew = 2 * time.Minute

type member struct {
	deviceID string
	ip       netip.Addr
	authKey  []byte
	auditKey []byte // 日志签名公钥：只用来验审计批次
	binding  []byte
	cert     string // 与 binding 配套的隧道证书（下发给设备自己，T19）
	// name 是入网时登记的规范化名称（网关自己的记录，网站用）；nameObj 是签发密钥签署的显示名对象（下发给端点）。
	name     string
	nameObj  []byte
	certFP   string
	notAfter int64
	issuedAt int64
	// revoked：在签名器交来的撤销名单上。这样的设备不在 byID、byKeyID 与发现范围里，只留在 view.revoked。
	revoked bool
}

// view 是从库里算出的只读快照：成员表与“谁和谁之间有规则”。
type view struct {
	byID    map[string]*member
	byKeyID map[string]*member // 授权公钥的密钥 ID → 成员
	// revoked：已被撤销的设备，按授权公钥的密钥 ID。只用来让它们同步到“自己已被撤销”这一结果，以及在网站上列出。
	revoked map[string]*member
	pairs   map[[2]netip.Addr]struct{}
	// 通配规则（ADR 0016）不展开成 N×N：all 是存在 * → * 的规则；wide 是与任意设备都有规则的成员；ips 是全部成员地址。
	all     bool
	wide    map[netip.Addr]struct{}
	ips     map[netip.Addr]struct{}
	policy  []byte
	version uint64
	// revVersion：签名器交来的撤销名单的版本（验签通过的那份；没有时为 0）。
	revVersion uint64
	// rec：恢复模式的记录（ADR 0020）。恢复模式期间谁也发现不了谁，同步只说“恢复中”，什么都不给。
	rec recovery.State
}

// Service 是网关的同步服务（GW-02、GW-03 的分发部分）。
type Service struct {
	db    *store.DB
	trust *core.TrustBundle
	now   func() time.Time
	cur   atomic.Pointer[view]
	// directory：是否向端点下发全网成员目录（ADR 0008，directory.visible_to_members）。
	directory atomic.Bool
	// staleAfter：最近一次同步早于这么久的设备显示为“状态陈旧”（presence.stale_after）。
	staleAfter atomic.Int64
	// auditKeep：设备上报的审计事件在网关保留多久（audit.keep，AUD-04）。
	auditKeep atomic.Int64
	events    atomic.Pointer[EventFunc]
	// relayOff：网关按配置不提供中继，随同步应答告诉端点（只用于显示）。
	relayOff atomic.Bool
	// established：网关隧道当前已建立会话的对端地址（SetEstablished）；nil = 没有隧道，在线提示里不报隧道状态。
	established atomic.Pointer[func() []netip.Addr]
	// 状态提示（watch.go）：wake 是挂着的请求共用的通道，收到新状态时关掉、换新；watching 是挂着的请求数。
	wake     atomic.Pointer[chan struct{}]
	watching atomic.Int32
	// 每台设备挂着的状态提示请求数（watch.go）：一台设备占不满全部名额。
	watchMu  sync.Mutex
	watchers map[string]int

	// refreshMu 让视图刷新一个一个来：后开始的刷新读到的库一定不比先开始的旧，较旧的视图因此盖不掉较新的。
	// refreshStarted、refreshDone 是已开始、已完成的刷新的序号，供凭据验不过时的合并刷新用（refreshForAuth）。
	refreshMu      sync.Mutex
	refreshStarted atomic.Uint64
	refreshDone    atomic.Uint64
	authMu         sync.Mutex
	authLast       time.Time // 上一次因凭据验不过而刷新的时刻
	authUseless    bool      // 上一次这样的刷新之后凭据仍验不过：之后的同类刷新至少间隔 authRefreshGap

	// 审计上传的每设备限速与留存上限（audit.go）。
	auditLim        *ratelimit.Limiter
	auditRate       atomic.Pointer[ratelimit.Limit]
	auditMaxBatches atomic.Int64
}

// authRefreshGap 是“凭据验不过就刷新视图”在刷新无济于事时的最小间隔：
// 设备接口不需要任何凭据就能触发这种刷新，而刷新要把全部登记重新验签一遍。
const authRefreshGap = time.Second

// EventFunc 接收管理接口上发生的、值得进操作记录的事：策略发布、草稿被签署或拒绝。
type EventFunc = enroll.EventFunc

// SetEventLog 设置事件的去向（网站的操作记录）。不设置时事件只进日志。
func (s *Service) SetEventLog(f EventFunc) { s.events.Store(&f) }

func (s *Service) event(r *http.Request, action, object, result, detail string) {
	if f := s.events.Load(); f != nil {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		(*f)(r.Context(), action, object, result, detail, host)
	}
}

// DefaultStaleAfter 是在线状态的陈旧阈值默认值：端点默认同步周期（15 秒）的 3 倍。
const DefaultStaleAfter = 45 * time.Second

// SetDirectory 设置成员目录开关。
func (s *Service) SetDirectory(on bool) { s.directory.Store(on) }

// SetRelay 记下网关是否提供中继（relay）。端点据此区分“中继不通”与“网关没有开启中继”。
func (s *Service) SetRelay(on bool) { s.relayOff.Store(!on) }

// SetEstablished 交给同步服务一个取“网关隧道当前与哪些地址有已建立会话”的函数。同步应答的在线提示据此
// 报告各可见设备的隧道状态（control.Presence.Tunnel），只作提示。
func (s *Service) SetEstablished(f func() []netip.Addr) { s.established.Store(&f) }

// SetStaleAfter 设置在线状态的陈旧阈值。
func (s *Service) SetStaleAfter(d time.Duration) {
	if d > 0 {
		s.staleAfter.Store(int64(d))
	}
}

// NewService 打开同步服务并算出初始视图。
func NewService(ctx context.Context, db *store.DB, trust *core.TrustBundle, now func() time.Time) (*Service, error) {
	if now == nil {
		now = time.Now
	}
	s := &Service{db: db, trust: trust, now: now, watchers: map[string]int{}, auditLim: ratelimit.New()}
	s.SetAuditLimits(0, 0, 0)
	s.directory.Store(true)
	s.staleAfter.Store(int64(DefaultStaleAfter))
	s.cur.Store(&view{})
	return s, s.Refresh(ctx)
}

// Refresh 重新从库里算出视图。发布策略后、以及定期（新设备签发后）调用。
func (s *Service) Refresh(ctx context.Context) error {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	seq := s.refreshStarted.Add(1)
	v := &view{byID: map[string]*member{}, byKeyID: map[string]*member{}, revoked: map[string]*member{}, pairs: map[[2]netip.Addr]struct{}{},
		wide: map[netip.Addr]struct{}{}, ips: map[netip.Addr]struct{}{}}
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		var err error
		if v.rec, err = recovery.Load(ctx, tx); err != nil {
			return err
		}
		// 撤销名单取自签名器交来的那组对象（入库时已随证明验过，这里再验一次）。
		// 入网表里的“已撤销”是收到名单时顺带记下的，以名单为准：不看名单，被撤销的设备会继续通过设备鉴权、继续被发现。
		revID, revFP := map[string]struct{}{}, map[string]struct{}{}
		var rawRev, rawMem []byte
		if e := tx.QueryRowContext(ctx, `select revocation, membership from state_bundle where id = 1`).Scan(&rawRev, &rawMem); e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		// 成员快照登记的绑定摘要：续证后、签名器推来新快照之前，各端仍按旧快照核对，
		// 这期间下发旧的一份；新快照到了再换新的（T19）。没有快照时下发当前一份。
		memberDigest := map[string][]byte{}
		var mem core.MembershipSnapshot
		if rawMem != nil && core.Verify(rawMem, s.trust.NetworkID, s.trust.Resolver(), &mem) == nil {
			for _, m := range mem.Members {
				memberDigest[m.DeviceID] = m.BindingDigest
			}
		}
		if rawRev != nil {
			var rev core.RevocationState
			if err := core.Verify(rawRev, s.trust.NetworkID, s.trust.Resolver(), &rev); err != nil {
				// 库里的撤销名单验不过：无从知道谁已被撤销，视图留空（谁也不算成员），不按“没有人被撤销”处理。
				return nil
			}
			for _, id := range rev.RevokedDeviceIDs {
				revID[id] = struct{}{}
			}
			for _, fp := range rev.RevokedCertFingerprints {
				revFP[fp] = struct{}{}
			}
			v.revVersion = rev.Version
		}
		rows, err := tx.QueryContext(ctx, `select binding, cert_pem, prev_binding, prev_cert, state, name, name_obj, updated_at from enrollments where state in ('issued','revoked')`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw, prev, nameObj []byte
			var cert, prevCert sql.NullString
			var name, state string
			var issuedAt int64
			if err := rows.Scan(&raw, &cert, &prev, &prevCert, &state, &name, &nameObj, &issuedAt); err != nil {
				return err
			}
			var b core.DeviceBinding
			// 入库时验过一次；这里再验，库文件被改动的绑定不会进入视图。
			if err := core.Verify(raw, s.trust.NetworkID, s.trust.Resolver(), &b); err != nil {
				continue
			}
			if want := memberDigest[b.DeviceID]; prev != nil && want != nil {
				var pb core.DeviceBinding
				if d := core.Digest(prev); bytes.Equal(d[:], want) && core.Verify(prev, s.trust.NetworkID, s.trust.Resolver(), &pb) == nil &&
					pb.DeviceID == b.DeviceID && bytes.Equal(pb.AuthPublicKey, b.AuthPublicKey) {
					raw, cert, b = prev, prevCert, pb
				}
			}
			if identity.CheckBinding(s.trust.NetworkID, s.trust.Prefix(), b) != nil || s.now().Unix() >= b.NotAfter {
				continue
			}
			ip, err := netip.ParseAddr(b.VirtualIP)
			if err != nil {
				continue
			}
			m := &member{deviceID: b.DeviceID, ip: ip, authKey: b.AuthPublicKey, auditKey: b.AuditPublicKey, binding: raw, cert: cert.String,
				name: name, certFP: b.CertFingerprint, notAfter: b.NotAfter, issuedAt: issuedAt}
			// 显示名对象同样重新验签；验不过的不下发（端点会显示地址而不是一个没人担保的名字）。
			var dn core.DeviceName
			if nameObj != nil && core.Verify(nameObj, s.trust.NetworkID, s.trust.Resolver(), &dn) == nil && dn.DeviceID == b.DeviceID && dn.NameVersion >= b.NameVersion {
				m.nameObj = nameObj
			}
			_, r1 := revID[b.DeviceID]
			_, r2 := revFP[b.CertFingerprint]
			if r1 || r2 || state == string(enroll.StateRevoked) {
				m.revoked = true
				v.revoked[string(core.KeyID(core.PurposeDeviceAuth, b.AuthPublicKey))] = m
				continue
			}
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
			for _, m := range v.byID {
				v.ips[m.ip] = struct{}{}
			}
			for _, r := range p.Rules {
				if !core.ValidRuleScope(r.Proto, r.DstPort) {
					continue
				}
				a, b := v.byID[r.SrcDeviceID], v.byID[r.DstDeviceID]
				switch {
				case r.SrcDeviceID == core.AnyDevice && r.DstDeviceID == core.AnyDevice:
					v.all = true
					continue
				case r.SrcDeviceID == core.AnyDevice && b != nil:
					v.wide[b.ip] = struct{}{}
					continue
				case r.DstDeviceID == core.AnyDevice && a != nil:
					v.wide[a.ip] = struct{}{}
					continue
				}
				if a == nil || b == nil {
					continue
				}
				v.pairs[[2]netip.Addr{a.ip, b.ip}] = struct{}{}
				v.pairs[[2]netip.Addr{b.ip, a.ip}] = struct{}{}
			}
		}
	}
	s.cur.Store(v)
	s.refreshDone.Store(seq)
	return nil
}

// refreshForAuth 在一份设备凭据验不过时刷新视图（可能是刚签发、视图还没刷新的设备），返回是否真的换了视图。
// 同时到的请求合用一次刷新；上一次这样的刷新没有让凭据通过时（多半是乱填的凭据），之后至多每 authRefreshGap 刷一次，
// 这期间到的请求等到那一次刷完再验。
func (s *Service) refreshForAuth(ctx context.Context) error {
	want := s.refreshStarted.Load() + 1 // 在这之后才开始的刷新才算数
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.refreshDone.Load() >= want {
		return nil
	}
	if s.authUseless {
		if d := authRefreshGap - time.Since(s.authLast); d > 0 {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	s.authLast = time.Now()
	return s.Refresh(ctx)
}

// authRefreshed 记下刚才那次因凭据验不过的刷新有没有用。
func (s *Service) authRefreshed(useful bool) {
	s.authMu.Lock()
	s.authUseless = !useful
	s.authMu.Unlock()
}

// Allowed 判定 querier 能否得知 target 的候选地址：两者之间存在策略规则才行。
// 它在数据面收包路径上被调用，只读一个原子指针。
func (s *Service) Allowed(querier, target netip.Addr) bool {
	v := s.cur.Load()
	return !v.rec.Active && v.related(querier, target)
}

// Recovery 返回恢复模式的记录（网站横幅、状态命令用）。
func (s *Service) Recovery() recovery.State { return s.cur.Load().rec }

// Storage 是网关库的写入健康（GW-06 存储健康；恢复的判定见 store.HealthSettle）。
func (s *Service) Storage() store.Health { return s.db.Health() }

// Freshness 是网关存着的最新状态证明的签发与截止时刻（GW-06；网站总览据此提示签名器停推与全网停止业务的时刻）。
// 签发时刻也就是签名器最近一次推来新状态的时刻。没有证明或证明验不过时都为 0。
type Freshness struct{ IssuedAt, ExpiresAt int64 }

// Freshness 读出网关存着的最新状态证明的时刻。
func (s *Service) Freshness(ctx context.Context) (Freshness, error) {
	var raw []byte
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `select proof from state_bundle where id = 1`).Scan(&raw)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Freshness{}, nil
	}
	if err != nil {
		return Freshness{}, err
	}
	var p core.FreshnessProof
	if core.Verify(raw, s.trust.NetworkID, s.trust.Resolver(), &p) != nil {
		return Freshness{}, nil
	}
	return Freshness{IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt}, nil
}

// related 判定两个地址之间是否存在策略规则。通配规则只对在册成员成立。
func (v *view) related(a, b netip.Addr) bool {
	if _, ok := v.pairs[[2]netip.Addr{a, b}]; ok {
		return true
	}
	if a == b {
		return false
	}
	if !v.all {
		_, wa := v.wide[a]
		_, wb := v.wide[b]
		if !wa && !wb {
			return false
		}
	}
	_, ia := v.ips[a]
	_, ib := v.ips[b]
	return ia && ib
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

// Sync 验证设备凭据并返回它需要的数据：签名器为它签的证明与它的策略视图（ADR 0026），成员与撤销，
// 以及与它之间存在规则的对端的绑定。网关没有这台设备的证明与视图时，状态对象一份都不给，全量策略也不给。
func (s *Service) Sync(ctx context.Context, rawAuth []byte) (*control.SyncResponse, string, error) {
	v, who, err := s.deviceAuth(ctx, rawAuth, control.ActionSync)
	if err != nil {
		return nil, "", err
	}
	now := s.now()
	if v.rec.Active {
		// 恢复模式（ADR 0020）：网关的库落后，它手里的状态包与对端都可能过时（对端可能已被撤销）。什么都不给，
		// 只说“恢复中”；设备据此不改动本机，继续按已接受的状态执行。标志不带签名：设备见到它只会少做事，不会多放行。
		return &control.SyncResponse{Recovering: true, Peers: [][]byte{}}, who.deviceID, nil
	}
	resp := &control.SyncResponse{Peers: [][]byte{}, RelayOff: s.relayOff.Load()}
	if who.revoked {
		// 被撤销的设备只拿到签名器为它签的那组对象（它据此得知自己已被撤销），没有对端、目录、名称与在线提示，
		// 网关也不为它记“已送达”。
		if _, err := s.deviceState(ctx, who.deviceID, resp); err != nil {
			return nil, "", err
		}
		return resp, who.deviceID, nil
	}
	// 本机自己的绑定、证书与显示名：续证后由此领到新证书（T19），本机名取签名的名称对象（UX-01）。
	resp.SelfBinding, resp.SelfCert = who.binding, who.cert
	if who.nameObj != nil {
		resp.Names = append(resp.Names, who.nameObj)
	}
	dir := s.directory.Load()
	var visible []string
	for _, m := range v.byID {
		if m == who {
			continue
		}
		if v.related(who.ip, m.ip) {
			resp.Peers = append(resp.Peers, m.binding)
		} else if dir {
			// 成员目录：只有签名的绑定与名称，不含真实地址、策略或授权关系；候选地址仍只按规则给（Allowed）。
			resp.Directory = append(resp.Directory, m.binding)
		} else {
			continue
		}
		visible = append(visible, m.deviceID)
		if m.nameObj != nil {
			resp.Names = append(resp.Names, m.nameObj)
		}
	}
	sort.Strings(visible)
	// 四份对象取自签名器的同一组，保证设备拿到的是互相匹配的一套。
	delivered, err := s.deviceState(ctx, who.deviceID, resp)
	if err != nil {
		return nil, "", err
	}
	if err := s.db.Update(ctx, func(tx *sql.Tx) error {
		// 在线提示：网关记录的各设备最近一次通过认证的同步时间。一次读出整张表（一台一行），不逐台查询。
		if len(visible) > 0 {
			last, err := lastSyncs(ctx, tx)
			if err != nil {
				return err
			}
			var up map[netip.Addr]bool
			if f := s.established.Load(); f != nil {
				up = map[netip.Addr]bool{}
				for _, a := range (*f)() {
					up[a] = true
				}
			}
			for _, id := range visible {
				p := control.Presence{DeviceID: id, LastSync: last[id]}
				if m := v.byID[id]; up != nil && m != nil {
					p.Tunnel = control.PresenceTunnelDown
					if up[m.ip] {
						p.Tunnel = control.PresenceTunnelUp
					}
				}
				resp.Presence = append(resp.Presence, p)
			}
		}
		var err error
		if resp.AuditReceived, err = auditReceived(ctx, tx, who.deviceID); err != nil {
			return err
		}
		// 这次没有送出视图（delivered 为 0）时只记同步时刻，已送达的版本保持上次的。
		_, err = tx.ExecContext(ctx, `insert into policy_status(device_id, delivered_version, delivered_at) values(?,?,?)
			on conflict(device_id) do update set delivered_at=excluded.delivered_at,
			delivered_version=case when excluded.delivered_version > 0 then excluded.delivered_version else policy_status.delivered_version end`,
			who.deviceID, delivered, now.Unix())
		return err
	}); err != nil {
		return nil, "", err
	}
	return resp, who.deviceID, nil
}

// lastSyncs 读出各设备最近一次通过认证的同步时刻（policy_status.delivered_at）。
func lastSyncs(ctx context.Context, tx *sql.Tx) (map[string]int64, error) {
	rows, err := tx.QueryContext(ctx, `select device_id, delivered_at from policy_status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	last := map[string]int64{}
	for rows.Next() {
		var id string
		var at int64
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		last[id] = at
	}
	return last, rows.Err()
}

// PushState 接收状态签名器的一组对象。逐份验签、核对证明与内容的绑定；与网关已存的那一组比较，
// 回退（ErrStale）与同一版本不同内容（ErrFork）都拒绝（ADR 0020）。网关只存最近接受的一组，它就是网关的高水位。
// 每台设备的视图按全量策略重算、逐字节比较，它的证明用设备模式验证、序号须与全网证明相同；任何一份不对，整包拒收（ADR 0026）。
// 策略随之成为网关用于发现过滤的当前策略。证明签发于恢复时刻之后时解除恢复模式。
// b.AuditHeads 置位且这份证明严格新于已有的一份时，返回各审计链的最新批次（独立检查点用，AUD-03）。
func (s *Service) PushState(ctx context.Context, b control.StateBundle) (*control.StateResult, error) {
	res := &control.StateResult{}
	var st *freshness.State
	var exited, seqUp bool
	err := s.db.Update(ctx, func(tx *sql.Tx) error {
		hw, seq, issued, have, err := s.highWater(ctx, tx)
		if err != nil {
			return err
		}
		// 一组里各台设备的成员快照、撤销状态与全网的是同样的字节：同一个 Memo 里只验一次签、解一次码，
		// 其余核对（版本、摘要、世代、到期、序号）每台照做（耗时见 M3-A 第十五批）。
		memo := freshness.NewMemo()
		v, err := freshness.NewVerifier(freshness.Config{NetworkID: s.trust.NetworkID, Generation: s.trust.Generation,
			DeviceID: core.AnyDevice, Keys: s.trust.Resolver(), Now: s.now, Memo: memo}, hw)
		if err != nil {
			return err
		}
		st, err = v.Accept(freshness.Bundle{Proof: b.Proof, Policy: b.Policy, Membership: b.Membership, Revocation: b.Revocation})
		switch {
		case errors.Is(err, freshness.ErrEquivocation):
			return fmt.Errorf("%w: %v", ErrFork, err)
		case errors.Is(err, freshness.ErrRollback):
			return fmt.Errorf("%w: %v", ErrStale, err)
		case err != nil:
			return fmt.Errorf("%w: %v", ErrBadPolicy, err)
		}
		if st.Proof.Scope != "*" {
			return fmt.Errorf("%w: 只转发全网证明", ErrBadPolicy)
		}
		if have && st.Proof.Sequence == seq && st.Proof.IssuedAt < issued {
			return fmt.Errorf("%w: 证明比网关已有的旧", ErrStale)
		}
		if err := s.checkViews(b, st, memo); err != nil {
			return err
		}
		newer := !have || st.Proof.Sequence > seq || st.Proof.IssuedAt > issued
		seqUp = !have || st.Proof.Sequence > seq
		_, e := tx.ExecContext(ctx, `insert into state_bundle(id, sequence, issued_at, proof, policy, membership, revocation) values(1,?,?,?,?,?,?)
			on conflict(id) do update set sequence=excluded.sequence, issued_at=excluded.issued_at, proof=excluded.proof,
			policy=excluded.policy, membership=excluded.membership, revocation=excluded.revocation`,
			st.Proof.Sequence, st.Proof.IssuedAt, b.Proof, b.Policy, b.Membership, b.Revocation)
		if e != nil {
			return e
		}
		// 各设备的证明与视图只随更新的一轮替换。同一份全网证明再推一次（序号、签发时刻都没变）时不动已存的：
		// 这个接口不要调用凭据，拿到全网证明原文的人不能借重推一份不带视图的，把各设备的证明删掉。
		if newer {
			if _, e := tx.ExecContext(ctx, `delete from state_views`); e != nil {
				return e
			}
			for _, vp := range b.Views {
				if _, e := tx.ExecContext(ctx, `insert into state_views(device_id, proof, policy) values(?,?,?)`, vp.DeviceID, vp.Proof, vp.Policy); e != nil {
					return e
				}
			}
		}
		// 名单上的设备在入网表里记为已撤销：名称释放给新设备，地址不回收（ADR 0019）。
		if err := enroll.MarkRevoked(ctx, tx, s.trust, s.now(), st.Revocation.RevokedDeviceIDs, st.Revocation.RevokedCertFingerprints); err != nil {
			return err
		}
		rec, err := recovery.Load(ctx, tx)
		if err != nil {
			return err
		}
		if rec.Active && st.Proof.IssuedAt > rec.RestoredAt {
			if err := recovery.Exit(ctx, tx, s.now()); err != nil {
				return err
			}
			exited = true
		}
		if b.AuditHeads && newer {
			res.AuditHeads, err = auditHeads(ctx, tx)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if exited {
		slog.Info("收到恢复之后签发的状态，网关退出恢复模式", "sequence", st.Proof.Sequence)
	}
	if err := s.Publish(ctx, b.Policy); err != nil && !errors.Is(err, ErrStale) {
		// 新的撤销名单已经入库：策略没存成也要让它进视图，不等下一次定时刷新。
		if rerr := s.Refresh(ctx); rerr != nil {
			slog.Warn("刷新成员视图失败", "error", rerr)
		}
		return nil, err
	}
	// 策略版本没变时 Publish 不刷新视图，但撤销名单与恢复模式可能变了。
	err = s.Refresh(ctx)
	if seqUp {
		s.wakeWatchers() // 新的一组已入库：挂着的设备马上来同步（GW-03、NFR-03）
	}
	return res, err
}

// checkViews 核对一组里每台设备的证明与视图：设备编号不重复、不是 "*"；视图等于按全量策略为它重算的那份；
// 证明用这台设备的校验器验（只适用于它、绑定它的视图与同一组成员、撤销），序号与全网证明相同。
func (s *Service) checkViews(b control.StateBundle, full *freshness.State, memo *freshness.Memo) error {
	if len(b.Views) > control.MaxStateViews {
		return fmt.Errorf("%w: 视图过多", ErrBadPolicy)
	}
	seen := map[string]bool{}
	for _, vp := range b.Views {
		if vp.DeviceID == "" || vp.DeviceID == core.AnyDevice || seen[vp.DeviceID] {
			return fmt.Errorf("%w: 视图的设备编号为空、为 * 或重复", ErrBadPolicy)
		}
		seen[vp.DeviceID] = true
		v, err := freshness.NewVerifier(freshness.Config{NetworkID: s.trust.NetworkID, Generation: s.trust.Generation,
			DeviceID: vp.DeviceID, Keys: s.trust.Resolver(), Now: s.now, Memo: memo}, freshness.HighWater{})
		if err != nil {
			return err
		}
		// Accept 验了这份视图的签名、它适用于这台设备、它就是证明绑定的那一份；再核对它等于按全量策略重算的结果。
		st, err := v.Accept(freshness.Bundle{Proof: vp.Proof, Policy: vp.Policy, Membership: b.Membership, Revocation: b.Revocation})
		if err != nil {
			return fmt.Errorf("%w: %s 的证明: %v", ErrBadPolicy, vp.DeviceID, err)
		}
		if !core.SameView(st.View, &full.Policy, b.Policy, vp.DeviceID) {
			return fmt.Errorf("%w: %s 的策略视图与全量策略不符", ErrBadPolicy, vp.DeviceID)
		}
		if st.Proof.Sequence != full.Proof.Sequence {
			return fmt.Errorf("%w: %s 的证明与全网证明不是同一轮", ErrBadPolicy, vp.DeviceID)
		}
	}
	return nil
}

// deviceState 把网关手里这台设备的证明、视图与同一组的成员、撤销放进应答，返回视图的版本；没有时什么都不放，返回 0。
func (s *Service) deviceState(ctx context.Context, deviceID string, resp *control.SyncResponse) (uint64, error) {
	var proof, pol, mem, rev []byte
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `select v.proof, v.policy, b.membership, b.revocation from state_views v, state_bundle b
			where b.id = 1 and v.device_id = ?`, deviceID).Scan(&proof, &pol, &mem, &rev)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	resp.Proof, resp.Policy, resp.Membership, resp.Revocation = proof, pol, mem, rev
	var pv core.PolicyView
	if core.Verify(pol, s.trust.NetworkID, s.trust.Resolver(), &pv) != nil {
		return 0, nil
	}
	return pv.Version, nil
}

// highWater 由网关已存的状态包算出已见高水位：证明里写明了三份对象的版本与摘要。
// 库里的证明验不过时（库文件被改）按没有处理：能改库的人本来也能删掉这一行。
func (s *Service) highWater(ctx context.Context, tx *sql.Tx) (hw freshness.HighWater, seq uint64, issued int64, have bool, err error) {
	var raw []byte
	err = tx.QueryRowContext(ctx, `select sequence, issued_at, proof from state_bundle where id = 1`).Scan(&seq, &issued, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return hw, 0, 0, false, nil
	}
	if err != nil {
		return
	}
	var p core.FreshnessProof
	if core.Verify(raw, s.trust.NetworkID, s.trust.Resolver(), &p) != nil || p.Sequence != seq {
		return freshness.HighWater{}, 0, 0, false, nil
	}
	mark := func(r core.ContentRef) (m freshness.Mark) {
		m.Version = r.Version
		copy(m.Digest[:], r.Digest)
		return
	}
	hw = freshness.HighWater{Sequence: p.Sequence, ProofDigest: core.Digest(raw), Policy: mark(p.Policy), Membership: mark(p.Membership), Revocation: mark(p.Revocation)}
	return hw, seq, issued, true, nil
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
	v := s.cur.Load()
	m := v.byID[deviceID]
	if m == nil {
		for _, r := range v.revoked {
			if r.deviceID == deviceID {
				return ErrAckRevoked
			}
		}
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
		_, err := tx.ExecContext(ctx, `insert into policy_status(device_id, ack_version, ack_applied, ack_reason, ack_at, ack_raw, ack_revocation) values(?,?,?,?,?,?,?)
			on conflict(device_id) do update set ack_version=excluded.ack_version, ack_applied=excluded.ack_applied,
			ack_reason=excluded.ack_reason, ack_at=excluded.ack_at, ack_raw=excluded.ack_raw, ack_revocation=excluded.ack_revocation
			where excluded.ack_at >= policy_status.ack_at`, deviceID, ack.PolicyVersion, applied, reason, ack.IssuedAt, raw, ack.RevocationVersion)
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
	// Revocation 是当前撤销名单的版本；AckRevocation 是设备签名确认已执行的版本（T07）。
	Revocation    uint64 `json:"revocation"`
	AckRevocation uint64 `json:"ack_revocation"`
}

// State 是这台设备的策略状态，与网站用同一个判定（PolicyState）。
func (d *DeviceStatus) State() string {
	return PolicyState(d.Published, d.Delivered, d.AckVersion, d.AckApplied, d.AckAt)
}

// Status 列出每台已入网设备的策略三态。
func (s *Service) Status(ctx context.Context) ([]DeviceStatus, error) {
	v := s.cur.Load()
	// 与网站同一个“已发布”：设备实际会拿到的那份策略的版本（有签名器的一组对象时取其中的策略）。
	pub, err := s.PublishedVersion(ctx)
	if err != nil {
		return nil, err
	}
	out := []DeviceStatus{}
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		for id := range v.byID {
			d := DeviceStatus{DeviceID: id, Published: pub, Revocation: v.revVersion}
			var ap int
			e := tx.QueryRowContext(ctx, `select delivered_version, delivered_at, ack_version, ack_applied, ack_reason, ack_at, ack_revocation from policy_status where device_id = ?`, id).
				Scan(&d.Delivered, &d.DeliveredAt, &d.AckVersion, &ap, &d.AckReason, &d.AckAt, &d.AckRevocation)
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

// Register 把本包的接口挂到 mux 上。checkAdmin 是入网服务的管理凭据校验。
func (s *Service) Register(mux *http.ServeMux, l *slog.Logger, checkAdmin func(ctx context.Context, rawAuth []byte, action string, body []byte) error) {
	fail := func(w http.ResponseWriter, status int, code, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(control.APIError{Code: code, Message: msg})
	}
	// internalErr 回内部错误；存储故障单独回 503，让设备与管理端如实显示“网关存储故障”（T12）。
	internalErr := func(w http.ResponseWriter, what string, err error) {
		l.Error(what, "error", err)
		if store.IsStorage(err) {
			fail(w, http.StatusServiceUnavailable, control.CodeStorage, control.StorageText)
			return
		}
		fail(w, http.StatusInternalServerError, control.CodeInternal, "网关内部错误")
	}
	readLimit := func(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil || json.Unmarshal(data, v) != nil {
			fail(w, http.StatusBadRequest, control.CodeBadRequest, "请求体无法解析或过大")
			return false
		}
		return true
	}
	read := func(w http.ResponseWriter, r *http.Request, v any) bool { return readLimit(w, r, v, control.MaxBody) }
	// adminDenied 回管理凭据没通过的应答。库写不进时一次性随机数记不下来，那是存储故障，不是凭据无效（T12）。
	adminDenied := func(w http.ResponseWriter, action string, err error) {
		if store.IsStorage(err) {
			internalErr(w, "核对管理凭据失败", err)
			return
		}
		l.Warn("管理调用凭据无效", "action", action)
		fail(w, http.StatusUnauthorized, control.CodeAdminAuth, "管理凭据无效")
	}
	mux.HandleFunc("POST "+control.PathAdminPolicy, func(w http.ResponseWriter, r *http.Request) {
		var env control.AdminEnvelope
		if !read(w, r, &env) {
			return
		}
		if err := checkAdmin(r.Context(), env.Auth, control.ActionPolicy, env.Payload); err != nil {
			adminDenied(w, control.ActionPolicy, err)
			return
		}
		if s.Recovery().Active {
			fail(w, http.StatusConflict, control.CodeRecovering, recovery.ErrActive.Error())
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
			internalErr(w, "保存策略失败", err)
		}
	})
	adminCall := func(path, action string, fn func(r *http.Request, payload []byte) (any, int, string)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			var env control.AdminEnvelope
			if !read(w, r, &env) {
				return
			}
			if err := checkAdmin(r.Context(), env.Auth, action, env.Payload); err != nil {
				adminDenied(w, action, err)
				return
			}
			out, status, code := fn(r, env.Payload)
			if status != http.StatusOK {
				fail(w, status, code, map[int]string{http.StatusBadRequest: "请求无效", http.StatusNotFound: "没有这份草稿", http.StatusConflict: "草稿不在待处理状态",
					http.StatusInternalServerError: "网关内部错误", http.StatusServiceUnavailable: control.StorageText}[status])
				return
			}
			l.Info("管理调用", "action", action)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(out)
		})
	}
	internal := func(err error) (any, int, string) {
		l.Error("草稿操作失败", "error", err)
		if store.IsStorage(err) {
			return nil, http.StatusServiceUnavailable, control.CodeStorage
		}
		return nil, http.StatusInternalServerError, control.CodeInternal
	}
	adminCall(control.PathAdminDrafts, control.ActionDrafts, func(r *http.Request, payload []byte) (any, int, string) {
		var req control.DraftsRequest
		if json.Unmarshal(payload, &req) != nil {
			return nil, http.StatusBadRequest, control.CodeBadRequest
		}
		resp := control.DraftsResponse{Drafts: []control.Draft{}}
		var err error
		if resp.Published, err = s.PublishedVersion(r.Context()); err != nil {
			return internal(err)
		}
		if req.ID != 0 {
			d, err := s.Draft(r.Context(), req.ID)
			if errors.Is(err, ErrNoDraft) {
				return nil, http.StatusNotFound, control.CodeBadRequest
			} else if err != nil {
				return internal(err)
			}
			resp.Drafts = append(resp.Drafts, *d)
			return resp, http.StatusOK, ""
		}
		if resp.Drafts, err = s.Drafts(r.Context(), !req.All, 200); err != nil {
			return internal(err)
		}
		return resp, http.StatusOK, ""
	})
	adminCall(control.PathAdminDraftResolve, control.ActionDraftResolve, func(r *http.Request, payload []byte) (any, int, string) {
		var req control.DraftResolve
		if json.Unmarshal(payload, &req) != nil {
			return nil, http.StatusBadRequest, control.CodeBadRequest
		}
		switch err := s.ResolveDraft(r.Context(), req.ID, req.State, "qiao-admin", req.Reason, req.Version); {
		case err == nil:
			detail := req.Reason
			if req.State == DraftSigned {
				detail = fmt.Sprintf("发布为版本 %d", req.Version)
			}
			s.event(r, "policy.draft."+req.State, fmt.Sprintf("草稿 %d", req.ID), "ok", detail)
			return struct{}{}, http.StatusOK, ""
		case errors.Is(err, ErrNoDraft):
			return nil, http.StatusNotFound, control.CodeBadRequest
		case errors.Is(err, ErrDraftState):
			return nil, http.StatusConflict, control.CodeStale
		case errors.Is(err, ErrDraftInvalid):
			return nil, http.StatusBadRequest, control.CodeBadRequest
		default:
			return internal(err)
		}
	})
	// 只读：已申请退网、还没有撤销的设备（CL-06）。
	adminCall(control.PathAdminLeaves, control.ActionLeaves, func(r *http.Request, _ []byte) (any, int, string) {
		items, err := s.Leaves(r.Context())
		if err != nil {
			return internal(err)
		}
		return control.LeavesResponse{Items: items}, http.StatusOK, ""
	})
	// 只读：签发端从备份恢复后取证据。网关在恢复模式中也照给：每一份都是签名对象，签发端逐份验签、取序号最高的。
	adminCall(control.PathAdminStateExport, control.ActionStateExport, func(r *http.Request, _ []byte) (any, int, string) {
		f, err := s.ExportState(r.Context())
		if err != nil {
			l.Error("导出状态失败", "error", err)
			if store.IsStorage(err) {
				return nil, http.StatusServiceUnavailable, control.CodeStorage
			}
			return nil, http.StatusInternalServerError, control.CodeInternal
		}
		return f, http.StatusOK, ""
	})
	mux.HandleFunc("POST "+control.PathState, func(w http.ResponseWriter, r *http.Request) {
		var b control.StateBundle
		if !readLimit(w, r, &b, control.MaxStateBody) {
			return
		}
		res, err := s.PushState(r.Context(), b)
		switch {
		case err == nil:
			if v, verr := s.PublishedVersion(r.Context()); verr == nil {
				s.event(r, "policy.publish", fmt.Sprintf("策略版本 %d", v), "ok", "签名器的一组状态对象已通过验证并发布")
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(res)
		case errors.Is(err, ErrFork):
			l.Error("签名器推来的状态与网关已有的同一版本内容不同：签发端可能从旧备份恢复后重签，须人工核对", "error", err)
			s.event(r, "state.fork", "状态签名器", "denied", err.Error())
			fail(w, http.StatusConflict, control.CodeFork, err.Error())
		case errors.Is(err, ErrStale):
			l.Warn("签名器推来的状态低于网关已见过的", "error", err)
			fail(w, http.StatusConflict, control.CodeRollback, err.Error())
		case errors.Is(err, ErrBadPolicy):
			fail(w, http.StatusBadRequest, control.CodeBadRequest, "状态对象未通过验证")
		default:
			internalErr(w, "保存状态失败", err)
		}
	})
	mux.HandleFunc("POST "+control.PathAuditBatches, func(w http.ResponseWriter, r *http.Request) {
		var req control.AuditUpload
		if !read(w, r, &req) {
			return
		}
		res, err := s.AuditUpload(r.Context(), req.Auth, req.Batches)
		switch {
		case err == nil:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(control.AuditUploadResponse{Results: res})
		case errors.Is(err, ErrDeviceAuth):
			fail(w, http.StatusUnauthorized, control.CodeDeviceAuth, err.Error())
		case errors.Is(err, ErrBadAudit):
			fail(w, http.StatusBadRequest, control.CodeBadRequest, err.Error())
		case errors.Is(err, ErrAuditBusy):
			// 设备把批次留在本机队列里，下一轮再传。
			fail(w, http.StatusTooManyRequests, control.CodeRateLimited, err.Error())
		default:
			internalErr(w, "保存审计批次失败", err)
		}
	})
	mux.HandleFunc("POST "+control.PathLeave, func(w http.ResponseWriter, r *http.Request) {
		var req control.LeaveRequest
		if !read(w, r, &req) {
			return
		}
		dev, err := s.Leave(r.Context(), req.Auth)
		switch {
		case err == nil:
			l.Info("设备申请退网，待签发端撤销", "device", dev)
			s.event(r, "device.leave", dev, "ok", "设备申请退网，待签发端撤销")
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("{}"))
		case errors.Is(err, ErrDeviceAuth):
			fail(w, http.StatusUnauthorized, control.CodeDeviceAuth, err.Error())
		default:
			internalErr(w, "记录退网申请失败", err)
		}
	})
	mux.HandleFunc("POST "+control.PathWatch, func(w http.ResponseWriter, r *http.Request) {
		var req control.WatchRequest
		if !read(w, r, &req) {
			return
		}
		seq, err := s.Watch(r.Context(), req.Auth, req.Sequence)
		switch {
		case err == nil:
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(control.WatchResponse{Sequence: seq})
		case errors.Is(err, ErrDeviceAuth):
			fail(w, http.StatusUnauthorized, control.CodeDeviceAuth, err.Error())
		case errors.Is(err, ErrBusy):
			fail(w, http.StatusTooManyRequests, control.CodeRateLimited, err.Error())
		case r.Context().Err() != nil:
			// 设备断开了，不用回
		default:
			internalErr(w, "状态提示失败", err)
		}
	})
	mux.HandleFunc("POST "+control.PathSync, func(w http.ResponseWriter, r *http.Request) {
		var req control.SyncRequest
		if !read(w, r, &req) {
			return
		}
		resp, dev, err := s.Sync(r.Context(), req.Auth)
		if err == nil && req.Ack != nil {
			if aerr := s.RecordAck(r.Context(), dev, req.Ack); aerr != nil && !errors.Is(aerr, ErrAckRevoked) {
				l.Warn("设备的策略确认无效，已忽略", "device", dev)
			}
		}
		if err == nil {
			if verr := s.RecordVersion(r.Context(), dev, req.Version); verr != nil {
				l.Warn("记录设备上报的版本失败", "device", dev, "error", verr)
			}
		}
		if err != nil {
			if errors.Is(err, ErrDeviceAuth) {
				fail(w, http.StatusUnauthorized, control.CodeDeviceAuth, err.Error())
				return
			}
			internalErr(w, "同步失败", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})
}

// deviceAuth 核对一份设备凭据（qiao.device-request.v1）：授权密钥的签名、动作、一次性随机数、时间窗。
// 各个设备接口共用；action 把凭据绑定到具体接口，在一处签的凭据不能拿到另一处用。
func (s *Service) deviceAuth(ctx context.Context, rawAuth []byte, action string) (*view, *member, error) {
	v := s.cur.Load()
	var who *member
	resolver := func(id []byte) (core.TrustedKey, bool) {
		m := v.byKeyID[string(id)]
		if m == nil {
			m = v.revoked[string(id)]
		}
		if m == nil {
			return core.TrustedKey{}, false
		}
		who = m
		return core.TrustedKey{Public: m.authKey, Purpose: core.PurposeDeviceAuth}, true
	}
	var r core.DeviceRequest
	if err := core.Verify(rawAuth, s.trust.NetworkID, resolver, &r); err != nil {
		// 可能是刚签发、视图还没刷新的设备：刷新一次再试。
		if err := s.refreshForAuth(ctx); err != nil {
			if store.IsStorage(err) {
				return nil, nil, err // 存储故障不说成凭据无效（T12）
			}
			return nil, nil, ErrDeviceAuth
		}
		v = s.cur.Load()
		if err := core.Verify(rawAuth, s.trust.NetworkID, resolver, &r); err != nil {
			s.authRefreshed(false)
			return nil, nil, ErrDeviceAuth
		}
		s.authRefreshed(true)
	}
	now := s.now()
	if who == nil || r.DeviceID != who.deviceID || r.Action != action || len(r.Nonce) < 16 {
		return nil, nil, ErrDeviceAuth
	}
	if d := now.Sub(time.Unix(r.IssuedAt, 0)); d > RequestSkew || d < -RequestSkew {
		return nil, nil, fmt.Errorf("%w: 不在有效时间窗口内（请检查本机时钟）", ErrDeviceAuth)
	}
	// 恢复之前签的凭据一律拒收：一次性随机数表是备份时的，挡不住备份之后用过的凭据（ADR 0020）。
	if v.rec.Stale(r.IssuedAt) {
		return nil, nil, fmt.Errorf("%w: 凭据签发于网关恢复之前", ErrDeviceAuth)
	}
	// 被撤销的设备只能同步（拿到说明它已被撤销的那组对象），其余设备接口一律拒绝。
	if who.revoked && action != control.ActionSync {
		return nil, nil, fmt.Errorf("%w: 设备已被撤销", ErrDeviceAuth)
	}
	if err := s.db.Update(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `delete from device_nonces where seen_at < ?`, now.Add(-2*RequestSkew).Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `insert into device_nonces(nonce, seen_at) values(?,?)`, r.Nonce, now.Unix()); err != nil {
			if store.IsStorage(err) {
				return err // 写不进不是重放：如实报存储故障（T12）
			}
			return ErrDeviceAuth // 随机数已用过：重放
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	return v, who, nil
}

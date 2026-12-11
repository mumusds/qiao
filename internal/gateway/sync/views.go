package sync

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
)

// 在线状态。没有明确证据不写“离线”：网关只知道一台设备多久没来同步（ADR 0008）。
const (
	PresenceOnline  = "online"  // 最近一次同步在阈值之内
	PresenceStale   = "stale"   // 状态陈旧：超过阈值没有同步
	PresenceUnknown = "unknown" // 从未同步
)

// Device 是网站看到的一台已入网设备：网关自己的记录加上该设备签名的确认。
type Device struct {
	DeviceID        string `json:"device_id"`
	Name            string `json:"name"`
	IP              string `json:"ip"`
	Fingerprint     string `json:"fingerprint"`      // 身份（授权）公钥指纹，不随续证变化
	CertFingerprint string `json:"cert_fingerprint"` // 当前隧道证书指纹，随续证变化
	CertNotAfter    int64  `json:"cert_not_after"`
	IssuedAt        int64  `json:"issued_at"`
	// 以下来自网关的观察。
	LastSync int64  `json:"last_sync"`
	Presence string `json:"presence"`
	// 策略三态（GW-03）。Delivered 是网关的记录；Ack* 只取自设备签名的确认。
	Published  uint64 `json:"published"`
	Delivered  uint64 `json:"delivered"`
	AckVersion uint64 `json:"ack_version"`
	AckApplied bool   `json:"ack_applied"`
	AckReason  string `json:"ack_reason,omitempty"`
	AckAt      int64  `json:"ack_at"`
	// 撤销名单（T07）：Revocation 是当前版本；AckRevocation 只取自设备签名的确认。
	Revocation    uint64 `json:"revocation"`
	AckRevocation uint64 `json:"ack_revocation"`
	// Version 是设备最近一次同步时上报的程序版本（不签名，L152）；LeaveAt 是设备申请退网的时刻，0 表示没有申请（CL-06）。
	Version string `json:"version,omitempty"`
	LeaveAt int64  `json:"leave_at,omitempty"`
}

// RevocationConfirmed 报告这台设备是否已签名确认按当前撤销名单执行。
func (d *Device) RevocationConfirmed() bool {
	return d.AckRevocation >= d.Revocation
}

// Effective 报告这台设备是否已签名确认当前发布的版本在本机生效。
func (d *Device) Effective() bool {
	return d.Published > 0 && d.AckApplied && d.AckVersion == d.Published
}

// Failed 报告设备是否签名报告了当前版本应用失败。
func (d *Device) Failed() bool {
	return d.Published > 0 && !d.AckApplied && d.AckVersion == d.Published && d.AckAt > 0
}

// publishedVersion 返回设备实际会拿到的策略版本：有签名器的一组对象时取其中的策略。
func (s *Service) published(ctx context.Context) (raw []byte, p *core.PolicySnapshot, err error) {
	v := s.cur.Load()
	raw = v.policy
	b, err := s.bundle(ctx)
	if err != nil {
		return nil, nil, err
	}
	if b != nil {
		raw = b.Policy
	}
	if raw == nil {
		return nil, nil, nil
	}
	var snap core.PolicySnapshot
	if err := core.Verify(raw, s.trust.NetworkID, s.trust.Resolver(), &snap); err != nil {
		return nil, nil, nil // 验不过的当作没有
	}
	return raw, &snap, nil
}

// PublishedVersion 返回当前发布的策略版本；没有时为 0。
func (s *Service) PublishedVersion(ctx context.Context) (uint64, error) {
	_, p, err := s.published(ctx)
	if err != nil || p == nil {
		return 0, err
	}
	return p.Version, nil
}

// RevokedDevices 列出已被撤销的设备，按名称排序。只有网关自己的登记项；它们不再被发现，也拿不到对端。
func (s *Service) RevokedDevices() []Device {
	v := s.cur.Load()
	out := make([]Device, 0, len(v.revoked))
	for _, m := range v.revoked {
		out = append(out, Device{DeviceID: m.deviceID, Name: m.name, IP: m.ip.String(), Fingerprint: core.KeyFingerprint(m.authKey),
			CertFingerprint: m.certFP, CertNotAfter: m.notAfter, IssuedAt: m.issuedAt, Presence: PresenceUnknown})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].DeviceID < out[j].DeviceID
	})
	return out
}

// Devices 列出已入网设备，按名称排序。
func (s *Service) Devices(ctx context.Context) ([]Device, error) {
	v := s.cur.Load()
	pub, err := s.PublishedVersion(ctx)
	if err != nil {
		return nil, err
	}
	now, stale := s.now().Unix(), s.staleAfter.Load()/int64(time.Second)
	out := make([]Device, 0, len(v.byID))
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		for _, m := range v.byID {
			d := Device{DeviceID: m.deviceID, Name: m.name, IP: m.ip.String(), Fingerprint: core.KeyFingerprint(m.authKey),
				CertFingerprint: m.certFP, CertNotAfter: m.notAfter, IssuedAt: m.issuedAt, Published: pub, Presence: PresenceUnknown, Revocation: v.revVersion}
			var ap int
			e := tx.QueryRowContext(ctx, `select delivered_version, delivered_at, ack_version, ack_applied, ack_reason, ack_at, ack_revocation, version from policy_status where device_id = ?`, m.deviceID).
				Scan(&d.Delivered, &d.LastSync, &d.AckVersion, &ap, &d.AckReason, &d.AckAt, &d.AckRevocation, &d.Version)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return e
			}
			if d.LeaveAt, e = leaveAt(ctx, tx, m.deviceID); e != nil {
				return e
			}
			d.AckApplied = ap != 0
			switch {
			case d.LastSync == 0:
			case now-d.LastSync <= stale:
				d.Presence = PresenceOnline
			default:
				d.Presence = PresenceStale
			}
			out = append(out, d)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].DeviceID < out[j].DeviceID
	})
	return out, err
}

// RuleView 是一条规则的可读形式。
type RuleView struct {
	SrcID, DstID     string
	SrcName, DstName string // 网关登记的名称；设备不在册时为空
	Proto            string
	Port             uint16
	MaxSeconds       uint64 // 0：不设上限
}

// AnySrc、AnyDst：这一端写的是“任意设备”（ADR 0016）。
func (r RuleView) AnySrc() bool { return r.SrcID == core.AnyDevice }
func (r RuleView) AnyDst() bool { return r.DstID == core.AnyDevice }

// Scope 是协议端口的文字。
func (r RuleView) Scope() string { return control.ScopeText(r.Proto, r.Port, true) }

// Default：这是默认规则“任意设备之间都可以申请任意端口”。
func (r RuleView) Default() bool { return r.AnySrc() && r.AnyDst() && r.Proto == core.ProtoAny }

// Line 给出规则的一行文字，用于比较差异。写法与草稿的一致（名称优先，不在册的写编号）。
func (r RuleView) Line() string {
	name := func(n, id string) string {
		if n == "" {
			return id
		}
		return n
	}
	return control.RuleLine(name(r.SrcName, r.SrcID), name(r.DstName, r.DstID), r.Proto, r.Port, r.MaxSeconds)
}

// PolicyView 是当前发布的策略。
type PolicyView struct {
	Version  uint64
	IssuedAt int64
	Rules    []RuleView
}

// Policy 返回当前发布的策略的可读视图；还没有策略时返回零值。
func (s *Service) Policy(ctx context.Context) (*PolicyView, error) {
	_, p, err := s.published(ctx)
	if err != nil {
		return nil, err
	}
	out := &PolicyView{}
	if p == nil {
		return out, nil
	}
	v := s.cur.Load()
	out.Version, out.IssuedAt = p.Version, p.IssuedAt
	for _, r := range p.Rules {
		rv := RuleView{SrcID: r.SrcDeviceID, DstID: r.DstDeviceID, Proto: r.Proto, Port: r.DstPort, MaxSeconds: r.MaxSeconds}
		if m := v.byID[r.SrcDeviceID]; m != nil {
			rv.SrcName = m.name
		}
		if m := v.byID[r.DstDeviceID]; m != nil {
			rv.DstName = m.name
		}
		out.Rules = append(out.Rules, rv)
	}
	sort.Slice(out.Rules, func(i, j int) bool { return out.Rules[i].Line() < out.Rules[j].Line() })
	return out, nil
}

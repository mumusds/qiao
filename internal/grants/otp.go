package grants

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/totp"
)

// 本文件是“凭动态码批准访问申请”（勘误 D4、ADR 0030）。
//
// 目的端的所有者事先在本机生成一份 TOTP 种子并录进手机认证器。来源端提交申请时附上目的端当前的六位码，
// 目的端验码通过即按与操作者批准相同的路径批准：它只替代“人点接受”这一步，
//
//   - 判定点仍是目的端本机：种子只在本机，网关见不到种子也见不到码；
//   - 中央规则、身份有效期、状态证明等其余判定（judgeCentral）照旧，批准之后仍走“落盘 → 应用 → 读回 → 签回执”；
//   - 只批准具体端口。“全部端口”须有人看着卡片批准（ADR 0016）；
//   - 默认拒绝：未启用、锁定中、码不对、读写库失败，都是“没有凭动态码批准”，申请留在待处理，仍可由人批准。
//
// 六位码只有一百万种可能，所以失败要计数：同一对端连续失败到上限即锁定一段时间，整机在一个窗口内的失败总数
// 到上限也锁定。同一对端每再被锁定一次，锁定时长翻倍，到 PeerLockMax 为止，它凭动态码批准成功一次才复原：
// 否则一台有规则的成员设备可以按“每个锁定期猜几次”一直猜下去，按默认值一年里猜中的期望约为 0.5 次；
// 翻倍之后长期只剩每天几次（约每年千分之五）。
// 计数与“已用过的时间步”都写进库，重启不清零。锁定只关掉动态码这条路，不影响人工批准。
// 码不进签名对象、待发队列、审计与日志。

// 批准方式。
const (
	ViaOperator = "operator"
	ViaOTP      = "otp"
)

// 默认值（规格没有给数，见 docs/dev/10）。
const (
	DefaultOTPSkew        = 1                // 允许相邻 1 步的时钟偏差，与 WEB-03 相同
	DefaultOTPPeerFails   = 5                // 同一对端连续失败这么多次即锁定
	DefaultOTPPeerLock    = 15 * time.Minute // 第一次锁定多久；之后每次翻倍
	DefaultOTPPeerLockMax = 24 * time.Hour   // 翻倍到这里为止
	DefaultOTPTotalFails  = 20               // 整机在一个窗口内失败这么多次即锁定到窗口结束
	DefaultOTPTotalWindow = time.Hour
)

// OTPConfig 是凭动态码批准的可调参数。零值字段取默认值。
type OTPConfig struct {
	Skew        int // 0 或 1；见 SkewSet
	SkewSet     bool
	PeerFails   int
	PeerLock    time.Duration
	PeerLockMax time.Duration
	TotalFails  int
	TotalWindow time.Duration
	// MaxSeconds 是凭动态码批准的时长上限；0 = 不另设上限（仍受申请时长与中央上限约束）。
	MaxSeconds uint64
}

func (c OTPConfig) withDefaults() OTPConfig {
	if !c.SkewSet || c.Skew < 0 || c.Skew > 1 {
		c.Skew = DefaultOTPSkew
	}
	if c.PeerFails <= 0 {
		c.PeerFails = DefaultOTPPeerFails
	}
	if c.PeerLock <= 0 {
		c.PeerLock = DefaultOTPPeerLock
	}
	if c.PeerLockMax < c.PeerLock {
		c.PeerLockMax = max(DefaultOTPPeerLockMax, c.PeerLock)
	}
	if c.TotalFails <= 0 {
		c.TotalFails = DefaultOTPTotalFails
	}
	if c.TotalWindow <= 0 {
		c.TotalWindow = DefaultOTPTotalWindow
	}
	return c
}

// migrationOTP：入口行记批准方式。失败计数与已用时间步放在 meta（键以 otp 开头）。
//
// 只增不改（store.Migration.Additive；ADR 0028“限度”）：via 只是给人看的标注，判定不读它；不认识它的上一版程序
// 照原样读写入口行。回退到上一版期间重新批准的行不会改这一列，标注可能停在旧值，不影响放行与否。
var migrationOTP = store.Migration{Version: 7, Additive: true, SQL: `
ALTER TABLE inbound ADD COLUMN via TEXT NOT NULL DEFAULT '';
`}

type otpState struct {
	mu   sync.Mutex
	seed []byte
	cfg  OTPConfig
}

// SetOTP 启用（seed 非空）或关闭（seed 为空）凭动态码批准。seed 是秘密，只留在内存里。
func (b *Book) SetOTP(seed []byte, cfg OTPConfig) {
	b.otp.mu.Lock()
	b.otp.seed, b.otp.cfg = append([]byte(nil), seed...), cfg.withDefaults()
	b.otp.mu.Unlock()
}

// OTPEnabled 报告本机是否启用了凭动态码批准。
func (b *Book) OTPEnabled() bool {
	b.otp.mu.Lock()
	defer b.otp.mu.Unlock()
	return len(b.otp.seed) > 0
}

func metaInt(tx *sql.Tx, k string) (v int64, err error) {
	err = tx.QueryRow(`SELECT v FROM meta WHERE k = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return v, err
}

func metaPut(tx *sql.Tx, k string, v int64) error {
	_, err := tx.Exec(`INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}

// OTPResult 是一次凭动态码批准的结果。
type OTPResult struct {
	Approved  bool
	RequestID string
	// Locked 非 0：这次失败使动态码途径被锁定到这个时刻（Unix 秒），供调用方记一条本机事件。
	// LockedAll 为真时锁定的是整机（所有对端），否则只是这个对端。
	Locked    int64
	LockedAll bool
}

// HandleRequestOTP 处理对端送来的“申请 + 动态码”。申请本身与 Handle(KindRequest) 完全一样地处理；
// 随后若条件齐备且码正确，就在同一个事务里记下已用的时间步并批准。返回值的前四项与 Handle 相同。
//
// 没有凭动态码批准不是错误：申请已收下，留待人处理。res.Approved 为真时调用方须重新计算并下发规则（与操作者批准之后相同）。
func (b *Book) HandleRequestOTP(ctx context.Context, w *World, from string, raw []byte, code string) (reply []byte, replyKind int, changed bool, res OTPResult, err error) {
	if _, ok := w.Peers[from]; !ok {
		return nil, 0, false, res, ErrNoPeer
	}
	reply, replyKind, changed, err = b.handleRequest(ctx, w, from, raw)
	if err != nil {
		return nil, 0, false, res, err
	}
	var req core.AccessRequest
	if err := core.Verify(raw, w.NetworkID, w.peerKeys(from), &req); err != nil {
		return reply, replyKind, changed, res, nil // handleRequest 刚验过，到不了这里；到了也只是不批准
	}
	res.RequestID = req.RequestID
	ok, locked, all, aerr := b.approveByOTP(ctx, w, from, &req, raw, code)
	res.Locked, res.LockedAll = locked, all
	if aerr != nil || !ok {
		return reply, replyKind, changed, res, nil // 默认拒绝：任何失败都只是“没有凭动态码批准”
	}
	b.unhold(heldKey{id: req.RequestID})
	res.Approved = true
	return nil, 0, true, res, nil
}

func (b *Book) approveByOTP(ctx context.Context, w *World, from string, req *core.AccessRequest, raw []byte, code string) (ok bool, locked int64, lockedAll bool, err error) {
	b.otp.mu.Lock()
	seed, cfg := b.otp.seed, b.otp.cfg
	b.otp.mu.Unlock()
	if b.signer == nil || len(seed) == 0 || req.Cancelled || code == "" {
		return false, 0, false, nil // 空码 = 调用方决定这次不验码（例如业务暂停期间）：不批准，也不计为输错
	}
	// 只批准具体端口：全部端口须有人看着卡片批准（ADR 0016）。
	if (req.Proto != "tcp" && req.Proto != "udp") || req.Port == 0 {
		return false, 0, false, nil
	}
	if b.isHeld(heldKey{id: req.RequestID}) {
		return false, 0, false, nil // 操作者的拒绝还没写进库：不替他改主意
	}
	now := b.now()
	t := now.Unix()
	peerFail, peerLock, peerStrike, peerFailAt := "otp_fail:"+from, "otp_lock:"+from, "otp_strike:"+from, "otp_failat:"+from
	err = b.db.Update(ctx, func(tx *sql.Tx) error {
		r, err := getRow(tx, "inbound", req.RequestID)
		if err != nil {
			return err
		}
		// 码只用于它随附的那一份申请：同一对端、同一修订、原文逐字节相同，且仍在等本机决定。
		if r.Peer != from || r.Revision != req.Revision || !bytes.Equal(r.requestRaw, raw) || r.State != StPending || t >= r.Expires {
			return nil
		}
		// 其余判定先过：不满足时不验码，也就不给对方任何关于码的信息。
		if pass, _ := judgeCentral(w, r.Peer, w.Self.DeviceID, r, now); !pass {
			return nil
		}
		if b.auditRoom(tx) != nil {
			return nil
		}
		// 锁定中：不验码、不计数。
		for _, k := range []string{peerLock, "otp_lock"} {
			until, err := metaInt(tx, k)
			if err != nil {
				return err
			}
			if t < until {
				return nil
			}
		}
		last, err := metaInt(tx, "otp_step")
		if err != nil {
			return err
		}
		step, verr := totp.Verify(seed, code, now, cfg.Skew, uint64(last))
		if errors.Is(verr, totp.ErrReplay) {
			return nil // 码是对的但这一步已用过：不批准，也不算一次猜错
		}
		if verr != nil {
			// 记一次失败。事务照常提交（返回 nil），计数才留得下来。
			n, err := metaInt(tx, peerFail)
			if err != nil {
				return err
			}
			// “连续”有时间范围：上一次输错已是 PeerLockMax 之前的事，就从头计（零星的手误不该攒几个月）。
			// 取 PeerLockMax 而不是更短：否则每隔一小段时间猜 PeerFails-1 次、永不触发锁定，比老实被锁猜得还多。
			lastAt, err := metaInt(tx, peerFailAt)
			if err != nil {
				return err
			}
			if t-lastAt >= int64(cfg.PeerLockMax/time.Second) {
				n = 0
			}
			if err := metaPut(tx, peerFailAt, t); err != nil {
				return err
			}
			if n++; n >= int64(cfg.PeerFails) {
				// 第 k 次连续被锁定：PeerLock × 2^(k-1)，不超过 PeerLockMax。
				strikes, err := metaInt(tx, peerStrike)
				if err != nil {
					return err
				}
				lock := cfg.PeerLock
				for i := int64(0); i < strikes && lock < cfg.PeerLockMax; i++ {
					lock *= 2
				}
				n, locked = 0, t+int64(min(lock, cfg.PeerLockMax)/time.Second)
				if err := metaPut(tx, peerLock, locked); err != nil {
					return err
				}
				if err := metaPut(tx, peerStrike, strikes+1); err != nil {
					return err
				}
			}
			if err := metaPut(tx, peerFail, n); err != nil {
				return err
			}
			start, err := metaInt(tx, "otp_win")
			if err != nil {
				return err
			}
			total, err := metaInt(tx, "otp_total")
			if err != nil {
				return err
			}
			if win := int64(cfg.TotalWindow / time.Second); t < start || t >= start+win {
				start, total = t, 0
			}
			if total++; total >= int64(cfg.TotalFails) {
				until := start + int64(cfg.TotalWindow/time.Second)
				locked, lockedAll = max(locked, until), true
				if err := metaPut(tx, "otp_lock", until); err != nil {
					return err
				}
			}
			if err := metaPut(tx, "otp_win", start); err != nil {
				return err
			}
			return metaPut(tx, "otp_total", total)
		}
		// 码正确。已用的时间步与批准在同一个事务里落盘：批准没写成，这一步也不算用掉。
		if err := metaPut(tx, "otp_step", int64(step)); err != nil {
			return err
		}
		if err := metaPut(tx, peerFail, 0); err != nil {
			return err
		}
		if err := metaPut(tx, peerStrike, 0); err != nil {
			return err
		}
		if err := b.approveTx(tx, w, r, cfg.MaxSeconds, ViaOTP, now); err != nil {
			return err
		}
		ok = true
		return nil
	})
	if err != nil {
		return false, 0, false, err
	}
	return ok, locked, lockedAll, nil
}

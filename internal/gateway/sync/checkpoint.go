package sync

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/recovery"
)

// 用独立检查点核对网关库（T10、GW-05、AUD-03；ADR 0020）。

// 状态比较的结果。
const (
	StateNewer  = "newer"  // 网关的状态序号高于检查点
	StateSame   = "same"   // 同一序号、同一内容
	StateBehind = "behind" // 网关落后于检查点
	StateFork   = "fork"   // 同一序号、内容不同
	StateNone   = "none"   // 网关没有任何状态
)

// 审计链比较的结果。
const (
	ChainOK      = "ok"      // 链头在，内容一致
	ChainPruned  = "pruned"  // 已过中央保留期删除
	ChainMissing = "missing" // 网关没有检查点里的链头：网关落后（端点留存时会补传）
	ChainAltered = "altered" // 同一批次内容不同
)

// ChainCheck 是一条审计链的核对结果。
type ChainCheck struct {
	DeviceID string `json:"device_id"`
	QueueID  string `json:"queue_id"`
	BatchSeq uint64 `json:"batch_seq"` // 检查点记下的链头
	Status   string `json:"status"`
	Have     uint64 `json:"have"`   // 网关这条链现有的最高批次
	Gaps     int    `json:"gaps"`   // 链头及之前（保留期以内）网关缺的批数
	Broken   int    `json:"broken"` // 相邻两批接不上的处数
}

// CheckpointReport 是一次核对的结果。
type CheckpointReport struct {
	CreatedAt     int64        `json:"created_at"`
	CheckpointSeq uint64       `json:"checkpoint_seq"`
	GatewaySeq    uint64       `json:"gateway_seq"`
	State         string       `json:"state"`
	RevocationCP  uint64       `json:"revocation_checkpoint"`
	RevocationGW  uint64       `json:"revocation_gateway"`
	Chains        []ChainCheck `json:"chains"`
}

// OK 报告网关是否覆盖了检查点：状态不低于、不分叉，审计链头都在或已过保留期，链内没有缺口与断链。
func (r *CheckpointReport) OK() bool {
	if r.State != StateNewer && r.State != StateSame {
		return false
	}
	if r.RevocationGW < r.RevocationCP {
		return false
	}
	for _, c := range r.Chains {
		if (c.Status != ChainOK && c.Status != ChainPruned) || c.Gaps > 0 || c.Broken > 0 {
			return false
		}
	}
	return true
}

// CheckCheckpoint 用一份已验签的检查点核对网关库。
func (s *Service) CheckCheckpoint(ctx context.Context, v *checkpoint.Verified) (*CheckpointReport, error) {
	r := &CheckpointReport{CreatedAt: v.CreatedAt.Unix(), CheckpointSeq: v.Proof.Sequence, RevocationCP: v.Revocation.Version, Chains: []ChainCheck{}}
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		var raw []byte
		e := tx.QueryRowContext(ctx, `select proof from state_bundle where id = 1`).Scan(&raw)
		var p core.FreshnessProof
		switch {
		case errors.Is(e, sql.ErrNoRows):
			r.State = StateNone
		case e != nil:
			return e
		case core.Verify(raw, s.trust.NetworkID, s.trust.Resolver(), &p) != nil:
			r.State = StateNone // 库里的证明验不过，当作没有
		default:
			r.GatewaySeq, r.RevocationGW = p.Sequence, p.Revocation.Version
			cp := v.Proof
			switch {
			case p.Sequence > cp.Sequence:
				r.State = StateNewer
			case p.Sequence < cp.Sequence:
				r.State = StateBehind
			case p.Policy.Version == cp.Policy.Version && bytes.Equal(p.Policy.Digest, cp.Policy.Digest) &&
				p.Membership.Version == cp.Membership.Version && bytes.Equal(p.Membership.Digest, cp.Membership.Digest) &&
				p.Revocation.Version == cp.Revocation.Version && bytes.Equal(p.Revocation.Digest, cp.Revocation.Digest):
				r.State = StateSame
			default:
				r.State = StateFork
			}
		}
		for _, h := range v.Heads {
			c, err := checkChain(ctx, tx, h)
			if err != nil {
				return err
			}
			r.Chains = append(r.Chains, c)
		}
		return nil
	})
	return r, err
}

func checkChain(ctx context.Context, tx *sql.Tx, h checkpoint.Head) (ChainCheck, error) {
	c := ChainCheck{DeviceID: h.DeviceID, QueueID: h.QueueID, BatchSeq: h.BatchSeq}
	var pruned uint64
	if e := tx.QueryRowContext(ctx, `select pruned_through from audit_queues where device_id = ? and queue_id = ?`, h.DeviceID, h.QueueID).Scan(&pruned); e != nil && !errors.Is(e, sql.ErrNoRows) {
		return c, e
	}
	if e := tx.QueryRowContext(ctx, `select coalesce(max(batch_seq), 0) from audit_batches where device_id = ? and queue_id = ?`, h.DeviceID, h.QueueID).Scan(&c.Have); e != nil {
		return c, e
	}
	c.Have = max(c.Have, pruned)
	var digest []byte
	switch e := tx.QueryRowContext(ctx, `select digest from audit_batches where device_id = ? and queue_id = ? and batch_seq = ?`, h.DeviceID, h.QueueID, h.BatchSeq).Scan(&digest); {
	case e == nil && bytes.Equal(digest, h.Digest[:]):
		c.Status = ChainOK
	case e == nil:
		c.Status = ChainAltered
	case !errors.Is(e, sql.ErrNoRows):
		return c, e
	case h.BatchSeq <= pruned:
		c.Status = ChainPruned
	default:
		c.Status = ChainMissing
	}
	if h.BatchSeq <= pruned {
		return c, nil
	}
	// 保留期以内、链头及之前：逐批看在不在、相邻两批接不接得上。
	rows, err := tx.QueryContext(ctx, `select batch_seq, digest, prev_digest from audit_batches where device_id = ? and queue_id = ? and batch_seq > ? and batch_seq <= ? order by batch_seq`,
		h.DeviceID, h.QueueID, pruned, h.BatchSeq)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	var n int
	var lastSeq uint64
	var lastDigest []byte
	for rows.Next() {
		var seq uint64
		var d, prev []byte
		if err := rows.Scan(&seq, &d, &prev); err != nil {
			return c, err
		}
		if lastDigest != nil && seq == lastSeq+1 && !bytes.Equal(prev, lastDigest) {
			c.Broken++
		}
		n++
		lastSeq, lastDigest = seq, d
	}
	if err := rows.Err(); err != nil {
		return c, err
	}
	c.Gaps = int(h.BatchSeq-pruned) - n
	return c, nil
}

// ExportState 导出网关手里的权威状态，供签发端从备份恢复后核对（qiao-admin reconcile；T10、ADR 0020）。
// 格式与检查点相同：签名器推来的那组对象（没有时为空），全部已签发与已撤销设备的绑定、证书与显示名对象，
// 续证后尚未被成员快照跟上的上一版绑定与证书也一并给出。全是签名对象，不含任何秘密。
func (s *Service) ExportState(ctx context.Context) (*checkpoint.File, error) {
	f := &checkpoint.File{Version: 1, Kind: checkpoint.KindGateway, NetworkID: s.trust.NetworkID, Generation: s.trust.Generation, CreatedAt: s.now().Unix(),
		Bindings: [][]byte{}, Certs: []string{}, Names: [][]byte{}}
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		rec, err := recovery.Load(ctx, tx)
		if err != nil {
			return err
		}
		f.Recovering = rec.Active
		e := tx.QueryRowContext(ctx, `select proof, policy, membership, revocation from state_bundle where id = 1`).Scan(&f.Proof, &f.Policy, &f.Membership, &f.Revocation)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		rows, err := tx.QueryContext(ctx, `select binding, cert_pem, prev_binding, prev_cert, name_obj from enrollments where state in ('issued','revoked') order by id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var bind, prev, name []byte
			var cert, prevCert sql.NullString
			if err := rows.Scan(&bind, &cert, &prev, &prevCert, &name); err != nil {
				return err
			}
			for _, it := range []struct {
				raw  []byte
				cert sql.NullString
			}{{bind, cert}, {prev, prevCert}} {
				if it.raw != nil {
					f.Bindings = append(f.Bindings, it.raw)
				}
				if it.cert.Valid && it.cert.String != "" {
					f.Certs = append(f.Certs, it.cert.String)
				}
			}
			if name != nil {
				f.Names = append(f.Names, name)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return f, nil
}

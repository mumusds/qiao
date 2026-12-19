package grants

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/mumusds/qiao/internal/core"
)

// 本文件是本机授权日志的查看与签名导出（CL-05、X04）。
//
// 日志只取自本机库：已封批的事件取签名批次原文，先用本机的日志公钥验签，验不过的批次如实列出、不显示其中的事件；
// 还没封批的事件取 audit_events。已过本地保留期删除的批次不在其中（AUD-04，默认 7 天）。
// 导出只含签名批次原文与验证所需的公开材料（信任根、本机设备绑定），离线即可逐批验签、核对链（VerifyAuditExport）。
// 连接日志不签名、不导出（补充与勘误 D1）。

// AuditEntry 是本机授权日志里的一条事件。
type AuditEntry struct {
	Seq           uint64 `json:"seq"`
	At            int64  `json:"at"`
	Kind          string `json:"kind"`
	Direction     string `json:"direction"`
	RequestID     string `json:"request_id"`
	Revision      uint64 `json:"revision"`
	Peer          string `json:"peer"`
	Proto         string `json:"proto"`
	Port          uint16 `json:"port"`
	Seconds       uint64 `json:"seconds"`
	NotBefore     int64  `json:"not_before,omitempty"`
	NotAfter      int64  `json:"not_after,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
	PolicyVersion uint64 `json:"policy_version"`
	Batch         uint64 `json:"batch,omitempty"` // 所在批次；0 = 还没封批（下一次封批时签名）
	Acked         bool   `json:"acked,omitempty"` // 所在批次网关已收下
}

func entryOf(e *core.AuditEvent, batch uint64, acked bool) AuditEntry {
	return AuditEntry{Seq: e.Seq, At: e.At, Kind: e.Kind, Direction: e.Direction, RequestID: e.RequestID, Revision: e.Revision, Peer: e.PeerDeviceID,
		Proto: e.Proto, Port: e.Port, Seconds: e.Seconds, NotBefore: e.NotBefore, NotAfter: e.NotAfter, RuleID: e.RuleID, PolicyVersion: e.PolicyVersion,
		Batch: batch, Acked: acked}
}

// MaxAuditList 是一次最多列出的条数：只取最新的这么多条，更早的用时间筛选去看。
const MaxAuditList = 10000

// AuditFilter 筛选本机授权日志；零值表示不限。
type AuditFilter struct {
	Since, Until int64  // 事件时刻在 [Since, Until) 内；0 表示不限
	Peer         string // 对端设备编号
	Kind         string // 种类，如 grant.withdrawn；以“.”结尾表示前缀，如 grant.
	Limit        int    // 只取最新的这么多条；0 或超过 MaxAuditList 时取 MaxAuditList
}

func (f *AuditFilter) match(e *AuditEntry) bool {
	switch {
	case f.Since != 0 && e.At < f.Since, f.Until != 0 && e.At >= f.Until, f.Peer != "" && e.Peer != f.Peer:
		return false
	case f.Kind == "":
		return true
	case strings.HasSuffix(f.Kind, "."):
		return strings.HasPrefix(e.Kind, f.Kind)
	}
	return e.Kind == f.Kind
}

// AuditLog 是本机授权日志的查询结果。
type AuditLog struct {
	Entries    []AuditEntry `json:"entries"`               // 符合条件的最新若干条，按事件序号从旧到新
	Matched    int          `json:"matched"`               // 符合条件的总条数；多于 Entries 时只列出了最新的
	Batches    int          `json:"batches"`               // 本机还留着的批次数
	FirstBatch uint64       `json:"first_batch,omitempty"` // 留着的最早一批；大于 1 表示更早的已过本机保留期删除
	Unsealed   int          `json:"unsealed"`              // 还没封批的事件数
	Bad        []uint64     `json:"bad,omitempty"`         // 验签或首尾核对不过的批次：本机库被改动过，其中的事件不列出
}

// ownAudit 返回只认这一把日志公钥的解析器。
func ownAudit(pub []byte) core.KeyResolver {
	return func(id []byte) (core.TrustedKey, bool) {
		if len(pub) == 0 || !bytes.Equal(id, core.KeyID(core.PurposeDeviceAudit, pub)) {
			return core.TrustedKey{}, false
		}
		return core.TrustedKey{Public: pub, Purpose: core.PurposeDeviceAudit}, true
	}
}

// AuditList 列出本机授权日志。network、deviceID 与 auditPub 取自本机的设备绑定：批次须由这把日志密钥签、属于本机。
// 批次里的事件与还没封批的事件按序号首尾相接，所以逐条读来就是从旧到新；只保留最新的 Limit 条。
func (b *Book) AuditList(ctx context.Context, network, deviceID string, auditPub []byte, f AuditFilter) (*AuditLog, error) {
	limit := f.Limit
	if limit <= 0 || limit > MaxAuditList {
		limit = MaxAuditList
	}
	out := &AuditLog{Entries: []AuditEntry{}}
	keep := func(e AuditEntry) {
		if !f.match(&e) {
			return
		}
		out.Matched++
		out.Entries = append(out.Entries, e)
		if len(out.Entries) >= 2*limit {
			out.Entries = append(out.Entries[:0], out.Entries[len(out.Entries)-limit:]...)
		}
	}
	keys := ownAudit(auditPub)
	var prevSeq uint64
	var prevRaw []byte
	prevOK := false
	// 库只有一个连接，主循环的判定也要用它：这里每次只在事务里取一页原文，验签在事务之外做，
	// 不让一次列表把连接占住几秒。
	type batchRow struct {
		seq   uint64
		raw   []byte
		acked int64
	}
	for {
		var page []batchRow
		var unsealed []core.AuditEvent
		done := false
		err := b.db.View(ctx, func(tx *sql.Tx) error {
			rows, err := tx.Query(`SELECT batch_seq, raw, acked FROM audit_batches WHERE batch_seq > ? ORDER BY batch_seq LIMIT ?`, prevSeq, auditPage)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var r batchRow
				if err := rows.Scan(&r.seq, &r.raw, &r.acked); err != nil {
					return err
				}
				page = append(page, r)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			if len(page) > 0 {
				return nil
			}
			// 批次读完了：同一个事务里取还没封批的事件，其间不会有事件从这里挪进新的批次而被漏掉。
			done = true
			ev, err := tx.Query(`SELECT seq, at, kind, dir, request_id, revision, peer, proto, port, seconds, not_before, not_after, rule_id, policy_version
				FROM audit_events ORDER BY seq`)
			if err != nil {
				return err
			}
			defer ev.Close()
			for ev.Next() {
				var e core.AuditEvent
				if err := ev.Scan(&e.Seq, &e.At, &e.Kind, &e.Direction, &e.RequestID, &e.Revision, &e.PeerDeviceID, &e.Proto, &e.Port,
					&e.Seconds, &e.NotBefore, &e.NotAfter, &e.RuleID, &e.PolicyVersion); err != nil {
					return err
				}
				unsealed = append(unsealed, e)
			}
			return ev.Err()
		})
		if err != nil {
			return nil, err
		}
		for _, r := range page {
			out.Batches++
			if out.FirstBatch == 0 {
				out.FirstBatch = r.seq
			}
			var bt core.AuditBatch
			ok := core.Verify(r.raw, network, keys, &bt) == nil && bt.Validate() == nil && bt.BatchSeq == r.seq && bt.DeviceID == deviceID
			// 与上一批首尾相接。上一批本身核对不过时不再拿它比：错只算在被改动的那一批上。
			if ok && prevOK && r.seq == prevSeq+1 {
				sum := sha256.Sum256(prevRaw)
				ok = bytes.Equal(bt.PrevDigest, sum[:])
			}
			prevSeq, prevRaw, prevOK = r.seq, r.raw, ok
			if !ok {
				out.Bad = append(out.Bad, r.seq)
				continue
			}
			for i := range bt.Events {
				keep(entryOf(&bt.Events[i], r.seq, r.acked != 0))
			}
		}
		if done {
			for i := range unsealed {
				out.Unsealed++
				keep(entryOf(&unsealed[i], 0, false))
			}
			break
		}
	}
	if len(out.Entries) > limit {
		out.Entries = out.Entries[len(out.Entries)-limit:]
	}
	return out, nil
}

// auditPage 是列表与导出每个事务读的批次数。
const auditPage = 32

// AuditEach 按序把本机还留着的每一份签名批次原文交给 fn，不把整条队列读进内存（队列上限默认 256 MB）。
// 导出前先 AuditSeal，导出才包含到此刻为止的事件。
// fn 在事务之外调用：它可能写到一个读得很慢甚至停住的对端，库只有一个连接，不能让它占着。
func (b *Book) AuditEach(ctx context.Context, fn func(raw []byte) error) error {
	var last uint64
	for {
		var seqs []uint64
		var raws [][]byte
		err := b.db.View(ctx, func(tx *sql.Tx) error {
			rows, err := tx.Query(`SELECT batch_seq, raw FROM audit_batches WHERE batch_seq > ? ORDER BY batch_seq LIMIT ?`, last, auditPage)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var seq uint64
				var raw []byte
				if err := rows.Scan(&seq, &raw); err != nil {
					return err
				}
				seqs, raws = append(seqs, seq), append(raws, raw)
			}
			return rows.Err()
		})
		if err != nil {
			return err
		}
		if len(raws) == 0 {
			return nil
		}
		for i, raw := range raws {
			if err := fn(raw); err != nil {
				return err
			}
			last = seqs[i]
		}
	}
}

// AuditExportFormat 是导出文件的格式名。
const AuditExportFormat = "qiao.audit-export.v1"

// AuditExportNote 写在导出文件里：导出包含什么、不包含什么。
const AuditExportNote = "本机授权事件的签名批次原文，附验证所需的信任根与本机设备绑定（只含公钥）。连接日志只在本机，不签名、不导出（补充与勘误 D1）。"

// AuditExport 是导出文件（JSON）。全部是公开材料与签名原文，不含密钥。批次放在最后，写出与验证都可以逐批进行。
type AuditExport struct {
	Format     string           `json:"format"`
	ExportedAt int64            `json:"exported_at"`
	Note       string           `json:"note"`
	Trust      core.TrustBundle `json:"trust"`
	Binding    []byte           `json:"binding"` // 本机设备绑定原文，由身份签发密钥签署；其中有日志公钥
	Batches    [][]byte         `json:"batches"`
}

// WriteAuditExport 写出导出文件：head 里除批次以外的字段，再逐批写 each 交来的原文。
func WriteAuditExport(w io.Writer, head *AuditExport, each func(fn func(raw []byte) error) error) error {
	h := *head
	h.Batches = [][]byte{}
	data, err := json.Marshal(&h)
	if err != nil {
		return err
	}
	tail := []byte(`[]}`)
	if !bytes.HasSuffix(data, tail) {
		return errors.New("grants: 导出文件头的字段顺序不对")
	}
	if _, err := w.Write(data[:len(data)-len(tail)]); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "[\n"); err != nil {
		return err
	}
	n := 0
	if err := each(func(raw []byte) error {
		item, _ := json.Marshal(raw)
		if n > 0 {
			if _, err := io.WriteString(w, ",\n"); err != nil {
				return err
			}
		}
		n++
		_, err := w.Write(item)
		return err
	}); err != nil {
		return err
	}
	_, err = io.WriteString(w, "\n]}\n")
	return err
}

// AuditExportReport 是离线验证的结果。
type AuditExportReport struct {
	NetworkID      string `json:"network_id"`
	DeviceID       string `json:"device_id"`
	BindingVersion uint64 `json:"binding_version"`
	TrustFP        string `json:"trust_fingerprint"`
	ExportedAt     int64  `json:"exported_at"`
	Queue          string `json:"queue"`
	FirstBatch     uint64 `json:"first_batch"` // 大于 1 表示更早的批次在导出前已过本机保留期删除，无从核对
	LastBatch      uint64 `json:"last_batch"`
	Batches        int    `json:"batches"`
	FirstEvent     uint64 `json:"first_event"`
	LastEvent      uint64 `json:"last_event"`
	Events         int    `json:"events"`
	From           int64  `json:"from,omitempty"` // 最早、最晚事件的时刻（设备时钟）
	To             int64  `json:"to,omitempty"`
}

// ErrAuditExport：导出文件验证不过。
var ErrAuditExport = errors.New("导出文件验证不过")

func exportErr(f string, a ...any) error {
	return fmt.Errorf("%w：%s", ErrAuditExport, fmt.Sprintf(f, a...))
}

// auditChain 逐批核对一条队列：验签、内容合规、属于这台设备与这一代组网、序号连续、摘要首尾相接。
type auditChain struct {
	network string
	gen     uint64
	keys    core.KeyResolver
	r       *AuditExportReport
	prev    *core.AuditBatch
	prevRaw []byte
}

func (c *auditChain) add(raw []byte) error {
	i := c.r.Batches + 1
	var bt core.AuditBatch
	if err := core.Verify(raw, c.network, c.keys, &bt); err != nil {
		return exportErr("第 %d 份批次验签不过（不是这台设备的日志密钥签的，或内容被改动）：%v", i, err)
	}
	if err := bt.Validate(); err != nil {
		return exportErr("第 %d 份批次内容不合规", i)
	}
	if bt.DeviceID != c.r.DeviceID || bt.Generation != c.gen {
		return exportErr("第 %d 份批次不属于这台设备或这一代组网", i)
	}
	if p := c.prev; p == nil {
		c.r.Queue, c.r.FirstBatch, c.r.FirstEvent = bt.QueueID, bt.BatchSeq, bt.FirstSeq
	} else {
		sum := sha256.Sum256(c.prevRaw)
		switch {
		case bt.QueueID != p.QueueID:
			return exportErr("第 %d 份批次属于另一条队列", i)
		case bt.BatchSeq != p.BatchSeq+1:
			return exportErr("批次序号不连续：第 %d 批之后是第 %d 批（中间缺了或顺序被打乱）", p.BatchSeq, bt.BatchSeq)
		case !bytes.Equal(bt.PrevDigest, sum[:]):
			return exportErr("第 %d 批写明的上一批摘要与第 %d 批的原文不一致", bt.BatchSeq, p.BatchSeq)
		case bt.FirstSeq != p.LastSeq+1:
			return exportErr("第 %d 批的事件序号没有接上第 %d 批", bt.BatchSeq, p.BatchSeq)
		}
	}
	for j := range bt.Events {
		at := bt.Events[j].At
		if c.r.From == 0 || at < c.r.From {
			c.r.From = at
		}
		c.r.To = max(c.r.To, at)
	}
	c.r.Batches++
	c.r.Events += len(bt.Events)
	c.r.LastBatch, c.r.LastEvent = bt.BatchSeq, bt.LastSeq
	c.prev, c.prevRaw = &bt, raw
	return nil
}

// VerifyAuditExport 离线验证导出文件，逐批读取，不把整份读进内存。依次核对：
// 信任根合规，且指纹与经独立途径得到的 trustFP 一致；设备绑定由该信任根的签发密钥签署；
// 每一批由绑定里的日志公钥签署、属于这台设备与这一代组网、内容合规；批次序号连续，每批写明的上一批摘要与上一批原文一致，
// 事件序号首尾相接。任何一处不符都拒绝，并指出是第几批。
func VerifyAuditExport(in io.Reader, trustFP string) (*AuditExportReport, error) {
	dec := json.NewDecoder(in)
	bad := func() (*AuditExportReport, error) { return nil, exportErr("不是导出文件，或文件不完整") }
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return bad()
	}
	var head AuditExport
	var chain *auditChain
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok || seen[key] {
			return bad()
		}
		seen[key] = true
		switch key {
		case "format":
			err = dec.Decode(&head.Format)
		case "exported_at":
			err = dec.Decode(&head.ExportedAt)
		case "note":
			err = dec.Decode(&head.Note)
		case "trust":
			err = dec.Decode(&head.Trust)
		case "binding":
			err = dec.Decode(&head.Binding)
		case "batches":
			if head.Format != AuditExportFormat {
				return nil, exportErr("格式 %q 不认识", head.Format)
			}
			if !seen["trust"] || !seen["binding"] {
				return bad()
			}
			if chain, err = beginChain(&head, trustFP); err != nil {
				return nil, err
			}
			if t, err := dec.Token(); err != nil || t != json.Delim('[') {
				return bad()
			}
			for dec.More() {
				var raw []byte
				if err := dec.Decode(&raw); err != nil {
					return bad()
				}
				if err := chain.add(raw); err != nil {
					return nil, err
				}
			}
			if t, err := dec.Token(); err != nil || t != json.Delim(']') {
				return bad()
			}
		default:
			return nil, exportErr("有不认识的字段 %q", key)
		}
		if err != nil {
			return bad()
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') || chain == nil {
		return bad()
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad()
	}
	if chain.r.Batches == 0 {
		return nil, exportErr("没有批次")
	}
	return chain.r, nil
}

func beginChain(x *AuditExport, trustFP string) (*auditChain, error) {
	if err := x.Trust.Validate(); err != nil {
		return nil, exportErr("信任根：%v", err)
	}
	fp := x.Trust.Fingerprint()
	if !core.EqualFingerprint(trustFP, fp) {
		return nil, exportErr("文件里信任根的指纹 %s 与经独立途径得到的 %s 不一致", fp, trustFP)
	}
	var bind core.DeviceBinding
	if err := core.Verify(x.Binding, x.Trust.NetworkID, x.Trust.Resolver(), &bind); err != nil {
		return nil, exportErr("设备绑定不是这个信任根签发的：%v", err)
	}
	r := &AuditExportReport{NetworkID: x.Trust.NetworkID, DeviceID: bind.DeviceID, BindingVersion: bind.BindingVersion, TrustFP: fp, ExportedAt: x.ExportedAt}
	return &auditChain{network: x.Trust.NetworkID, gen: x.Trust.Generation, keys: ownAudit(bind.AuditPublicKey), r: r}, nil
}

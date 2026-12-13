package sync

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
)

// 策略草稿的状态。
const (
	DraftPending  = "pending"
	DraftSigned   = "signed"
	DraftRejected = "rejected"
)

var (
	ErrDraftInvalid  = errors.New("sync: 草稿内容不合法")
	ErrDraftConflict = errors.New("sync: 草稿所依据的版本已经变化")
	ErrDraftState    = errors.New("sync: 草稿不在待处理状态")
	ErrNoDraft       = errors.New("sync: 没有这份草稿")
)

// 草稿的大小上限。
const (
	maxDraftBytes = 64 << 10
	maxDraftRules = 500
)

// Head 是提交草稿时“我看到的当前状态”：已发布的策略版本，以及最新一份待处理草稿的编号（没有为 0）。
// 两个人基于同一个 Head 提交，只有先到的成功；后到的得到冲突与差异（X03）。
type Head struct {
	Version uint64
	DraftID int64
}

func (h Head) String() string { return fmt.Sprintf("%d:%d", h.Version, h.DraftID) }

// ParseHead 解析 Head 的文字形式。
func ParseHead(s string) (h Head, err error) {
	if _, err = fmt.Sscanf(s, "%d:%d", &h.Version, &h.DraftID); err != nil || h.String() != s {
		return Head{}, ErrDraftInvalid
	}
	return h, nil
}

// Draft 是一份策略草稿。
type Draft = control.Draft

// ParseDraft 严格解析并检查草稿正文（与 qiao-admin policy 的文件格式相同）。
// src、dst 必须是在册设备的名称或编号；解析结果里统一换成名称，便于人读与比较。
func (s *Service) ParseDraft(body []byte) ([]control.DraftRule, error) {
	if len(body) > maxDraftBytes {
		return nil, fmt.Errorf("%w: 超过 %d 字节", ErrDraftInvalid, maxDraftBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var f control.DraftFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: 不是合法的 JSON 策略文件（%v）", ErrDraftInvalid, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: 文件末尾有多余内容", ErrDraftInvalid)
	}
	if len(f.Rules) > maxDraftRules {
		return nil, fmt.Errorf("%w: 规则超过 %d 条", ErrDraftInvalid, maxDraftRules)
	}
	v := s.cur.Load()
	byName := map[string]*member{}
	for _, m := range v.byID {
		byName[m.name] = m
	}
	find := func(x string) *member {
		if m := v.byID[x]; m != nil {
			return m
		}
		return byName[strings.TrimSpace(x)]
	}
	// ref 是草稿里指代这台设备的写法：平时用名称（给人看差异）；名称会被读成别的东西时写设备编号——
	// 名称是 "*"（会被读成任意设备）、等于另一台设备的编号（find 先按编号找）、或没有名称。
	ref := func(m *member) string {
		if m.deviceID == core.AnyDevice {
			return core.AnyDevice
		}
		if m.name == "" || strings.TrimSpace(m.name) == core.AnyDevice || strings.TrimSpace(m.name) != m.name || v.byID[m.name] != nil || byName[m.name] != m {
			return m.deviceID
		}
		return m.name
	}
	seen := map[string]bool{}
	out := make([]control.DraftRule, 0, len(f.Rules))
	for i, r := range f.Rules {
		// "*" 是任意已入网设备（ADR 0016）；两端各用一个占位，所以 * → * 不算“同一台设备”。
		src, dst := find(r.Src), find(r.Dst)
		if strings.TrimSpace(r.Src) == core.AnyDevice {
			src = &member{deviceID: core.AnyDevice, name: core.AnyDevice}
		}
		if strings.TrimSpace(r.Dst) == core.AnyDevice {
			dst = &member{deviceID: core.AnyDevice, name: core.AnyDevice}
		}
		port, portOK := r.Port.Wire()
		switch {
		case src == nil:
			return nil, fmt.Errorf("%w: 第 %d 条的来源 %q 不是在册设备", ErrDraftInvalid, i+1, r.Src)
		case dst == nil:
			return nil, fmt.Errorf("%w: 第 %d 条的目的 %q 不是在册设备", ErrDraftInvalid, i+1, r.Dst)
		case src == dst:
			return nil, fmt.Errorf("%w: 第 %d 条的来源与目的是同一台设备", ErrDraftInvalid, i+1)
		case r.Proto != "tcp" && r.Proto != "udp" && r.Proto != core.ProtoAny:
			return nil, fmt.Errorf("%w: 第 %d 条的协议须为 tcp、udp 或 any", ErrDraftInvalid, i+1)
		case !portOK:
			return nil, fmt.Errorf("%w: 第 %d 条的端口须在 1～65535，或写 \"*\"", ErrDraftInvalid, i+1)
		case !core.ValidRuleScope(r.Proto, port):
			return nil, fmt.Errorf("%w: 第 %d 条的协议为 any 时端口须写 \"*\"", ErrDraftInvalid, i+1)
		}
		if r.Max != "" && r.Max != "permanent" {
			if d, err := time.ParseDuration(r.Max); err != nil || d < time.Minute {
				return nil, fmt.Errorf("%w: 第 %d 条的 max 须是不短于 1 分钟的时长（如 1h、8h）或 permanent", ErrDraftInvalid, i+1)
			}
		} else {
			r.Max = ""
		}
		r.Src, r.Dst = ref(src), ref(dst)
		key := fmt.Sprintf("%s|%s|%s|%d", src.deviceID, dst.deviceID, r.Proto, port)
		if seen[key] {
			return nil, fmt.Errorf("%w: 第 %d 条与前面的规则重复", ErrDraftInvalid, i+1)
		}
		seen[key] = true
		out = append(out, r)
	}
	return out, nil
}

func latestPending(tx *sql.Tx) (id int64, err error) {
	err = tx.QueryRow(`select coalesce(max(id), 0) from policy_drafts where state = 'pending'`).Scan(&id)
	return
}

// DraftHead 返回当前的 Head。
func (s *Service) DraftHead(ctx context.Context) (h Head, err error) {
	if h.Version, err = s.PublishedVersion(ctx); err != nil {
		return
	}
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		h.DraftID, err = latestPending(tx)
		return err
	})
	return
}

// ConflictError 说明草稿为什么没被接受，并带上提交者没看到的那份内容。
type ConflictError struct {
	Head  Head     // 现在的状态
	Other *Draft   // 别人先提交的待处理草稿；为 nil 表示是已发布的版本变了
	Lines []string // 对方内容（待处理草稿，或当前已发布的规则）的可读行
}

func (e *ConflictError) Error() string { return ErrDraftConflict.Error() }
func (e *ConflictError) Unwrap() error { return ErrDraftConflict }

// SubmitDraft 提交一份草稿。expect 是提交者页面上看到的 Head；与当前不符则返回 *ConflictError。
// 草稿只是意图：它不改变任何已发布的策略，也不会被网关自己签署。
func (s *Service) SubmitDraft(ctx context.Context, expect Head, rules []control.DraftRule, note, author string) (*Draft, error) {
	ver, err := s.PublishedVersion(ctx)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(control.DraftFile{Rules: rules})
	if err != nil {
		return nil, err
	}
	var out *Draft
	var conflict *ConflictError
	err = s.db.Update(ctx, func(tx *sql.Tx) error {
		last, err := latestPending(tx)
		if err != nil {
			return err
		}
		if ver != expect.Version || last != expect.DraftID {
			conflict = &ConflictError{Head: Head{ver, last}}
			if last != 0 && last != expect.DraftID {
				if conflict.Other, err = getDraft(tx, last, ver); err != nil {
					return err
				}
				conflict.Lines = conflict.Other.Lines()
			}
			return nil
		}
		now := s.now().Unix()
		res, err := tx.Exec(`insert into policy_drafts(base_version, body, note, author, state, created_at) values(?,?,?,?,'pending',?)`,
			ver, string(body), clipRunes(note, 500), author, now)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		out = &Draft{ID: id, BaseVersion: ver, Rules: rules, Note: clipRunes(note, 500), Author: author, State: DraftPending, CreatedAt: now}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if conflict != nil {
		if conflict.Other == nil {
			pv, err := s.Policy(ctx)
			if err != nil {
				return nil, err
			}
			for _, r := range pv.Rules {
				conflict.Lines = append(conflict.Lines, r.Line())
			}
		}
		return nil, conflict
	}
	return out, nil
}

// clipRunes 把 s 截到至多 n 个字符（给人看的说明按字符数设上限）。
func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

const draftCols = `id, base_version, body, note, author, state, result_version, resolved_by, reason, created_at, resolved_at`

func scanDraft(sc interface{ Scan(...any) error }, published uint64) (*Draft, error) {
	var d Draft
	var body string
	if err := sc.Scan(&d.ID, &d.BaseVersion, &body, &d.Note, &d.Author, &d.State, &d.ResultVersion, &d.ResolvedBy, &d.Reason, &d.CreatedAt, &d.ResolvedAt); err != nil {
		return nil, err
	}
	var f control.DraftFile
	if err := json.Unmarshal([]byte(body), &f); err != nil {
		return nil, fmt.Errorf("sync: 草稿 %d 损坏", d.ID)
	}
	d.Rules = f.Rules
	d.Stale = d.State == DraftPending && d.BaseVersion != published
	return &d, nil
}

func getDraft(tx *sql.Tx, id int64, published uint64) (*Draft, error) {
	d, err := scanDraft(tx.QueryRow(`select `+draftCols+` from policy_drafts where id = ?`, id), published)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoDraft
	}
	return d, err
}

// Drafts 列出草稿，新的在前。pendingOnly 为真时只列待处理的。
func (s *Service) Drafts(ctx context.Context, pendingOnly bool, limit int) ([]Draft, error) {
	ver, err := s.PublishedVersion(ctx)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `select ` + draftCols + ` from policy_drafts`
	if pendingOnly {
		q += ` where state = 'pending'`
	}
	out := []Draft{}
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query(q+` order by id desc limit ?`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanDraft(rows, ver)
			if err != nil {
				return err
			}
			out = append(out, *d)
		}
		return rows.Err()
	})
	return out, err
}

// Draft 取一份草稿。
func (s *Service) Draft(ctx context.Context, id int64) (d *Draft, err error) {
	ver, err := s.PublishedVersion(ctx)
	if err != nil {
		return nil, err
	}
	err = s.db.View(ctx, func(tx *sql.Tx) error {
		d, err = getDraft(tx, id, ver)
		return err
	})
	return
}

// ResolveDraft 把一份待处理的草稿记为已签署或已拒绝。只在待处理时成功：
// 两处同时处理同一份草稿，只有一处生效。
func (s *Service) ResolveDraft(ctx context.Context, id int64, state, by, reason string, resultVersion uint64) error {
	if state != DraftSigned && state != DraftRejected {
		return ErrDraftInvalid
	}
	return s.db.Update(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`update policy_drafts set state = ?, resolved_by = ?, reason = ?, result_version = ?, resolved_at = ? where id = ? and state = 'pending'`,
			state, by, clipRunes(reason, 300), resultVersion, s.now().Unix(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			return nil
		}
		var one int
		if errors.Is(tx.QueryRow(`select 1 from policy_drafts where id = ?`, id).Scan(&one), sql.ErrNoRows) {
			return ErrNoDraft
		}
		return ErrDraftState
	})
}

// DiffLines 比较两组已排序的规则行：返回只在 a 里的（删除）与只在 b 里的（新增）。
func DiffLines(a, b []string) (removed, added []string) {
	in := func(xs []string) map[string]bool {
		m := map[string]bool{}
		for _, x := range xs {
			m[x] = true
		}
		return m
	}
	ma, mb := in(a), in(b)
	for _, x := range a {
		if !mb[x] {
			removed = append(removed, x)
		}
	}
	for _, x := range b {
		if !ma[x] {
			added = append(added, x)
		}
	}
	return
}

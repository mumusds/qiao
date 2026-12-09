package mail

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
)

// Queue 是待投递邮件的短时加密队列（WEB-02：异步投递如需临时保存正文，采用加密短时队列，送达或过期即清理）。
// 表 mail_queue、mail_status 由网关库的迁移建立（internal/gateway/auth 的 Migration）。
type Queue struct {
	db     *store.DB
	box    *keystore.Box
	sender *Sender // nil：没有配置 SMTP，邮件留到过期后清理
	now    func() time.Time
	log    *slog.Logger
	kick   chan struct{}
	// RetryBase 是重试的起始间隔，逐次加倍，上限 RetryMax。
	RetryBase, RetryMax time.Duration
}

// NewQueue 建立队列。box 用来加密收件人与正文。
func NewQueue(db *store.DB, box *keystore.Box, sender *Sender, now func() time.Time, log *slog.Logger) *Queue {
	return &Queue{db: db, box: box, sender: sender, now: now, log: log, kick: make(chan struct{}, 1), RetryBase: 2 * time.Second, RetryMax: time.Minute}
}

type queued struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// Enqueue 在调用方的事务里把一封邮件放进队列。expires 之后不再投递。
func (q *Queue) Enqueue(tx *sql.Tx, to, subject, body string, expires time.Time) error {
	plain, _ := json.Marshal(queued{to, subject, body})
	sealed, err := q.box.Seal(plain, []byte("mail"))
	if err != nil {
		return err
	}
	now := q.now().Unix()
	if _, err := tx.Exec(`insert into mail_queue(sealed, expires_at, next_at, created_at) values(?,?,?,?)`, sealed, expires.Unix(), now, now); err != nil {
		return err
	}
	select {
	case q.kick <- struct{}{}:
	default:
	}
	return nil
}

// Status 是队列与最近一次投递的情况。只给有权运维的人看（WEB-02）。
type Status struct {
	Configured  bool   `json:"configured"`
	Pending     int    `json:"pending"`
	LastOKAt    int64  `json:"last_ok_at"`
	LastErrorAt int64  `json:"last_error_at"`
	LastClass   string `json:"last_class,omitempty"`
	LastError   string `json:"last_error,omitempty"`
}

// Healthy 报告最近一次投递是否成功（没有投递过也算正常）。成功会清掉 LastClass 与 LastError，
// 所以不靠比较两个秒级时间戳来判断。
func (s *Status) Healthy() bool { return s.LastClass == "" }

func (q *Queue) Status(ctx context.Context) (st Status, err error) {
	st.Configured = q.sender != nil
	err = q.db.View(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`select count(*) from mail_queue`).Scan(&st.Pending); err != nil {
			return err
		}
		err := tx.QueryRow(`select last_ok_at, last_error_at, last_class, last_error from mail_status where id = 1`).Scan(&st.LastOKAt, &st.LastErrorAt, &st.LastClass, &st.LastError)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return
}

func (q *Queue) record(tx *sql.Tx, ok bool, class Class, msg string) error {
	now := q.now().Unix()
	if ok {
		_, err := tx.Exec(`insert into mail_status(id, last_ok_at) values(1, ?) on conflict(id) do update set last_ok_at = excluded.last_ok_at, last_class = '', last_error = ''`, now)
		return err
	}
	_, err := tx.Exec(`insert into mail_status(id, last_error_at, last_class, last_error) values(1, ?, ?, ?)
		on conflict(id) do update set last_error_at = excluded.last_error_at, last_class = excluded.last_class, last_error = excluded.last_error`, now, string(class), msg)
	return err
}

// Flush 处理一轮到期的邮件，返回处理的封数。
func (q *Queue) Flush(ctx context.Context) (int, error) {
	type item struct {
		id       int64
		sealed   []byte
		expires  int64
		attempts int
	}
	var due []item
	now := q.now()
	err := q.db.Update(ctx, func(tx *sql.Tx) error {
		// 过期的先清掉：故障恢复后不投递已过期的验证码（WEB-04）。
		res, err := tx.Exec(`delete from mail_queue where expires_at <= ?`, now.Unix())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			if err := q.record(tx, false, ClassExpired, ClassText[ClassExpired]); err != nil {
				return err
			}
		}
		rows, err := tx.Query(`select id, sealed, expires_at, attempts from mail_queue where next_at <= ? order by id limit 20`, now.Unix())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.sealed, &it.expires, &it.attempts); err != nil {
				return err
			}
			due = append(due, it)
		}
		return rows.Err()
	})
	if err != nil || q.sender == nil {
		return 0, err
	}
	for _, it := range due {
		var m queued
		plain, oerr := q.box.Open(it.sealed, []byte("mail"))
		if oerr == nil {
			oerr = json.Unmarshal(plain, &m)
		}
		var serr error
		if oerr != nil {
			serr = &Error{Class: ClassRejected, Err: errors.New("队列里的邮件解不开，已丢弃")}
		} else {
			serr = q.sender.Send(ctx, m.To, Compose(q.sender.cfg.From, m.To, m.Subject, m.Body, q.now()))
		}
		if err := q.db.Update(ctx, func(tx *sql.Tx) error {
			var me *Error
			switch {
			case serr == nil:
				if _, err := tx.Exec(`delete from mail_queue where id = ?`, it.id); err != nil {
					return err
				}
				return q.record(tx, true, "", "")
			case errors.As(serr, &me) && me.Temporary:
				wait := min(q.RetryBase<<min(it.attempts, 10), q.RetryMax)
				if _, err := tx.Exec(`update mail_queue set attempts = attempts + 1, next_at = ? where id = ?`, q.now().Add(wait).Unix(), it.id); err != nil {
					return err
				}
				return q.record(tx, false, me.Class, me.Error())
			default:
				class, msg := ClassRejected, serr.Error()
				if me != nil {
					class = me.Class
				}
				if _, err := tx.Exec(`delete from mail_queue where id = ?`, it.id); err != nil {
					return err
				}
				return q.record(tx, false, class, msg)
			}
		}); err != nil {
			return 0, err
		}
		if serr != nil {
			q.log.Warn("邮件投递失败", "error", serr) // 不含收件人与正文
		}
	}
	return len(due), nil
}

// Run 持续处理队列，直到 ctx 结束。
func (q *Queue) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-q.kick:
		}
		if _, err := q.Flush(ctx); err != nil && ctx.Err() == nil {
			q.log.Warn("处理邮件队列失败", "error", err)
		}
	}
}

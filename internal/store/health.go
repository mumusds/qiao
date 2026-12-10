package store

import (
	"errors"
	"sync"
	"syscall"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// 存储故障的归类与健康记录（T12、GW-06“存储健康”；M2-B 第 3 批）。
//
// 磁盘写满、文件系统只读、读写出错与数据本身的错误（约束冲突、找不到）是两回事：
// 前者要告诉运维“存储坏了”，不能变成“凭据无效”“内部错误”这类误导。

// ErrStorage：存储写不进或读不出（磁盘已满、只读、读写出错）。用 errors.Is 判断，或用 IsStorage。
var ErrStorage = errors.New("存储故障（磁盘已满、只读或读写出错）")

// IsStorage 报告 err 是否属于存储故障：已归类的，或者 SQLite 与系统调用给出的这几类错误。
// 在事务函数里拿到的原始错误也能直接判断。
func IsStorage(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrStorage) {
		return true
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_READONLY, sqlite3.SQLITE_CANTOPEN:
			return true
		}
	}
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EIO)
}

type storageError struct{ err error }

func (e *storageError) Error() string   { return "存储故障：" + e.err.Error() }
func (e *storageError) Unwrap() []error { return []error{ErrStorage, e.err} }

// classify 把存储故障包成 ErrStorage（原错误仍可用 errors.Is/As 取到），其余原样返回。
func classify(err error) error {
	if err == nil || errors.Is(err, ErrStorage) || !IsStorage(err) {
		return err
	}
	return &storageError{err}
}

// Health 是本库写入的健康：Err 为空表示正常；否则从 Since 起有写不进的写入，Err 为最近一次的原因。
// 恢复的判定见 HealthSettle。
type Health struct {
	Err   string
	Since time.Time
}

// HealthSettle：最近一次写不进之后满这么久、又有一次写入成功，才算恢复。磁盘将满时大的写入（审计上传、状态推送）
// 写不进而小的照样写得进，只看最近一次写入会在“故障”与“正常”之间来回跳，日志与总览横幅都会漏报。
// 只影响显示与日志，不参与任何放行判定。
const HealthSettle = time.Minute

type health struct {
	mu   sync.Mutex
	cur  *Health
	last time.Time        // 最近一次写不进的时刻
	now  func() time.Time // 测试可替换
}

// note 按一次写事务的结果更新健康记录：存储故障记下（保留最早的起始时刻）；成功且距最近一次故障已满 HealthSettle
// 则清除；其他错误不改变它。
func (h *health) note(err error) {
	if err != nil && !IsStorage(err) {
		return
	}
	now := time.Now
	if h.now != nil {
		now = h.now
	}
	t := now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		if h.cur != nil && t.Sub(h.last) >= HealthSettle {
			h.cur = nil
		}
		return
	}
	since := t
	if h.cur != nil {
		since = h.cur.Since
	}
	h.cur, h.last = &Health{Err: err.Error(), Since: since}, t
}

// Health 返回本库写入的健康（GW-06“存储健康”）。还没写过时视为正常。
func (db *DB) Health() Health {
	db.health.mu.Lock()
	defer db.health.mu.Unlock()
	if p := db.health.cur; p != nil {
		return *p
	}
	return Health{}
}

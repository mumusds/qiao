package auth

import (
	"time"

	"github.com/mumusds/qiao/internal/ratelimit"
)

// Limit 是“窗口内最多 N 次”。
type Limit = ratelimit.Limit

// limiter 包一层共用的限速器（WEB-02：跨挑战按账号、来源和全局配额限速）。
// 计数在内存里，进程重启后清零；单个挑战的失败次数另存于库中，不受影响。
type limiter struct{ l *ratelimit.Limiter }

func newLimiter() *limiter { return &limiter{ratelimit.New()} }

func (l *limiter) allow(key string, lim Limit, now time.Time) bool { return l.l.Allow(key, lim, now) }
func (l *limiter) peek(key string, lim Limit, now time.Time) bool  { return l.l.Peek(key, lim, now) }

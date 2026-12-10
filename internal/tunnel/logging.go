package tunnel

import (
	"context"
	"log/slog"

	"github.com/mumusds/qiao/third_party/nebula/logging"
)

// upstreamLogLevel 是交给上游的日志级别，写进配置的 logging.level，也由 upstreamLogger 实际执行：
// nebula.Main 不替调用方应用配置里的级别（logging.ApplyConfig 要调用方自己调），守护进程的日志器又是 Info 级。
// 上游在 Info 级会记下每次握手的对端真实地址与设备、漫游的新旧地址、谁经中继连谁、隧道何时断开，
// 等于一份不受本机连接记录上限约束、网关上还按设备累积的连接记录（勘误 D1、D2，GW-02 的空闲遗忘）。
// 警告及以上（握手失败、证书不符、发送出错等）照常记，用于排障。
const upstreamLogLevel = "warning"

// upstreamLogger 包一层：低于 upstreamLogLevel 的记录不交给守护进程的日志器。
func upstreamLogger(l *slog.Logger) *slog.Logger {
	lvl, err := logging.ParseLevel(upstreamLogLevel)
	if err != nil {
		panic(err) // 常量，测试覆盖
	}
	return slog.New(minLevel{h: l.Handler(), min: lvl})
}

type minLevel struct {
	h   slog.Handler
	min slog.Level
}

func (m minLevel) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= m.min && m.h.Enabled(ctx, l)
}

func (m minLevel) Handle(ctx context.Context, r slog.Record) error {
	if r.Level < m.min {
		return nil
	}
	return m.h.Handle(ctx, r)
}

func (m minLevel) WithAttrs(a []slog.Attr) slog.Handler {
	return minLevel{h: m.h.WithAttrs(a), min: m.min}
}

func (m minLevel) WithGroup(n string) slog.Handler { return minLevel{h: m.h.WithGroup(n), min: m.min} }

// Package metrics 是 qiao 写的本地替身，不是上游代码。
//
// 上游数据面在十几个文件里调用 github.com/rcrowley/go-metrics 记计数。qiao 不做统计上报
// （PRIV-01：无外部分析与上报），所以裁剪时去掉了那个依赖，换成这个接口相同的进程内实现：
// 计数只留在内存里，不注册到任何导出器，不产生任何网络行为。
// 上游文件因此只改了一行导入路径。见 ../CHANGES.md。
package metrics

import (
	"sync"
	"sync/atomic"
)

type Counter interface {
	Clear()
	Count() int64
	Dec(int64)
	Inc(int64)
}

type Gauge interface {
	Update(int64)
	Value() int64
}

type Histogram interface {
	Update(int64)
	Count() int64
}

type Sample interface{}

type Registry interface{}

// DefaultRegistry 仅为保持调用处的写法；本实现只有一张进程内的表。
var DefaultRegistry Registry = struct{}{}

type counter struct{ n atomic.Int64 }

func (c *counter) Clear()       { c.n.Store(0) }
func (c *counter) Count() int64 { return c.n.Load() }
func (c *counter) Dec(i int64)  { c.n.Add(-i) }
func (c *counter) Inc(i int64)  { c.n.Add(i) }

// NilCounter 是什么也不记的计数器。
type NilCounter struct{}

func (NilCounter) Clear()       {}
func (NilCounter) Count() int64 { return 0 }
func (NilCounter) Dec(int64)    {}
func (NilCounter) Inc(int64)    {}

type gauge struct{ v atomic.Int64 }

func (g *gauge) Update(v int64) { g.v.Store(v) }
func (g *gauge) Value() int64   { return g.v.Load() }

type histogram struct{ n atomic.Int64 }

func (h *histogram) Update(int64) { h.n.Add(1) }
func (h *histogram) Count() int64 { return h.n.Load() }

var (
	mu    sync.Mutex
	table = map[string]any{}
)

func getOrCreate[T any](name string, mk func() T) T {
	mu.Lock()
	defer mu.Unlock()
	if v, ok := table[name]; ok {
		if t, ok := v.(T); ok {
			return t
		}
	}
	t := mk()
	table[name] = t
	return t
}

func NewCounter() Counter { return &counter{} }

func GetOrRegisterCounter(name string, _ Registry) Counter {
	return getOrCreate(name, func() Counter { return &counter{} })
}

func GetOrRegisterGauge(name string, _ Registry) Gauge {
	return getOrCreate(name, func() Gauge { return &gauge{} })
}

func NewExpDecaySample(int, float64) Sample { return struct{}{} }

func GetOrRegisterHistogram(name string, _ Registry, _ Sample) Histogram {
	return getOrCreate(name, func() Histogram { return &histogram{} })
}

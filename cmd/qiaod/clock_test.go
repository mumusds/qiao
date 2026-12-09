package main

import (
	"testing"
	"time"
)

// 墙上时钟相对 CLOCK_BOOTTIME 的跳变超过容差即判为失信；休眠（两者同步前进）与小的微调不算（POL-05、T07）。
func TestClockWatch(t *testing.T) {
	var c clockWatch
	const s = int64(time.Second)
	wall, boot := int64(1_800_000_000)*s, int64(1000)*s
	if _, ok := c.step(wall, boot); !ok {
		t.Fatal("第一次读数不应判定")
	}
	for _, tc := range []struct {
		name       string
		dWall, dBo int64
		ok         bool
	}{
		{"正常走一秒", s, s, true},
		{"NTP 微调 0.5 秒", s + s/2, s, true},
		{"休眠两小时后醒来", 7200 * s, 7200 * s, true},
		{"往回拨一小时", -3600 * s, s, false},
		{"往前拨十分钟", 600 * s, s, false},
		{"刚好在容差上", s + 2*s, s, true},
		{"超出容差一点", s + 2*s + 1, s, false},
	} {
		wall, boot = wall+tc.dWall, boot+tc.dBo
		if _, ok := c.step(wall, boot); ok != tc.ok {
			t.Errorf("%s: ok = %v，预期 %v", tc.name, ok, tc.ok)
		}
	}
	if jump, ok := c.step(wall-3600*s, boot+s); ok || jump != -3601*time.Second {
		t.Errorf("往回拨的量 = %s", jump)
	}
	// 读不到 CLOCK_BOOTTIME 时不判定，也不丢掉上一次的读数。
	if _, ok := c.step(wall+99*s, 0); !ok {
		t.Error("boot 为 0 时不应判定")
	}
	if bootNanos() <= 0 {
		t.Error("读不到 CLOCK_BOOTTIME")
	}
}

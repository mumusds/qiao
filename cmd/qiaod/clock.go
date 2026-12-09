package main

import (
	"time"

	"golang.org/x/sys/unix"
)

// 时钟可信（POL-05“用涵盖休眠时间的本机时钟……校验剩余租期”“时钟不可置信……时先隔离”；T07“时钟失信无法延长授权”）。
//
// 授权、证书与状态证明的截止都按墙上时钟比对。墙上时钟可以被改：往回拨会让已到期的租约重新“有效”。
// 这里用两道检查把它挡住：
//
//  1. 运行中：每秒比较墙上时钟与 CLOCK_BOOTTIME 的增量。两者都计入休眠时间，正常时只差 NTP 微调的量级；
//     相差超过 clockJumpTolerance 就是墙上时钟被拨动了。
//  2. 重启后：本机库里存有墙上时钟的高水位（每分钟更新）。启动时墙上时钟早于它就是被往回拨过。
//
// 判定为跳变后业务全部暂停，直到跳变之后的一次同步取得在当前时钟下有效的状态证明为止：
// 往回拨得多的，新证明的签发时间落在“未来”被拒收，于是一直暂停到时钟改正。

// clockJumpTolerance 是一秒之内墙上时钟与系统经过时间允许的差（dev/10）。
const clockJumpTolerance = 2 * time.Second

// wallHighEvery 是把墙上时钟高水位写进本机库的间隔。
const wallHighEvery = time.Minute

// bootNanos 读 CLOCK_BOOTTIME（含休眠的单调时钟）。读不到返回 0，调用方跳过这一轮比较。
func bootNanos() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0
	}
	return ts.Nano()
}

// clockWatch 记着上一次的两个读数。
type clockWatch struct {
	wall, boot int64
}

// step 喂入此刻的墙上时钟与 CLOCK_BOOTTIME（纳秒），返回墙上时钟相对系统经过时间多走（正）或少走（负）的量，
// 以及它是否在容差内。第一次调用或 boot 为 0 时不判定。
func (c *clockWatch) step(wall, boot int64) (time.Duration, bool) {
	if boot == 0 {
		return 0, true
	}
	if c.boot == 0 {
		c.wall, c.boot = wall, boot
		return 0, true
	}
	jump := time.Duration((wall - c.wall) - (boot - c.boot))
	c.wall, c.boot = wall, boot
	return jump, jump <= clockJumpTolerance && jump >= -clockJumpTolerance
}

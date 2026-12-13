package sync

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/mumusds/qiao/internal/control"
)

// maxWatchPerDevice 是同一台设备同时挂着的状态提示请求的上限。端点只挂一个；留一个余量给上一个请求还没收尾时的重连。
const maxWatchPerDevice = 2

// ErrBusy：挂着的状态提示请求已到上限（control.MaxWatchers）。设备改按同步周期拉取。
var ErrBusy = errors.New("sync: 状态提示请求已到上限，请按同步周期拉取")

// Watch 是设备挂着等新状态的长轮询（GW-03“常规推送加周期拉取”；NFR-03 在线撤销传播）。
// known 是设备已知的状态序号。网关的序号更大就马上答；否则挂到收到更新的一组状态、WatchHold 到时或设备断开为止，
// 答当前序号。应答只是提示，不带任何对象：设备照常经签名同步取得新状态并自己验证，网关借此不能多给设备任何东西。
// 恢复模式中答 0（不提示）：那时网关的状态可能过时，同步也只会得到“恢复中”。
// 被撤销的设备不能挂（deviceAuth 只许它同步）：它照常按同步周期得知自己已被撤销。
func (s *Service) Watch(ctx context.Context, rawAuth []byte, known uint64) (uint64, error) {
	_, who, err := s.deviceAuth(ctx, rawAuth, control.ActionWatch)
	if err != nil {
		return 0, err
	}
	// 每台设备至多挂 maxWatchPerDevice 个：一台设备（或拿到它密钥的人）占不满全部名额、挤掉别的设备的提示。
	s.watchMu.Lock()
	if s.watchers[who.deviceID] >= maxWatchPerDevice {
		s.watchMu.Unlock()
		return 0, ErrBusy
	}
	s.watchers[who.deviceID]++
	s.watchMu.Unlock()
	defer func() {
		s.watchMu.Lock()
		if s.watchers[who.deviceID]--; s.watchers[who.deviceID] <= 0 {
			delete(s.watchers, who.deviceID)
		}
		s.watchMu.Unlock()
	}()
	if s.watching.Add(1) > control.MaxWatchers {
		s.watching.Add(-1)
		return 0, ErrBusy
	}
	defer s.watching.Add(-1)
	wake := s.wakeCh() // 先取通道再读序号：读完之后才到的新状态也会叫醒这里
	cur, err := s.stateSeq(ctx)
	if err != nil || cur > known {
		return cur, err
	}
	t := time.NewTimer(control.WatchHold)
	defer t.Stop()
	select {
	case <-wake:
	case <-t.C:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	return s.stateSeq(ctx)
}

// WakeWatchers 叫醒所有挂着的状态提示请求，各自答当前序号。网关停止服务时调用，免得关停等它们挂满。
func (s *Service) WakeWatchers() { s.wakeWatchers() }

// stateSeq 是网关已存那一组状态的证明序号；还没有时为 0，恢复模式中也答 0。
func (s *Service) stateSeq(ctx context.Context) (uint64, error) {
	if v := s.cur.Load(); v != nil && v.rec.Active {
		return 0, nil
	}
	var seq uint64
	err := s.db.View(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `select sequence from state_bundle where id = 1`).Scan(&seq)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

// wakeCh 取当前的叫醒通道（第一次用时建）。
func (s *Service) wakeCh() chan struct{} {
	for {
		if p := s.wake.Load(); p != nil {
			return *p
		}
		ch := make(chan struct{})
		if s.wake.CompareAndSwap(nil, &ch) {
			return ch
		}
	}
}

// wakeWatchers 换上新的叫醒通道并关掉旧的：此前挂着的请求全部醒来，此后来的挂在新通道上。
func (s *Service) wakeWatchers() {
	ch := make(chan struct{})
	if old := s.wake.Swap(&ch); old != nil {
		close(*old)
	}
}

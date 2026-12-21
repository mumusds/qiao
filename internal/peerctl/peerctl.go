// Package peerctl 是两台端点之间经隧道交换签名对象（访问申请、决定、生效回执）的小协议（POL-02、POL-04）。
//
// 传输只负责把字节送到：它不认证、不授权。每份对象都由发送设备的授权密钥签名，
// 接收方（internal/grants）逐份验签并核对签名者与隧道认定的对端一致。连接本身跑在隧道里，
// 由调用方用绑定到隧道接口的套接字建立（internal/hostnet）。
//
// 一次连接一问一答：
//
//	请求：kind(1) | len(4, 大端) | 对象原文
//	应答：status(1) | kind(1) | len(4, 大端) | 对方对同一申请的最新通知（可为空）
package peerctl

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// DefaultPort 是保留给对端控制消息的 TCP 端口（组网地址上）。业务规则不能使用它。
	DefaultPort = 4243
	// MaxObject 是单份对象的上限。签名对象都很小；超过即拒绝。
	MaxObject = 64 << 10
	// IOTimeout 是一次问答的总时限。
	IOTimeout = 5 * time.Second
	// MaxConcurrent 是同时处理的连接数上限；超过的连接直接关闭，对方稍后重送。
	MaxConcurrent = 16
	// MaxPerPeer 是同一个对端地址同时处理的连接数上限。没有它，一台成员（默认的通配规则下全网每台都连得到这个端口）
	// 占满 MaxConcurrent，别的对端的申请、拒绝与撤回通知就都进不来。
	MaxPerPeer = 2
	// PeerBurst、PeerRefill：同一个对端地址的连接按令牌桶限频，攒满 PeerBurst 个，每 PeerRefill 补一个。
	// 正常往来远低于此（重连后的整批重送也就几十份）；超过的连接直接关闭，对方稍后重送。
	PeerBurst  = 64
	PeerRefill = 500 * time.Millisecond
)

// 应答状态。
const (
	StatusOK     = 0 // 已接受（或已是最新，无需再送）
	StatusRetry  = 1 // 暂时处理不了（例如本机还没同步到对方的身份），请稍后重送
	StatusReject = 2 // 对象无效或已过时：不要重送
)

var ErrTooLarge = errors.New("peerctl: 对象超过上限")

// Handler 处理一份收到的对象。from 是连接的对端组网地址。
type Handler func(ctx context.Context, from netip.Addr, kind int, raw []byte) (status int, reply []byte, replyKind int)

// Serve 接受连接直到 ctx 结束或监听器关闭。
func Serve(ctx context.Context, ln net.Listener, h Handler) error {
	sem := make(chan struct{}, MaxConcurrent)
	lim := &peerLimiter{peers: map[netip.Addr]*peerState{}}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// 临时性的失败（例如 fd 用尽）：歇一下再接，不能就此不再收对端的申请、拒绝与撤回通知。
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		ap, perr := netip.ParseAddrPort(c.RemoteAddr().String())
		if perr != nil || !lim.enter(ap.Addr().Unmap(), time.Now()) {
			c.Close()
			continue
		}
		from := ap.Addr().Unmap()
		select {
		case sem <- struct{}{}:
		default:
			lim.leave(from)
			c.Close()
			continue
		}
		go func() {
			defer func() { <-sem; lim.leave(from); c.Close() }()
			serveConn(ctx, c, h)
		}()
	}
}

func serveConn(ctx context.Context, c net.Conn, h Handler) {
	c.SetDeadline(time.Now().Add(IOTimeout))
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return
	}
	kind, raw, err := readFrame(c)
	if err != nil {
		return
	}
	status, reply, replyKind := h(ctx, ap.Addr().Unmap(), kind, raw)
	if len(reply) > MaxObject {
		reply, replyKind = nil, 0
	}
	c.SetDeadline(time.Now().Add(IOTimeout))
	out := make([]byte, 0, 6+len(reply))
	out = append(out, byte(status), byte(replyKind))
	out = binary.BigEndian.AppendUint32(out, uint32(len(reply)))
	c.Write(append(out, reply...))
}

func readFrame(r io.Reader) (kind int, raw []byte, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n == 0 || n > MaxObject {
		return 0, nil, ErrTooLarge
	}
	raw = make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return 0, nil, err
	}
	return int(hdr[0]), raw, nil
}

// Send 在一条已建立的连接上送出一份对象并读回应答，然后关闭连接。
func Send(c net.Conn, kind int, raw []byte) (status int, reply []byte, replyKind int, err error) {
	defer c.Close()
	if len(raw) == 0 || len(raw) > MaxObject || kind < 0 || kind > 255 {
		return 0, nil, 0, ErrTooLarge
	}
	c.SetDeadline(time.Now().Add(IOTimeout))
	out := make([]byte, 0, 5+len(raw))
	out = append(out, byte(kind))
	out = binary.BigEndian.AppendUint32(out, uint32(len(raw)))
	if _, err := c.Write(append(out, raw...)); err != nil {
		return 0, nil, 0, err
	}
	var hdr [6]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return 0, nil, 0, err
	}
	n := binary.BigEndian.Uint32(hdr[2:])
	if n > MaxObject {
		return 0, nil, 0, ErrTooLarge
	}
	if hdr[0] > StatusReject {
		return 0, nil, 0, fmt.Errorf("peerctl: 未知的应答状态 %d", hdr[0])
	}
	if n > 0 {
		reply = make([]byte, n)
		if _, err := io.ReadFull(c, reply); err != nil {
			return 0, nil, 0, err
		}
	}
	return int(hdr[0]), reply, int(hdr[1]), nil
}

// peerLimiter 按对端地址限并发与频率。
type peerLimiter struct {
	mu    sync.Mutex
	peers map[netip.Addr]*peerState
}

type peerState struct {
	inflight int
	tokens   float64
	at       time.Time
}

// enter 报告这个对端此刻能不能再进一条连接；能进则占一个并发名额、用掉一个令牌。
func (l *peerLimiter) enter(from netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.peers[from]
	if p == nil {
		if len(l.peers) >= 4096 { // 地址表不无限长：清掉没有在途连接、令牌已攒满的
			for a, q := range l.peers {
				if q.inflight == 0 && now.Sub(q.at) >= PeerBurst*PeerRefill {
					delete(l.peers, a)
				}
			}
		}
		p = &peerState{tokens: PeerBurst, at: now}
		l.peers[from] = p
	}
	if d := now.Sub(p.at); d > 0 {
		p.tokens = min(PeerBurst, p.tokens+float64(d)/float64(PeerRefill))
		p.at = now
	}
	if p.inflight >= MaxPerPeer || p.tokens < 1 {
		return false
	}
	p.inflight++
	p.tokens--
	return true
}

func (l *peerLimiter) leave(from netip.Addr) {
	l.mu.Lock()
	if p := l.peers[from]; p != nil && p.inflight > 0 {
		p.inflight--
	}
	l.mu.Unlock()
}

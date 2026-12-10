//go:build linux

// delayq 是实验网用的固定时延工具：从 NFQUEUE 取包，每个包按到达时刻推迟固定时长后放行。
// 容器内核没有 netem（只有 tbf、htb、pfifo、ingress 等），实验网要 50 毫秒 RTT（NFR-04）时用它代替。
//
// 只用原始 netlink（golang.org/x/sys/unix），不加依赖。只取包的元数据，不读、不改包的内容；
// 时延固定，包按到达顺序放行，不乱序。队列满时内核丢包，丢包数见 /proc/net/netfilter/nfnetlink_queue 第 6 列。
// 进程退出后队列里的包被内核丢弃，规则若没带 --queue-bypass，之后的包也全被丢弃：实验网应先删规则再停它。
//
// 仅供 test/integration 使用，不进发行包。
//
// 只在收包一侧（PREROUTING）推迟。在发包一侧推迟本机发出的包，包在队列里仍算发送套接字的，
// TCP 的小队列限制（TSQ）只许两三个包在下层排队，单条 TCP 被压到几 Mbit/s；包进了另一个命名空间就与发送方脱钩，
// 不受这个限制。ping 用网卡收包时打的时间戳算 RTT，看不到 PREROUTING 里的推迟，要在用户态量。
//
// 用法: delayq --queue 0 --delay 25ms [--max 100000]
//
// 例如 A 与 B 之间 RTT 加 50 毫秒：A 收的全部推迟 25 毫秒，B 收的来自 A 的推迟 25 毫秒（每个命名空间一个进程）：
//
//	ip netns exec qiao-a delayq --queue 0 --delay 25ms &
//	ip netns exec qiao-a iptables-nft -t mangle -A PREROUTING -i eth0 -j NFQUEUE --queue-num 0
//	ip netns exec qiao-b delayq --queue 0 --delay 25ms &
//	ip netns exec qiao-b iptables-nft -t mangle -A PREROUTING -i eth0 -s 192.0.2.10 -j NFQUEUE --queue-num 0
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// nfnetlink_queue 的常量（linux/netfilter/nfnetlink_queue.h、nfnetlink.h）。
const (
	subsysQueue = 3 // NFNL_SUBSYS_QUEUE

	msgPacket       = subsysQueue<<8 | 0 // NFQNL_MSG_PACKET
	msgConfig       = subsysQueue<<8 | 2 // NFQNL_MSG_CONFIG
	msgVerdictBatch = subsysQueue<<8 | 3 // NFQNL_MSG_VERDICT_BATCH

	attrPacketHdr  = 1 // NFQA_PACKET_HDR
	attrVerdictHdr = 2 // NFQA_VERDICT_HDR

	cfgCmd      = 1 // NFQA_CFG_CMD
	cfgParams   = 2 // NFQA_CFG_PARAMS
	cfgQueueMax = 3 // NFQA_CFG_QUEUE_MAXLEN
	cfgMask     = 4 // NFQA_CFG_MASK
	cfgFlags    = 5 // NFQA_CFG_FLAGS

	cmdBind  = 1 // NFQNL_CFG_CMD_BIND
	copyMeta = 1 // NFQNL_COPY_META：只要元数据
	flagGSO  = 4 // NFQA_CFG_F_GSO：大包整个排队，不先在内核里切开

	nfAccept = 1 // NF_ACCEPT

	nlaTypeMask = 0x3fff // 去掉 NLA_F_NESTED 与 NLA_F_NET_BYTEORDER
)

type item struct {
	id  uint32
	due time.Time
}

func main() {
	queue := flag.Uint("queue", 0, "NFQUEUE 队列号")
	delay := flag.Duration("delay", 25*time.Millisecond, "每个包推迟的时长")
	limit := flag.Uint("max", 100000, "内核里排队的包数上限，超出由内核丢弃")
	flag.Parse()
	if *queue > 65535 || *delay < 0 || *limit == 0 {
		fmt.Fprintln(os.Stderr, "delayq: 参数越界")
		os.Exit(2)
	}
	q, err := open(uint16(*queue), uint32(*limit))
	if err != nil {
		fmt.Fprintln(os.Stderr, "delayq:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "delayq: 队列 %d，推迟 %v\n", *queue, *delay)

	ch := make(chan item, *limit)
	go q.release(ch)
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		os.Exit(0)
	}()
	if err := q.receive(ch, *delay); err != nil {
		fmt.Fprintln(os.Stderr, "delayq:", err)
		os.Exit(1)
	}
}

type nfq struct {
	fd    int
	queue uint16
	seq   uint32
}

func open(queue uint16, limit uint32) (*nfq, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// 接收缓冲开大；通知丢了也不报 ENOBUFS：没收到通知的包留在内核队列里，由后面一次批量放行带走。
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 32<<20)
	_ = unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_NO_ENOBUFS, 1)
	q := &nfq{fd: fd, queue: queue}

	bind := make([]byte, 4)
	bind[0] = cmdBind
	if err := q.request(msgConfig, attr(cfgCmd, bind)); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("绑定队列 %d：%w", queue, err)
	}
	params := make([]byte, 5) // copy_range（大端 32 位）、copy_mode
	params[4] = copyMeta
	be := func(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
	cfg := append(attr(cfgParams, params), attr(cfgQueueMax, be(limit))...)
	cfg = append(cfg, attr(cfgMask, be(flagGSO))...)
	cfg = append(cfg, attr(cfgFlags, be(flagGSO))...)
	if err := q.request(msgConfig, cfg); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("设置队列 %d：%w", queue, err)
	}
	return q, nil
}

// attr 编出一个 netlink 属性，补齐到 4 字节。
func attr(typ uint16, val []byte) []byte {
	n := 4 + len(val)
	b := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(b[0:], uint16(n))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], val)
	return b
}

// message 编出一条 nfnetlink 消息：nlmsghdr + nfgenmsg（AF_UNSPEC、版本 0、队列号）+ 属性。
func (q *nfq) message(typ, flags uint16, attrs []byte) []byte {
	q.seq++
	b := make([]byte, unix.NLMSG_HDRLEN+4+len(attrs))
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], flags)
	binary.NativeEndian.PutUint32(b[8:], q.seq)
	b[16] = unix.AF_UNSPEC
	binary.BigEndian.PutUint16(b[18:], q.queue)
	copy(b[20:], attrs)
	return b
}

// request 发一条要确认的配置消息，等内核的确认。只在开始收包之前用。
func (q *nfq) request(typ uint16, attrs []byte) error {
	m := q.message(typ, unix.NLM_F_REQUEST|unix.NLM_F_ACK, attrs)
	seq := q.seq
	if err := unix.Sendto(q.fd, m, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	for {
		n, _, err := unix.Recvfrom(q.fd, buf, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Type != unix.NLMSG_ERROR || m.Header.Seq != seq || len(m.Data) < 4 {
				continue
			}
			if e := int32(binary.NativeEndian.Uint32(m.Data)); e != 0 {
				return syscall.Errno(-e)
			}
			return nil
		}
	}
}

// receive 收内核送来的包通知，记下到达时刻排进 ch。
func (q *nfq) receive(ch chan<- item, delay time.Duration) error {
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(q.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ENOBUFS) {
				continue
			}
			return err
		}
		now := time.Now()
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Type != msgPacket || len(m.Data) < 4 {
				continue
			}
			if id, ok := packetID(m.Data[4:]); ok {
				ch <- item{id: id, due: now.Add(delay)}
			}
		}
	}
}

// packetID 从属性里取 NFQA_PACKET_HDR 的包编号（大端）。
func packetID(b []byte) (uint32, bool) {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b[0:]))
		t := binary.NativeEndian.Uint16(b[2:]) & nlaTypeMask
		if l < 4 || l > len(b) {
			return 0, false
		}
		if t == attrPacketHdr && l >= 8 {
			return binary.BigEndian.Uint32(b[4:]), true
		}
		b = b[min((l+3)&^3, len(b)):]
	}
	return 0, false
}

// release 等每个包到期后放行。到期的包按编号批量放行（内核放行编号不大于它的全部排队包）；
// 时延固定，编号随到达递增，所以批量放行不会提前放出没到期的包。
func (q *nfq) release(ch <-chan item) {
	var next *item
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:], nfAccept)
	for {
		it := next
		next = nil
		if it == nil {
			v := <-ch
			it = &v
		}
		if d := time.Until(it.due); d > 0 {
			time.Sleep(d)
		}
		last := it.id
	drain:
		for {
			select {
			case v := <-ch:
				if time.Now().Before(v.due) {
					next = &v
					break drain
				}
				last = v.id
			default:
				break drain
			}
		}
		binary.BigEndian.PutUint32(hdr[4:], last)
		m := q.message(msgVerdictBatch, unix.NLM_F_REQUEST, attr(attrVerdictHdr, hdr))
		if err := unix.Sendto(q.fd, m, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			fmt.Fprintln(os.Stderr, "delayq: 放行失败：", err)
		}
	}
}

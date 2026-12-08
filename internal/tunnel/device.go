package tunnel

import (
	"io"
	"net/netip"
	"sync"

	"github.com/mumusds/qiao/third_party/nebula/overlay"
	"github.com/mumusds/qiao/third_party/nebula/overlay/tio"
	"github.com/mumusds/qiao/third_party/nebula/routing"
)

// gatedDevice 把一个已经由 internal/hostnet 创建并配置好的隧道接口交给上游使用。
//
// 上游自带的设备实现会自己改接口地址、MTU 和路由，而且不能附着到已有接口；
// 这里只做读写，接口的一切配置仍只在 hostnet 里发生。每个包都要过闸门。
type gatedDevice struct {
	name     string
	networks []netip.Prefix
	file     io.ReadWriteCloser
	gate     *gate
	buf      []byte
	pkt      [1]tio.Packet
	once     sync.Once
}

var _ overlay.Device = (*gatedDevice)(nil)

func (d *gatedDevice) Activate() error          { return nil }
func (d *gatedDevice) Networks() []netip.Prefix { return d.networks }
func (d *gatedDevice) Name() string             { return d.name }
func (d *gatedDevice) RoutesFor(ip netip.Addr) routing.Gateways {
	return routing.Gateways{routing.NewGateway(ip, 1)}
}

// Queues 只给一条队列：设备自己就是队列。
func (d *gatedDevice) Queues(int) ([]tio.Queue, error) { return []tio.Queue{d}, nil }

// Read 返回下一个通过闸门的出站包。被拦下的包在这里消失。只允许一个读者。
func (d *gatedDevice) Read() ([]tio.Packet, error) {
	for {
		n, err := d.file.Read(d.buf)
		if err != nil {
			return nil, err
		}
		if !d.gate.allowOut(d.buf[:n]) {
			continue
		}
		d.pkt[0] = tio.Packet{Bytes: d.buf[:n]}
		return d.pkt[:], nil
	}
}

// Write 把上游解密后的包交给本机。没过闸门的包报告为已写出并丢弃。
func (d *gatedDevice) Write(p []byte) (int, error) {
	if !d.gate.allowIn(p) {
		return len(p), nil
	}
	return d.file.Write(p)
}

func (d *gatedDevice) Close() error {
	var err error
	d.once.Do(func() { err = d.file.Close() })
	return err
}

// nullDevice 是网关用的设备：网关只转发密文，不产生也不接收任何组网明文，所以没有接口。
// 读永远等待到关闭；写一律丢弃。
type nullDevice struct {
	networks []netip.Prefix
	done     chan struct{}
	once     sync.Once
}

var _ overlay.Device = (*nullDevice)(nil)

func newNullDevice(networks []netip.Prefix) *nullDevice {
	return &nullDevice{networks: networks, done: make(chan struct{})}
}

func (d *nullDevice) Activate() error          { return nil }
func (d *nullDevice) Networks() []netip.Prefix { return d.networks }
func (d *nullDevice) Name() string             { return "none" }
func (d *nullDevice) RoutesFor(ip netip.Addr) routing.Gateways {
	return routing.Gateways{routing.NewGateway(ip, 1)}
}
func (d *nullDevice) Queues(int) ([]tio.Queue, error) { return []tio.Queue{d}, nil }
func (d *nullDevice) Read() ([]tio.Packet, error) {
	<-d.done
	return nil, io.ErrClosedPipe
}
func (d *nullDevice) Write(p []byte) (int, error) { return len(p), nil }
func (d *nullDevice) Close() error {
	d.once.Do(func() { close(d.done) })
	return nil
}

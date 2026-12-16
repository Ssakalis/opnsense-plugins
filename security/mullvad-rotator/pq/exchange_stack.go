// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// memoryNet is an IPv4-only TUN with no host routes or file descriptors.
// Read directly from gVisor's close-safe packet queue. The upstream netstack
// adapter's separate WriteNotify channel can be closed while TCP still
// delivers a final reset on a different goroutine.
type memoryNet struct {
	s      *stack.Stack
	link   *channel.Endpoint
	events chan tun.Event
}

func newMemoryNet(ips []netip.Addr, mtu int) (*memoryNet, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	n := &memoryNet{s: s, link: channel.New(1024, uint32(mtu), ""), events: make(chan tun.Event)}
	if s.CreateNIC(1, n.link) != nil {
		n.Close()
		return nil, errExchange
	}
	for _, ip := range ips {
		a := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4(ip.As4()).WithPrefix()}
		if s.AddProtocolAddress(1, a, stack.AddressProperties{}) != nil {
			n.Close()
			return nil, errExchange
		}
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	return n, nil
}

func (n *memoryNet) MTU() (int, error)        { return int(n.link.MTU()), nil }
func (n *memoryNet) Name() (string, error)    { return "mvr", nil }
func (n *memoryNet) File() *os.File           { return nil }
func (n *memoryNet) Events() <-chan tun.Event { return n.events }
func (n *memoryNet) BatchSize() int           { return 1 }

func (n *memoryNet) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	p := n.link.ReadContext(context.Background())
	if p == nil {
		return 0, os.ErrClosed
	}
	defer p.DecRef()
	out := bufs[0][offset:]
	if p.Size() > len(out) {
		return 0, io.ErrShortBuffer
	}
	written := 0
	for _, v := range p.AsSlices() {
		written += copy(out[written:], v)
	}
	sizes[0] = written
	return 1, nil
}

func (n *memoryNet) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b[offset:])})
		n.link.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
	}
	return len(bufs), nil
}

func (n *memoryNet) Close() error {
	n.link.Close()
	n.s.Destroy()
	close(n.events)
	return nil
}

func fullAddress(addr netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(addr.Addr().As4()), Port: addr.Port()}
}

func (n *memoryNet) dialUDP(addr netip.AddrPort) (net.Conn, error) {
	dst := fullAddress(addr)
	return gonet.DialUDP(n.s, nil, &dst, ipv4.ProtocolNumber)
}

func (n *memoryNet) dialAPI(ctx context.Context, _ string) (net.Conn, error) {
	return gonet.DialContextTCP(ctx, n.s, fullAddress(configService), ipv4.ProtocolNumber)
}

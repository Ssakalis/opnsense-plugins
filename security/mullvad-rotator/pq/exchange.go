// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/Ssakalis/opnsense-plugins/security/mullvad-rotator/pq/internal/hqc"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type Relay struct {
	Addr netip.AddrPort
	Key  wgtypes.Key
}

var (
	configService = netip.MustParseAddrPort("10.64.0.1:1337")
	errExchange   = errors.New("Mullvad ephemeral peer negotiation failed")
)

// exchange receives the registered WireGuard private key. The only traffic in
// the temporary, ordinary tunnels is to the relay's own configuration service.
// In multihop, the exit's ordinary tunnel runs inside the upgraded entry. The
// kernel gets the exit PSK only once both negotiations have succeeded.
func exchange(ctx context.Context, source netip.Addr, original wgtypes.Key, entry, exit Relay) (wgtypes.Key, wgtypes.Key, net.Conn, error) {
	var zero wgtypes.Key
	if ctx.Err() != nil || !source.Is4() || source == configService.Addr() ||
		original == zero || entry.Key == zero || exit.Key == zero ||
		!entry.Addr.IsValid() || !exit.Addr.IsValid() ||
		(entry != exit && (!exit.Addr.Addr().Is4() || entry.Key == exit.Key || entry.Addr.Addr() == exit.Addr.Addr())) {
		return zero, zero, nil, errExchange
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	fresh, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return zero, zero, nil, errExchange
	}
	first, err := negotiate(ctx, source, original, fresh.PublicKey(), entry, nil)
	if err != nil || ctx.Err() != nil {
		return zero, zero, nil, errExchange
	}
	if entry == exit {
		return fresh, first, nil, nil
	}

	dev, inner, err := tunnel(source, fresh, first, entry, exit.Addr.Addr(), nil)
	if err != nil {
		return zero, zero, nil, errExchange
	}
	last, err := negotiate(ctx, source, original, fresh.PublicKey(), exit, inner)
	if err != nil || ctx.Err() != nil || first == last {
		stopTunnel(dev)
		return zero, zero, nil, errExchange
	}
	path, err := inner.dialUDP(exit.Addr)
	if err != nil {
		stopTunnel(dev)
		return zero, zero, nil, errExchange
	}
	return fresh, last, &entryPath{Conn: path, dev: dev}, nil
}

type entryPath struct {
	net.Conn
	dev  *device.Device
	once sync.Once
}

func (p *entryPath) Close() error {
	var err error
	p.once.Do(func() {
		err = p.Conn.Close()
		stopTunnel(p.dev)
	})
	return err
}

func negotiate(ctx context.Context, source netip.Addr, original, freshPublic wgtypes.Key, relay Relay, via *memoryNet) (wgtypes.Key, error) {
	dev, stack, err := tunnel(source, original, wgtypes.Key{}, relay, configService.Addr(), via)
	if err != nil {
		return wgtypes.Key{}, errExchange
	}
	defer stopTunnel(dev)
	// The relay is authenticated by WireGuard. No host routing, DNS, HTTP
	// proxy, TLS termination, or host TCP socket participates in this RPC.
	client, err := grpc.NewClient("passthrough:///"+configService.String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithNoProxy(), grpc.WithDisableRetry(),
		grpc.WithContextDialer(stack.dialAPI),
	)
	if err != nil {
		return wgtypes.Key{}, errExchange
	}
	defer client.Close()
	return registerPeer(ctx, client, original.PublicKey(), freshPublic)
}

const hybridSuite = "ML-KEM-1024 + HQC-256"

// Match Mullvad's RegisterPeerV1 ordering and combiner for each relay.
// https://github.com/mullvad/mullvadvpn-app/tree/main/talpid-tunnel-config-client
// No retry with a reduced offer, even when a relay returns only one ciphertext.
func registerPeer(ctx context.Context, client grpc.ClientConnInterface, parent, fresh wgtypes.Key) (wgtypes.Key, error) {
	var zero wgtypes.Key
	k, err := mlkem.GenerateKey1024()
	if err != nil {
		return zero, errExchange
	}
	public, private, err := hqc.GenerateKey()
	if err != nil {
		return zero, errExchange
	}
	defer clear(private[:])
	offer := &registration{
		Device: parent[:], Session: fresh[:],
		Quantum: &kemOffer{Keys: []*kemKey{
			{Algorithm: "ML-KEM-1024", Public: k.EncapsulationKey().Bytes()},
			{Algorithm: "HQC-256", Public: public},
		}},
	}
	var reply registrationReply
	if err := client.Invoke(ctx, registerMethod, offer, &reply, grpc.MaxCallRecvMsgSize(16*1024)); err != nil || reply.Quantum == nil {
		return zero, errExchange
	}
	cts := reply.Quantum.Ciphertexts
	if len(cts) != 2 || len(cts[0]) != mlkem.CiphertextSize1024 || len(cts[1]) != hqc.CiphertextSize {
		return zero, errExchange
	}
	secret, err := k.Decapsulate(cts[0])
	if err != nil {
		return zero, errExchange
	}
	defer clear(secret)
	hqcSecret, err := private.Decapsulate(cts[1])
	if err != nil {
		return zero, errExchange
	}
	defer clear(hqcSecret)
	// HQC produces 64 bytes. RegisterPeerV1 hashes that result to 32 bytes
	// before mixing it with the 32-byte ML-KEM secret.
	psk := wgtypes.Key(sha256.Sum256(hqcSecret))
	for i := range psk {
		psk[i] ^= secret[i]
	}
	if psk == zero {
		return zero, errExchange
	}
	return psk, nil
}

// tunnel creates an isolated in-memory network with exactly one routable
// destination, either the configuration service or the exit's UDP endpoint.
func tunnel(source netip.Addr, private, psk wgtypes.Key, relay Relay, allowed netip.Addr, via *memoryNet) (*device.Device, *memoryNet, error) {
	mtu := 1420
	if via != nil {
		mtu = 1280
	}
	stack, err := newMemoryNet([]netip.Addr{source}, mtu)
	if err != nil {
		return nil, nil, errExchange
	}
	bind := &relayBind{relay: relay.Addr, via: via}
	dev := device.NewDevice(stack, bind, device.NewLogger(device.LogLevelSilent, ""))
	cfg := fmt.Sprintf("private_key=%x\npublic_key=%x\npreshared_key=%x\nendpoint=%s\nallowed_ip=%s/32\n",
		private[:], relay.Key[:], psk[:], relay.Addr, allowed)
	if dev.IpcSet(cfg) != nil || dev.Up() != nil {
		stopTunnel(dev)
		return nil, nil, errExchange
	}
	return dev, stack, nil
}

// Drain the WireGuard receive loops before destroying the in-memory stack.
func stopTunnel(dev *device.Device) {
	dev.Down()
	dev.Close()
}

// relayBind adapts a connected UDP socket to WireGuard's packet interface.
// The inner socket lives only in the entry network. Neither socket can roam
// to destinations other than the authenticated relay selected for this hop.
type relayBind struct {
	relay  netip.AddrPort
	via    *memoryNet
	socket net.Conn
}

func (b *relayBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.socket != nil || port != 0 {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	var c net.Conn
	var err error
	if b.via != nil {
		c, err = b.via.dialUDP(b.relay)
	} else {
		c, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(b.relay))
	}
	if err != nil {
		return nil, 0, err
	}
	b.socket = c
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := c.Read(packets[0])
		// A connected host UDP socket can report an ICMP error for an
		// earlier datagram. Keep receiving after a transient WAN outage.
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
			errors.Is(err, syscall.ENETUNREACH) {
			return 0, nil
		}
		if err != nil {
			return 0, net.ErrClosed
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: b.relay}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *relayBind) Close() error {
	if b.socket == nil {
		return nil
	}
	return b.socket.Close()
}

func (b *relayBind) BatchSize() int       { return 1 }
func (b *relayBind) SetMark(uint32) error { return nil }

func (b *relayBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if s != b.relay.String() {
		return nil, conn.ErrWrongEndpointType
	}
	return &conn.StdNetEndpoint{AddrPort: b.relay}, nil
}

func (b *relayBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if dst, ok := ep.(*conn.StdNetEndpoint); !ok || dst.AddrPort != b.relay {
		return conn.ErrWrongEndpointType
	}
	for _, packet := range bufs {
		if _, err := b.socket.Write(packet); err != nil {
			return err
		}
	}
	return nil
}

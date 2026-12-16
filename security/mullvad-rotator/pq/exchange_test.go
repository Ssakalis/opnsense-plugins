// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Ssakalis/opnsense-plugins/security/mullvad-rotator/pq/internal/hqc"
	pb "github.com/mullvad/rsw-proto/ephemeralpeer"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

var (
	testSource = netip.MustParseAddr("10.64.99.17")
	testExit   = netip.MustParseAddrPort("192.0.2.7:51820")
)

func randomTestKey(t *testing.T) wgtypes.Key {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// A minimal relay with its own userspace WireGuard and registration service.
// The entry only listens on loopback. The exit only exists inside that entry.
type mockRelay struct {
	pb.UnimplementedEphemeralPeerServer
	Relay
	parent     wgtypes.Key
	stack      *memoryNet
	dev        *device.Device
	packets    net.PacketConn
	opened     bool
	malformed  bool
	mu         sync.Mutex
	registered bool
	fresh, psk wgtypes.Key
}

func (m *mockRelay) RegisterPeerV1(_ context.Context, req *pb.EphemeralPeerRequestV1) (*pb.EphemeralPeerResponseV1, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := req.GetPostQuantum().GetKemPubkeys()
	if !bytes.Equal(req.WgParentPubkey, m.parent[:]) || len(req.WgEphemeralPeerPubkey) != 32 ||
		bytes.Equal(req.WgEphemeralPeerPubkey, m.parent[:]) || len(keys) != 2 ||
		keys[0].AlgorithmName != "ML-KEM-1024" || keys[1].AlgorithmName != "HQC-256" || len(keys[1].KeyData) != 7245 {
		return nil, errors.New("bad registration request")
	}
	key, err := mlkem.NewEncapsulationKey1024(keys[0].KeyData)
	if err != nil {
		return nil, err
	}
	secret, ct := key.Encapsulate()
	second, hct, err := hqc.Encapsulate(keys[1].KeyData)
	if err != nil || len(second) != 64 || len(hct) != 14421 {
		return nil, errors.New("HQC-256 relay encapsulation failed")
	}
	m.psk = wgtypes.Key(secret)
	for i, b := range sha256.Sum256(second) {
		m.psk[i] ^= b
	}
	m.fresh = wgtypes.Key(req.WgEphemeralPeerPubkey)
	m.registered = true
	cts := [][]byte{ct, hct}
	if m.malformed {
		cts = cts[:1] // emulate an older relay that only returns ML-KEM
	}
	return &pb.EphemeralPeerResponseV1{PostQuantum: &pb.PostQuantumResponseV1{Ciphertexts: cts}}, nil
}

func (m *mockRelay) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	m.opened = true
	recv := func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := m.packets.ReadFrom(p[0])
		if err != nil {
			return 0, net.ErrClosed
		}
		// After registration the next handshake uses the ephemeral peer.
		if n == device.MessageInitiationSize {
			m.mu.Lock()
			if m.registered {
				m.registered = false
				err = m.dev.IpcSet(fmt.Sprintf("replace_peers=true\npublic_key=%x\npreshared_key=%x\nallowed_ip=%s/32\n", m.fresh[:], m.psk[:], testSource))
			}
			m.mu.Unlock()
			if err != nil {
				return 0, net.ErrClosed
			}
		}
		// An echo on the inner network exercises the returned UDP transport.
		if string(p[0][:n]) == "echo" {
			m.packets.WriteTo(p[0][:n], from)
			return 0, nil
		}
		eps[0] = &conn.StdNetEndpoint{AddrPort: from.(*net.UDPAddr).AddrPort()}
		sizes[0] = n
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, m.Addr.Port(), nil
}

func (m *mockRelay) Close() error {
	if m.opened {
		return m.packets.Close()
	}
	return nil
}
func (m *mockRelay) BatchSize() int       { return 1 }
func (m *mockRelay) SetMark(uint32) error { return nil }
func (m *mockRelay) ParseEndpoint(string) (conn.Endpoint, error) {
	return nil, conn.ErrWrongEndpointType
}

func (m *mockRelay) Send(pkts [][]byte, ep conn.Endpoint) error {
	for _, p := range pkts {
		if _, err := m.packets.WriteTo(p, net.UDPAddrFromAddrPort(ep.(*conn.StdNetEndpoint).AddrPort)); err != nil {
			return err
		}
	}
	return nil
}

func startMockRelay(t *testing.T, pub wgtypes.Key, via *memoryNet, malformed bool) *mockRelay {
	t.Helper()
	m := &mockRelay{parent: pub, malformed: malformed}
	var err error
	ips := []netip.Addr{configService.Addr()}
	if via == nil {
		m.packets, err = net.ListenPacket("udp4", "127.0.0.1:0")
		ips = append(ips, testExit.Addr())
	} else {
		addr := fullAddress(testExit)
		m.packets, err = gonet.DialUDP(via.s, &addr, nil, ipv4.ProtocolNumber)
	}
	if err != nil {
		t.Fatal(err)
	}
	private := randomTestKey(t)
	m.Relay = Relay{m.packets.LocalAddr().(*net.UDPAddr).AddrPort(), private.PublicKey()}
	stack, err := newMemoryNet(ips, 1420)
	if err != nil {
		t.Fatal(err)
	}
	m.stack = stack
	m.dev = device.NewDevice(stack, m, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(func() { stopTunnel(m.dev) })
	if m.dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=%s/32\n", private[:], pub[:], testSource)) != nil || m.dev.Up() != nil {
		t.Fatal("cannot start mock WireGuard")
	}
	sock, err := gonet.ListenTCP(stack.s, fullAddress(configService), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterEphemeralPeerServer(srv, m)
	go srv.Serve(sock)
	t.Cleanup(srv.Stop)
	return m
}

// Exercise the exact reply validator without relying on network failures.
type malformedReply struct {
	grpc.ClientConnInterface
	cts [][]byte
}

func (r malformedReply) Invoke(_ context.Context, _ string, _, response any, _ ...grpc.CallOption) error {
	response.(*registrationReply).Quantum = &kemReply{Ciphertexts: r.cts}
	return nil
}

func TestHybridRejectsIncompleteReply(t *testing.T) {
	ml, h := make([]byte, mlkem.CiphertextSize1024), make([]byte, hqc.CiphertextSize)
	for name, cts := range map[string][][]byte{
		"empty": nil, "only_ml": {ml}, "only_hqc": {h}, "extra": {ml, h, h},
		"swapped": {h, ml}, "short_ml": {ml[1:], h}, "short_hqc": {ml, h[1:]},
		"invalid_hqc": {ml, h},
	} {
		t.Run(name, func(t *testing.T) {
			psk, err := registerPeer(t.Context(), malformedReply{cts: cts}, randomTestKey(t).PublicKey(), randomTestKey(t).PublicKey())
			if !errors.Is(err, errExchange) || psk != (wgtypes.Key{}) {
				t.Fatal("malformed hybrid reply yielded key material")
			}
		})
	}
}

func TestExchangeTimeout(t *testing.T) {
	// A relay that never responds cannot release the old or the new keys.
	drop, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer drop.Close()
	relay := Relay{drop.LocalAddr().(*net.UDPAddr).AddrPort(), randomTestKey(t).PublicKey()}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	key, psk, path, err := exchange(ctx, testSource, randomTestKey(t), relay, relay)
	if !errors.Is(err, errExchange) || ctx.Err() == nil || key != (wgtypes.Key{}) || psk != (wgtypes.Key{}) || path != nil {
		t.Fatal("canceled exchange did not fail closed")
	}
}

func TestExchange(t *testing.T) {
	for _, tc := range []struct {
		name       string
		multi, bad bool
	}{
		{"single", false, false}, {"multi", true, false}, {"invalid_entry", false, true}, {"invalid_exit", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := randomTestKey(t)
			entry := startMockRelay(t, parent.PublicKey(), nil, tc.bad && !tc.multi)
			exit := entry
			if tc.multi {
				exit = startMockRelay(t, parent.PublicKey(), entry.stack, tc.bad)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			key, psk, path, err := exchange(ctx, testSource, parent, entry.Relay, exit.Relay)
			if path != nil {
				defer path.Close()
			}
			if tc.bad {
				if !errors.Is(err, errExchange) || key != (wgtypes.Key{}) || psk != (wgtypes.Key{}) || path != nil {
					t.Fatal("invalid KEM response yielded session material")
				}
				exit.mu.Lock()
				defer exit.mu.Unlock()
				if exit.psk == (wgtypes.Key{}) {
					t.Fatal("failed before malformed reply")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cancel() // the data path must outlive the negotiation context
			exit.mu.Lock()
			verified := exit.fresh == key.PublicKey() && exit.psk == psk && psk != (wgtypes.Key{})
			exit.mu.Unlock()
			if !verified {
				t.Fatal("exit credentials did not match the registration")
			}
			if !tc.multi {
				if path != nil {
					t.Fatal("single hop must not start a relay")
				}
				return
			}
			entry.mu.Lock()
			verified = entry.fresh == key.PublicKey() && entry.psk != psk && entry.psk != (wgtypes.Key{})
			entry.mu.Unlock()
			if !verified || path == nil {
				t.Fatal("multihop must share only the ephemeral WireGuard key")
			}
			path.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := path.Write([]byte("echo")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 16)
			if n, err := path.Read(buf); err != nil || string(buf[:n]) != "echo" {
				t.Fatal("missing inner UDP echo", err)
			}
			if err := path.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

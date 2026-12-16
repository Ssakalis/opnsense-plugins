// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// Run as root with MVR_FREEBSD_LAB=1 only in a disposable FreeBSD VM
// with no network adapters. All keys, interfaces and traffic are local.
func TestFreeBSDKernelHandoff(t *testing.T) {
	if os.Getenv("MVR_FREEBSD_LAB") != "1" {
		t.Skip("requires an isolated FreeBSD test VM")
	}
	guest, err := exec.Command("/sbin/sysctl", "-n", "kern.vm_guest").Output()
	if err != nil || os.Geteuid() != 0 || strings.TrimSpace(string(guest)) == "none" {
		t.Fatal("requires root in a disposable VM")
	}
	if labInterface(t, "-l") != "lo0" {
		t.Fatal("lab must have only the loopback interface")
	}
	t.Run("single", kernelPair)
	t.Run("multihop", kernelMultihop)
}

func labInterface(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("/sbin/ifconfig", args...).Output()
	if err != nil {
		t.Fatalf("ifconfig %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

func labClone(t *testing.T) string {
	t.Helper()
	name := labInterface(t, "wg", "create")
	if !deviceName.MatchString(name) {
		t.Fatal("invalid WireGuard clone")
	}
	t.Cleanup(func() { labInterface(t, name, "destroy") })
	labInterface(t, name, "up")
	return name
}

func handoff(t *testing.T, r request, parent, fresh, psk wgtypes.Key, path net.Conn) {
	t.Helper()
	labInterface(t, r.Device, "inet", r.Source+"/16")
	if _, _, _, err := r.validate(); err != nil {
		t.Fatal(err)
	}
	raw := fmt.Appendf(nil, "[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = %s:%d\nAllowedIPs = 0.0.0.0/0\n",
		parent.String(), r.marker(), r.EntryIP, r.Port)
	base := filepath.Join(t.TempDir(), r.Device)
	if os.WriteFile(base+".conf", raw, 0600) != nil || os.WriteFile(base+".stat", nil, 0600) != nil {
		t.Fatal("write lab configuration")
	}
	c, err := parse(raw, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wg(bytes.NewReader(raw), "setconf", r.Device, "/dev/stdin"); err != nil {
		t.Fatal(err)
	}
	listen, err := r.binding(c)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := testExit.String()
	if path != nil {
		bridge, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(listen)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { bridge.Close() })
		endpoint = bridge.LocalAddr().String()
		go forward(bridge, path, func() bool { return true })
	}
	if err := r.install(base, raw, c, listen, endpoint, fresh, psk); err != nil {
		t.Fatal(err)
	}
	if port, err := r.binding(c); err != nil || port != listen {
		t.Fatal("upgraded binding or listen port changed")
	}
	if persisted, err := readConfig(base); err != nil || !bytes.Equal(raw, persisted) {
		t.Fatal("session credentials must never change the persisted marker")
	}
	t.Cleanup(func() {
		// Native syncconf can retain the old PSK when the exit key is
		// unchanged. Exercise the explicit return to regular WireGuard.
		regular := bytes.Replace(raw, []byte(r.marker()), []byte(r.ExitKey), 1)
		if _, err := wg(bytes.NewReader(regular), "syncconf", r.Device, "/dev/stdin"); err != nil {
			t.Fatal(err)
		}
		if _, err := wg(nil, "set", r.Device, "peer", r.ExitKey, "preshared-key", "/dev/null"); err != nil {
			t.Fatal(err)
		}
		local, e1 := wg(nil, "show", r.Device, "public-key")
		peers, e2 := wg(nil, "show", r.Device, "preshared-keys")
		if e1 != nil || e2 != nil || local != parent.PublicKey().String() ||
			strings.Join(strings.Fields(peers), " ") != r.ExitKey+" (none)" {
			t.Fatal("native restoration failed or kept a session PSK")
		}
	})
}

// Exercise both native WireGuard endpoints with synthetic session material.
func kernelPair(t *testing.T) {
	ip := testExit.Addr().String()
	labInterface(t, "lo0", "inet", ip+"/32", "alias")
	t.Cleanup(func() { labInterface(t, "lo0", "inet", ip, "-alias") })
	remote := labClone(t)
	exit, fresh := randomTestKey(t), randomTestKey(t)
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer := fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = %d\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n",
		exit.String(), testExit.Port(), fresh.PublicKey().String(), psk.String(), testSource)
	if _, err := wg(strings.NewReader(peer), "setconf", remote, "/dev/stdin"); err != nil {
		t.Fatal(err)
	}
	r := request{Device: labClone(t), Source: testSource.String(), ExitIP: ip, ExitKey: exit.PublicKey().String(), Port: testExit.Port()}
	r.EntryIP, r.EntryKey = r.ExitIP, r.ExitKey
	handoff(t, r, randomTestKey(t), fresh, psk, nil)
	conn, err := net.Dial("udp4", "10.64.0.1:5300")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		time.Sleep(100 * time.Millisecond)
		data, err := wg(nil, "show", remote, "transfer")
		fields := strings.Fields(data)
		if err != nil || len(fields) != 3 || fields[0] != fresh.PublicKey().String() {
			t.Fatal("unexpected remote peer")
		}
		if received, err := strconv.Atoi(fields[1]); err == nil && received > 1024 {
			return
		}
	}
	t.Fatal("remote WireGuard peer did not receive data")
}

// The outer mock listens on loopback. The exit and its UDP service are
// reachable only through the upgraded entry and exit WireGuard tunnels.
func kernelMultihop(t *testing.T) {
	parent := randomTestKey(t)
	entry := startMockRelay(t, parent.PublicKey(), nil, false)
	exit := startMockRelay(t, parent.PublicKey(), entry.stack, false)
	fresh, psk, path, err := exchange(t.Context(), testSource, parent, entry.Relay, exit.Relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { path.Close() })
	r := request{Device: labClone(t), Source: testSource.String(), Port: 31001, EntryIP: "192.0.2.8",
		EntryKey: entry.Key.String(), ExitIP: testExit.Addr().String(), ExitKey: exit.Key.String()}
	handoff(t, r, parent, fresh, psk, path)
	addr := netip.AddrPortFrom(configService.Addr(), 5300)
	dst := fullAddress(addr)
	sink, err := gonet.DialUDP(exit.stack.s, &dst, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	conn, err := net.Dial("udp4", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// 1392 + IPv4 + UDP = 1420, the default kernel tunnel MTU.
	msg := bytes.Repeat([]byte("mvr-test"), 174)
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	sink.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(msg)+1)
	n, from, err := sink.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatal("multihop receive", err)
	}
	if _, err := sink.WriteTo(buf[:n], from); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(buf); err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatal("multihop response", err)
	}
}

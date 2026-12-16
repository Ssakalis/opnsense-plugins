// SPDX-License-Identifier: BSD-2-Clause
// FreeBSD companion. Only public binding data crosses the worker pipe.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type request struct {
	Device, Source, EntryIP, EntryKey, ExitIP, ExitKey string
	Port                                               uint16
}

var (
	deviceName = regexp.MustCompile("^wg(0|[1-9][0-9]{0,4})$")
	refuse     = errors.New("invalid tunnel binding")
)

func (r request) marker() string {
	// No corresponding private key. A native reload must never connect
	// with the account key while the selected policy requires PQ.
	sum := sha256.Sum256([]byte("mvr-pq-v1|" + r.EntryKey + "|" + r.ExitKey))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func relay(addr, key string) (Relay, error) {
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" {
		return Relay{}, refuse
	}
	k, err := wgtypes.ParseKey(key)
	if err != nil || k == (wgtypes.Key{}) || k.String() != key {
		return Relay{}, refuse
	}
	return Relay{Addr: netip.AddrPortFrom(ip, 51820), Key: k}, nil
}

func (r request) validate() (netip.Addr, Relay, Relay, error) {
	source, e1 := netip.ParseAddr(r.Source)
	entry, e2 := relay(r.EntryIP, r.EntryKey)
	exit, e3 := relay(r.ExitIP, r.ExitKey)
	if e1 != nil || e2 != nil || e3 != nil || !source.Is4() || source.As4()[0] != 10 ||
		!deviceName.MatchString(r.Device) || r.Port == 0 || (entry == exit && r.Port != 51820) ||
		(entry != exit && (entry.Key == exit.Key || entry.Addr == exit.Addr || !exit.Addr.Addr().Is4())) {
		return netip.Addr{}, Relay{}, Relay{}, refuse
	}
	return source, entry, exit, nil
}

// Parse only the pinned CE template. Never pass arbitrary directives through to wg.
type config struct {
	original  wgtypes.Key
	allowed   string
	keepalive uint16
}

func parse(raw []byte, r request) (config, error) {
	var c config
	group := ""
	fields := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case line == "[Interface]" && group == "":
			group = "interface"
		case line == "[Peer]" && group == "interface":
			group = "peer"
		default:
			k, v, ok := strings.Cut(line, "=")
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if !ok || v == "" || fields[k] != "" {
				return c, refuse
			}
			switch k {
			case "ListenPort", "PrivateKey":
				if group != "interface" {
					return c, refuse
				}
			case "PublicKey", "AllowedIPs", "Endpoint", "PersistentKeepalive":
				if group != "peer" {
					return c, refuse
				}
			default: // includes existing PresharedKey
				return c, refuse
			}
			fields[k] = v
		}
	}
	var err error
	c.original, err = wgtypes.ParseKey(fields["PrivateKey"])
	if err != nil || c.original == (wgtypes.Key{}) || fields["PublicKey"] != r.marker() ||
		fields["Endpoint"] != fmt.Sprintf("%s:%d", r.EntryIP, r.Port) {
		return c, refuse
	}
	if v := fields["PersistentKeepalive"]; v != "" {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return c, refuse
		}
		c.keepalive = uint16(n)
	}
	c.allowed = strings.ReplaceAll(fields["AllowedIPs"], " ", "")
	switch c.allowed {
	case "0.0.0.0/0", "0.0.0.0/0,::/0", "::/0,0.0.0.0/0":
		return c, nil
	}
	return c, refuse
}

func wg(in io.Reader, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/wg", args...)
	cmd.Stdin = in
	cmd.Env = []string{"LC_ALL=C"}
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func readConfig(base string) ([]byte, error) {
	f, err := os.OpenFile(base+".conf", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 65536 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return nil, refuse
	}
	return io.ReadAll(io.LimitReader(f, 65537))
}

func (r request) binding(c config) (uint16, error) {
	peers, e1 := wg(nil, "show", r.Device, "endpoints")
	local, e2 := wg(nil, "show", r.Device, "public-key")
	listen, e3 := wg(nil, "show", r.Device, "listen-port")
	port, e4 := strconv.ParseUint(listen, 10, 16)
	fields := strings.Fields(peers)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || port == 0 || len(fields) != 2 {
		return 0, refuse
	}
	addr, err := netip.ParseAddrPort(fields[1])
	if err != nil {
		return 0, refuse
	}
	entry := netip.MustParseAddr(r.EntryIP)
	switch fields[0] {
	case r.marker():
		if local != c.original.PublicKey().String() || addr != netip.AddrPortFrom(entry, r.Port) {
			return 0, refuse
		}
	case r.ExitKey: // Re-key a previously upgraded session after loss of its entry transport.
		if local == c.original.PublicKey().String() ||
			(r.EntryKey == r.ExitKey && addr != netip.AddrPortFrom(entry, 51820)) ||
			(r.EntryKey != r.ExitKey && addr.Addr() != netip.MustParseAddr("127.0.0.1")) {
			return 0, refuse
		}
	default:
		return 0, refuse
	}
	return uint16(port), nil
}

func (r request) install(base string, raw []byte, c config, listen uint16, endpoint string, key, psk wgtypes.Key) error {
	// Serialize the final short mutation with CE's native service controller.
	lock, err := os.OpenFile(base+".stat", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return refuse
	}
	current, err := readConfig(base)
	if err != nil || !bytes.Equal(raw, current) {
		return refuse
	}
	if port, err := r.binding(c); err != nil || port != listen {
		return refuse
	}
	var in bytes.Buffer
	fmt.Fprintf(&in, "[Interface]\nPrivateKey = %s\nListenPort = %d\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = %d\n",
		key.String(), listen, r.ExitKey, psk.String(), endpoint, c.allowed, c.keepalive)
	_, err = wg(&in, "setconf", r.Device, "/dev/stdin")
	if err != nil {
		return err
	}
	if local, err := wg(nil, "show", r.Device, "public-key"); err != nil || local != key.PublicKey().String() {
		return refuse
	}
	if data, err := wg(nil, "show", r.Device, "preshared-keys"); err != nil || strings.Join(strings.Fields(data), " ") != r.ExitKey+" "+psk.String() {
		return refuse
	}
	return nil
}

// Forward only WireGuard ciphertext. Both UDP sockets have fixed destinations.
// No listener on LAN/WAN, system route, or unencrypted fallback to the exit.
func forward(a, b net.Conn, live func() bool) {
	defer a.Close()
	defer b.Close()
	done := make(chan struct{}, 2)
	pump := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			if m, err := dst.Write(buf[:n]); err != nil || m != n {
				return
			}
		}
	}
	go pump(a, b)
	go pump(b, a)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if !live() {
				return
			}
		}
	}
}

func run() error {
	input := bufio.NewReader(io.LimitReader(os.Stdin, 2048))
	line, err := input.ReadBytes('\n')
	var r request
	if err != nil || json.Unmarshal(line, &r) != nil {
		return refuse
	}
	source, entry, exit, err := r.validate()
	if err != nil {
		return err
	}
	base := "/usr/local/etc/wireguard/" + r.Device
	raw, err := readConfig(base)
	if err != nil {
		return err
	}
	c, err := parse(raw, r)
	if err != nil {
		return err
	}
	listen, err := r.binding(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	key, psk, transport, err := exchange(ctx, source, c.original, entry, exit)
	cancel()
	if err != nil || key == (wgtypes.Key{}) || key.PublicKey() == c.original.PublicKey() || psk == (wgtypes.Key{}) || (transport != nil) != (entry != exit) {
		return refuse
	}
	endpoint := exit.Addr.String()
	var bridge *net.UDPConn
	if transport != nil {
		defer transport.Close()
		bridge, err = net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(listen)})
		if err != nil {
			return err
		}
		defer bridge.Close()
		endpoint = bridge.LocalAddr().String()
	}
	// The parent rechecks revision, policy and the loaded kill switch after
	// negotiation. EOF or timeout must leave the inert native peer in place.
	if _, err = fmt.Println("ready mvr-pq-2"); err != nil {
		return err
	}
	if ack, err := input.ReadString('\n'); err != nil || ack != "commit\n" {
		return refuse
	}
	if err = r.install(base, raw, c, listen, endpoint, key, psk); err != nil {
		return err
	}
	public := key.PublicKey().String()
	if err = json.NewEncoder(os.Stdout).Encode(map[string]string{"local": public, "endpoint": endpoint, "suite": hybridSuite}); err != nil {
		return err
	}
	os.Stdout.Close()
	os.Stdin.Close()
	if transport != nil {
		forward(bridge, transport, func() bool {
			local, err := wg(nil, "show", r.Device, "public-key")
			return err == nil && local == public
		})
	}
	return nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println("mvr-pq-2")
		return
	}
	if len(os.Args) != 1 || os.Geteuid() != 0 || syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) != nil || run() != nil {
		os.Exit(1)
	}
}

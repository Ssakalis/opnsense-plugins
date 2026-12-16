// SPDX-License-Identifier: BSD-2-Clause
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestStrictBinding(t *testing.T) {
	key := func(n byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
	r := request{Device: "wg1", Source: "10.74.1.1", EntryIP: "192.0.2.1", EntryKey: key(1), ExitIP: "192.0.2.2", ExitKey: key(3), Port: 3003}
	if _, _, _, err := r.validate(); err != nil || r.marker() != "GHQGJ3Jx+/jw7zn+leL58dgZfOm8UuzfRqlz6CMja+w=" {
		t.Fatal("marker incompatible with worker")
	}
	data := fmt.Sprintf("# Address = 10.74.1.1/32\n[Interface]\nPrivateKey = %s\nListenPort = 12345\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.1:3003\nPersistentKeepalive = 25\n", key(2), r.marker())
	if c, err := parse([]byte(data), r); err != nil || c.keepalive != 25 || c.allowed != "0.0.0.0/0,::/0" {
		t.Fatal("valid template rejected")
	}
	for _, bad := range []string{
		data + "[Peer]\n", data + "PresharedKey = " + key(4), data + "PostUp = false", data + "AllowedIPs = 0.0.0.0/0",
		strings.Replace(data, r.marker(), r.ExitKey, 1), strings.Replace(data, ":3003", ":3004", 1),
		strings.Replace(data, "0.0.0.0/0", "10.0.0.0/8", 1), strings.Replace(data, " = 25", " = 65536", 1),
	} {
		if _, err := parse([]byte(bad), r); err == nil {
			t.Fatal("unsafe template accepted")
		}
	}
	for _, mutate := range []func(*request){
		func(q *request) { q.EntryIP = "127.0.0.1" }, func(q *request) { q.ExitIP = "::1" },
		func(q *request) { q.Device = "../wg0" }, func(q *request) { q.Source = "192.168.1.1" },
		func(q *request) { q.ExitKey = q.EntryKey }, func(q *request) { q.Port = 0 },
	} {
		q := r
		mutate(&q)
		if _, _, _, err := q.validate(); err == nil {
			t.Fatal("invalid binding accepted")
		}
	}
}

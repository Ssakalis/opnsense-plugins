// SPDX-License-Identifier: BSD-2-Clause
package hqc

import (
	"bytes"
	"testing"
)

func TestMullvadHQC256(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil || len(public) != 7245 || len(private) != 7317 {
		t.Fatal("unexpected HQC-256 key format")
	}
	defer clear(private[:])
	want, ct, err := Encapsulate(public)
	if err != nil || len(want) != 64 || len(ct) != 14421 {
		t.Fatal("unexpected HQC-256 ciphertext format")
	}
	got, err := private.Decapsulate(ct)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("HQC-256 round trip failed")
	}
	for _, invalid := range [][]byte{nil, public[1:], append(public, 0)} {
		if _, _, err := Encapsulate(invalid); err == nil {
			t.Fatal("invalid public key length accepted")
		}
	}
	ct[0] ^= 1
	for _, invalid := range [][]byte{nil, ct[1:], append(ct, 0), ct} {
		if secret, err := private.Decapsulate(invalid); err == nil || secret != nil {
			t.Fatal("invalid HQC ciphertext accepted")
		}
	}
}
